package plugins

import (
	"context"
	"fmt"
	"net/url"
	"time"

	mgo "gopkg.in/mgo.v2"

	"Lscan/internal/brute"
	"Lscan/internal/config"
	"Lscan/internal/plugin"
)

type mongodbPlugin struct{}

func (mongodbPlugin) Meta() plugin.Metadata {
	return plugin.Metadata{
		Name:          "mongodb",
		Kind:          plugin.KindAuth,
		Description:   "MongoDB 未授权访问检测与口令爆破",
		Ports:         []int{27017},
		DefaultUsers:  config.Users("mongodb"),
		DefaultAttack: true,
		RequiresPort:  true,
		Tags:          []string{"database", "unauth"},
	}
}

func (mongodbPlugin) Run(c *plugin.Context) error {
	if !isOpen(c) {
		return nil
	}
	// 1) 先测匿名访问：不带凭据 Dial，能跑通 serverStatus 即未授权
	if ok, info, err := mongoAnonymous(c); ok {
		c.Auth("MongoDB 未授权访问", fmt.Sprintf("%s:%d 无需认证即可执行 serverStatus（%s）",
			c.Target.Host, c.Target.Port, truncate(info, 120)),
			map[string]any{"mode": "unauthorized"})
		return nil
	} else if err != nil {
		c.Log.Debug("[MONGODB] %s 匿名探测失败：%v", c.Target.Addr(), err)
	}

	// 2) 再走口令爆破
	res := runBrute(c, "MONGODB", func(ctx context.Context, cred brute.Credential) (bool, map[string]any, error) {
		return mongoAuth(ctx, c, cred.User, cred.Pass)
	})
	if res.Hit {
		c.Auth("MongoDB 口令命中", fmt.Sprintf("%s:%d %s / %s", c.Target.Host, c.Target.Port, res.Cred.User, res.Cred.Pass),
			map[string]any{"user": res.Cred.User, "pass": res.Cred.Pass})
	} else {
		c.Miss("[MONGODB] %s 未命中", c.Target.Addr())
	}
	return nil
}

// mongoTimeout 在插件超时与剩余 ctx 时间之间取较小值（mgo 只接受 time.Duration，不认 ctx）
func mongoTimeout(c *plugin.Context, ctx context.Context) time.Duration {
	t := dbAuthTimeout(c)
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < t {
			t = rem
		}
	}
	if t <= 0 {
		t = time.Second
	}
	return t
}

// mongoDial 统一封装 mgo 拨号，禁止在 nil session 上 defer Close。
// 这里用 mgo.DialWithInfo 而不是 mgo.DialWithTimeout：两者语义一致（都带 Timeout），
// 但 DialWithTimeout 在服务异常时会做集群发现重试，一次失败要拖到 timeout 的 1.x 倍；
// 扫描单个目标只需要连种子节点，FailFast + Direct 让失败探测立刻返回。
func mongoDial(uri string, timeout time.Duration) (bool, *mgo.Session, error) {
	info, err := mgo.ParseURL(uri)
	if err != nil {
		return false, nil, err
	}
	info.Timeout = timeout
	info.FailFast = true
	info.Direct = true

	session, err := mgo.DialWithInfo(info)
	if err != nil {
		return false, nil, err
	}
	if session == nil {
		// 修复老代码：老实现先 defer session.Close() 再判空，nil 时直接 panic
		return false, nil, fmt.Errorf("mongo 会话为空")
	}
	return true, session, nil
}

// mongoAnonymous 匿名探测：不带凭据 Dial + serverStatus
func mongoAnonymous(c *plugin.Context) (bool, string, error) {
	timeout := mongoTimeout(c, c.Ctx)
	ok, session, err := mongoDial(c.Target.Addr(), timeout)
	if !ok {
		return false, "", err
	}
	defer session.Close() // session 非 nil 才注册，不会 panic

	var status map[string]any
	if err := session.Run("serverStatus", &status); err != nil {
		return false, "", err
	}
	return true, fmt.Sprintf("version=%v uptime=%v", status["version"], status["uptime"]), nil
}

// mongoAuth 单次 MongoDB 认证：凭据写进 URL（mgo 在 Dial 阶段完成认证），
// 认证通过后再用 Ping 确认会话真的可用。
func mongoAuth(ctx context.Context, c *plugin.Context, user, pass string) (bool, map[string]any, error) {
	// mgo 不认 context，命中取消后这里直接退出，避免还在为已收敛的爆破开连接
	if err := ctx.Err(); err != nil {
		return false, nil, err
	}
	timeout := mongoTimeout(c, ctx)

	u := url.URL{
		Scheme: "mongodb",
		User:   url.UserPassword(user, pass),
		Host:   c.Target.Addr(),
		Path:   "/admin",
	}
	ok, session, err := mongoDial(u.String(), timeout)
	if !ok {
		return false, nil, err
	}
	defer session.Close()

	if err := session.Ping(); err != nil {
		return false, nil, err
	}
	// serverStatus 需要 clusterMonitor 之类权限，认证用户不一定有，这里只做尽力探测
	var status map[string]any
	_ = session.Run("serverStatus", &status)
	return true, map[string]any{"user": user, "pass": pass, "version": fmt.Sprint(status["version"])}, nil
}

func init() { plugin.Register(mongodbPlugin{}) }
