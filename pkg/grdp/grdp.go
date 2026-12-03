package grdp

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"sync"
	"time"

	"Lscan/pkg/grdp/core"
	"Lscan/pkg/grdp/glog"
	"Lscan/pkg/grdp/protocol/nla"
	"Lscan/pkg/grdp/protocol/pdu"
	"Lscan/pkg/grdp/protocol/rfb"
	"Lscan/pkg/grdp/protocol/sec"
	"Lscan/pkg/grdp/protocol/t125"
	"Lscan/pkg/grdp/protocol/tpkt"
	"Lscan/pkg/grdp/protocol/x224"
)

const (
	PROTOCOL_RDP = "PROTOCOL_RDP"
	PROTOCOL_SSL = "PROTOCOL_SSL"
)

// DialFunc 外部注入的拨号函数（走 Lscan 的 Dialer：socks5 / 全局限速 / 超时）。
// 不注入时回退到库自身的 net.DialTimeout("tcp", host, 3s)。
type DialFunc func(addr string) (net.Conn, error)

type Client struct {
	Host string // ip:port
	dial DialFunc
	ctx  context.Context
	tpkt *tpkt.TPKT
	x224 *x224.X224
	mcs  *t125.MCSClient
	sec  *sec.Client
	pdu  *pdu.Client
	vnc  *rfb.RFB
}

func NewClient(host string, logLevel glog.LEVEL) *Client {
	return NewClientWithDialer(host, logLevel, nil)
}

// NewClientWithDialer 构造客户端并注入拨号函数，使 RDP 流量也走统一代理与限速
func NewClientWithDialer(host string, logLevel glog.LEVEL, dial DialFunc) *Client {
	return NewClientWithContext(context.Background(), host, logLevel, dial)
}

// NewClientWithContext 在 NewClientWithDialer 基础上支持取消：
// 该 ctx 结束时底层连接会被强制关闭，避免库内部事件等待在"服务端半开连接"时永久阻塞。
func NewClientWithContext(ctx context.Context, host string, logLevel glog.LEVEL, dial DialFunc) *Client {
	glog.SetLevel(logLevel)
	logger := log.New(os.Stdout, "", 0)
	glog.SetLogger(logger)
	if ctx == nil {
		ctx = context.Background()
	}
	return &Client{
		Host: host,
		dial: dial,
		ctx:  ctx,
	}
}

// dialHost 建立到目标的 TCP 连接。
// 若客户端带有 ctx，返回的连接会在 ctx 取消时被关闭，从而让库内阻塞的读写立刻返回。
func (g *Client) dialHost() (net.Conn, error) {
	var conn net.Conn
	var err error
	if g.dial != nil {
		conn, err = g.dial(g.Host)
	} else {
		conn, err = net.DialTimeout("tcp", g.Host, 3*time.Second)
	}
	if err != nil {
		return nil, fmt.Errorf("[dial err] %v", err)
	}
	return g.guard(conn), nil
}

// guard 把连接与 ctx 绑定：ctx 结束即关闭连接
func (g *Client) guard(conn net.Conn) net.Conn {
	if g.ctx == nil || g.ctx.Done() == nil {
		return conn
	}
	wrapped := &cancelConn{Conn: conn, done: make(chan struct{})}
	go func() {
		select {
		case <-g.ctx.Done():
			_ = wrapped.Close()
		case <-wrapped.done:
		}
	}()
	return wrapped
}

// cancelConn 关闭时通知守护协程退出
type cancelConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *cancelConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func (g *Client) loginForSSL(domain, user, pwd string) error {
	conn, err := g.dialHost()
	if err != nil {
		return err
	}
	defer conn.Close()
	glog.Info(conn.LocalAddr().String())

	g.tpkt = tpkt.New(core.NewSocketLayer(conn), nla.NewNTLMv2(domain, user, pwd))
	g.x224 = x224.New(g.tpkt)
	g.mcs = t125.NewMCSClient(g.x224)
	g.sec = sec.NewClient(g.mcs)
	g.pdu = pdu.NewClient(g.sec)

	g.sec.SetUser(user)
	g.sec.SetPwd(pwd)
	g.sec.SetDomain(domain)

	g.tpkt.SetFastPathListener(g.sec)
	g.sec.SetFastPathListener(g.pdu)
	g.pdu.SetFastPathSender(g.tpkt)

	err = g.x224.Connect()
	if err != nil {
		return fmt.Errorf("[x224 connect err] %v", err)
	}
	glog.Info("wait connect ok")
	wg := &sync.WaitGroup{}
	breakFlag := false
	wg.Add(1)

	g.pdu.On("error", func(e error) {
		err = e
		glog.Error("error", e)
		g.pdu.Emit("done")
	})
	g.pdu.On("close", func() {
		err = errors.New("close")
		glog.Info("on close")
		g.pdu.Emit("done")
	})
	g.pdu.On("success", func() {
		err = nil
		glog.Info("on success")
		g.pdu.Emit("done")
	})
	g.pdu.On("ready", func() {
		glog.Info("on ready")
		g.pdu.Emit("done")
	})
	g.pdu.On("update", func(rectangles []pdu.BitmapData) {
		glog.Info("on update:", rectangles)
	})
	g.pdu.On("done", func() {
		if breakFlag == false {
			breakFlag = true
			wg.Done()
		}
	})
	wg.Wait()
	return err
}

func (g *Client) loginForRDP(domain, user, pwd string) error {
	conn, err := g.dialHost()
	if err != nil {
		return err
	}
	defer conn.Close()
	glog.Info(conn.LocalAddr().String())

	g.tpkt = tpkt.New(core.NewSocketLayer(conn), nla.NewNTLMv2(domain, user, pwd))
	g.x224 = x224.New(g.tpkt)
	g.mcs = t125.NewMCSClient(g.x224)
	g.sec = sec.NewClient(g.mcs)
	g.pdu = pdu.NewClient(g.sec)

	g.sec.SetUser(user)
	g.sec.SetPwd(pwd)
	g.sec.SetDomain(domain)

	g.tpkt.SetFastPathListener(g.sec)
	g.sec.SetFastPathListener(g.pdu)
	g.pdu.SetFastPathSender(g.tpkt)

	g.x224.SetRequestedProtocol(x224.PROTOCOL_RDP)

	err = g.x224.Connect()
	if err != nil {
		return fmt.Errorf("[x224 connect err] %v", err)
	}
	glog.Info("wait connect ok")
	wg := &sync.WaitGroup{}
	breakFlag := false
	updateCount := 0
	wg.Add(1)

	g.pdu.On("error", func(e error) {
		err = e
		glog.Error("error", e)
		g.pdu.Emit("done")
	})
	g.pdu.On("close", func() {
		err = errors.New("close")
		glog.Info("on close")
		g.pdu.Emit("done")
	})
	g.pdu.On("success", func() {
		err = nil
		glog.Info("on success")
		g.pdu.Emit("done")
	})
	g.pdu.On("ready", func() {
		glog.Info("on ready")
	})
	g.pdu.On("update", func(rectangles []pdu.BitmapData) {
		glog.Info("on update:", rectangles)
		updateCount += 1
		//fmt.Println(updateCount," ",rectangles[0].BitmapLength)
	})
	g.pdu.On("done", func() {
		if breakFlag == false {
			breakFlag = true
			wg.Done()
		}
	})

	//wait 2 Second
	time.Sleep(time.Second * 3)
	if breakFlag == false {
		breakFlag = true
		wg.Done()
	}
	wg.Wait()

	if updateCount > 100 {
		return nil
	}
	err = errors.New("login failed")
	return err
}

func Login(target, domain, username, password string) error {
	var err error
	g := NewClient(target, glog.NONE)
	//SSL协议登录测试
	err = g.loginForSSL(domain, username, password)
	if err == nil {
		return nil
	}
	if err.Error() != PROTOCOL_RDP {
		return err
	}
	//RDP协议登录测试
	err = g.loginForRDP(domain, username, password)
	if err == nil {
		return nil
	} else {
		return err
	}
}

// LoginWithDialer 同 Login，但所有 TCP 连接都经由 dial 完成（socks5 / 限速 / 超时统一）
func LoginWithDialer(target, domain, username, password string, dial DialFunc) error {
	return LoginWithDialerContext(context.Background(), target, domain, username, password, dial)
}

// LoginWithDialerContext 带取消的登录：ctx 到期会关闭底层连接，
// 避免 grdp 在服务端半开连接时永久阻塞在内部事件等待上。
func LoginWithDialerContext(ctx context.Context, target, domain, username, password string, dial DialFunc) error {
	g := NewClientWithContext(ctx, target, glog.NONE, dial)
	err := g.loginForSSL(domain, username, password)
	if err == nil {
		return nil
	}
	if err.Error() != PROTOCOL_RDP {
		return err
	}
	g = NewClientWithContext(ctx, target, glog.NONE, dial)
	if err = g.loginForRDP(domain, username, password); err != nil {
		return err
	}
	return nil
}

func LoginForSSL(target, domain, username, password string) error {
	var err error
	g := NewClient(target, glog.NONE)
	//SSL协议登录测试
	err = g.loginForSSL(domain, username, password)
	if err == nil {
		return nil
	}
	return err
}

func LoginForRDP(target, domain, username, password string) error {
	var err error
	g := NewClient(target, glog.NONE)
	//SSL协议登录测试
	err = g.loginForRDP(domain, username, password)
	if err == nil {
		return nil
	}
	return err
}

func VerifyProtocol(target string) string {
	var err error
	err = LoginForSSL(target, "", "administrator", "test")
	if err == nil {
		return PROTOCOL_SSL
	}
	if err.Error() != PROTOCOL_RDP {
		return PROTOCOL_RDP
	}
	return PROTOCOL_SSL
}
