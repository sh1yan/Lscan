package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"Lscan/internal/config"
	"Lscan/internal/logging"
)

// TestRedisInputFilesCheckedAtStartup 回归：-redis-file / -redis-write-file
// 是本地输入文件，路径写错要在启动阶段报错（与 -sshkey 同口径），
// 而不是等到真打到未授权 Redis 才在结果里报「读取公钥文件失败」。
func TestRedisInputFilesCheckedAtStartup(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"redis-file 缺失", []string{"-redis-file", "/tmp/definitely-missing-key.pub"}, "-redis-file"},
		{"redis-write-file 缺失", []string{"-redis-write-file", "/tmp/definitely-missing-blob.txt"}, "-redis-write-file"},
	}
	for _, c := range cases {
		args := append([]string{"-h", "127.0.0.1", "-p", "18085", "-o", filepath.Join(dir, c.name+".txt")}, c.args...)
		cfg, err := config.Parse(args)
		if err != nil {
			t.Fatalf("%s: 解析参数失败: %v", c.name, err)
		}
		log := logging.New(1, true, false)
		_, err = New(cfg, log)
		log.Close()
		if err == nil {
			t.Fatalf("%s: 启动阶段应该报错", c.name)
		}
		if !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "不可用") {
			t.Fatalf("%s: 错误应指明 %s 不可用，实际 %v", c.name, c.want, err)
		}
	}

	// 存在的文件不该被拦
	key := filepath.Join(dir, "id_rsa.pub")
	if err := writeFile(key, "ssh-ed25519 AAAA test@qa\n"); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]string{"-h", "127.0.0.1", "-p", "18085", "-redis-file", key, "-o", filepath.Join(dir, "ok.txt")})
	if err != nil {
		t.Fatal(err)
	}
	log := logging.New(1, true, false)
	eng, err := New(cfg, log)
	log.Close()
	if err != nil {
		t.Fatalf("存在的 -redis-file 不该报错: %v", err)
	}
	if eng != nil {
		eng.Close()
	}
}

func writeFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}
