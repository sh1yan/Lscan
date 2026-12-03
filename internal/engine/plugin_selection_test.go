package engine

import (
	"path/filepath"
	"strings"
	"testing"

	"Lscan/internal/config"
	"Lscan/internal/logging"
)

// -m 与 -nm 组合后插件为空时必须报错，不能静默跳过端口阶段后给出“开放端口 0”。
func TestEmptyPluginSelectionIsError(t *testing.T) {
	cfg, err := config.Parse([]string{"-h", "127.0.0.1", "-p", "28080", "-m", "webtitle", "-nm", "webtitle",
		"-o", filepath.Join(t.TempDir(), "outcome.txt")})
	if err != nil {
		t.Fatalf("解析参数失败: %v", err)
	}
	log := logging.New(1, true, true)
	defer log.Close()
	_, err = New(cfg, log)
	if err == nil {
		t.Fatal("插件被全部排除时应报错")
	}
	if !strings.Contains(err.Error(), "没有可执行的插件") {
		t.Fatalf("错误信息不清晰: %v", err)
	}
}

// 只写引擎阶段名（survival / portscan）时本来就没有插件，不能误报。
func TestStageOnlySelectionAllowed(t *testing.T) {
	cfg, err := config.Parse([]string{"-h", "127.0.0.1", "-p", "28080", "-m", "portscan",
		"-o", filepath.Join(t.TempDir(), "outcome.txt")})
	if err != nil {
		t.Fatalf("解析参数失败: %v", err)
	}
	log := logging.New(1, true, true)
	defer log.Close()
	eng, err := New(cfg, log)
	if err != nil {
		t.Fatalf("阶段名不应触发插件为空错误: %v", err)
	}
	eng.Close()
}
