package report

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAssetsCSV(t *testing.T) {
	path := filepath.Join(t.TempDir(), "assets.csv")
	rows := []AssetRow{
		{Host: "10.0.0.5", Port: 8080, Service: "http", Title: "后台, 管理", Tech: "Nginx/1.24", URL: "http://10.0.0.5:8080/"},
		{Host: "10.0.0.5", Port: 6379, Service: "redis", Title: "=cmd|' /C calc'!A0"},
	}
	if err := WriteAssetsCSV(path, rows); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	recs, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 {
		t.Fatalf("行数 %d，期望 3（表头 + 2 行）", len(recs))
	}
	if recs[0][0] != "host" || recs[0][1] != "port" {
		t.Fatalf("表头不对: %v", recs[0])
	}
	// 逗号必须被正确转义成单个单元格
	if recs[1][3] != "后台, 管理" {
		t.Fatalf("含逗号的 title 解析错误: %v", recs[1])
	}
	// 公式注入必须被中和
	if recs[2][3] != "'=cmd|' /C calc'!A0" {
		t.Fatalf("公式注入未中和: %q", recs[2][3])
	}
}
