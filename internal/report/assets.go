package report

import (
	"encoding/csv"
	"os"
	"strconv"
	"strings"
)

// AssetRow 一行资产：一台主机的一个开放端口。
//
// 与控制台台账的 assets 表同语义，但 CLI 单次扫描没有台账时也能拿到这份清单
// （-assets out.csv），方便直接贴进表格或喂给别的工具。
type AssetRow struct {
	Host    string
	Port    int
	Service string
	Title   string
	Tech    string
	URL     string
}

// WriteAssetsCSV 输出资产清单 CSV（-assets）。
//
// 列：host,port,service,title,tech,url。
// 单元格按 RFC 4180 转义，并对以 = + - @ 开头的内容加单引号前缀：title / tech
// 来自被扫描目标，不中和的话用 Excel 打开就是公式注入。
func WriteAssetsCSV(path string, rows []AssetRow) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	defer w.Flush()
	if err := w.Write([]string{"host", "port", "service", "title", "tech", "url"}); err != nil {
		return err
	}
	for _, r := range rows {
		rec := []string{
			r.Host,
			strconv.Itoa(r.Port),
			r.Service,
			r.Title,
			r.Tech,
			r.URL,
		}
		for i := range rec {
			rec[i] = csvSafe(rec[i])
		}
		if err := w.Write(rec); err != nil {
			return err
		}
	}
	return w.Error()
}

// csvSafe 中和 CSV 公式注入（与 console.csvEscape 同口径）。
func csvSafe(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}
