package ledger

import (
	"path/filepath"
	"testing"
	"time"

	"Lscan/internal/plugin"
)

// 资产记录：同一任务重复上报不涨 hits、不重复记扫描；跨任务聚合首末时间与次数
func TestRecordAssetDedupesPerTask(t *testing.T) {
	db := openTestDB(t)

	t1, err := db.CreateTask("一次扫描", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	t2, err := db.CreateTask("二次扫描", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}

	// 端口扫描先写服务名，webtitle 再补标题：同一个任务里两次上报应合成一行
	if err := db.RecordAsset(t1.ID, "10.0.0.5", 8080, "http-alt", ""); err != nil {
		t.Fatalf("写资产失败: %v", err)
	}
	if err := db.RecordAsset(t1.ID, "10.0.0.5", 8080, "http-alt", "后台管理登录"); err != nil {
		t.Fatalf("写资产失败: %v", err)
	}
	list, total, sum, err := db.Assets(AssetFilter{})
	if err != nil {
		t.Fatalf("查资产失败: %v", err)
	}
	if total != 1 || len(list) != 1 {
		t.Fatalf("同一端口应只有一条资产: total=%d list=%+v", total, list)
	}
	a := list[0]
	if a.Hits != 1 {
		t.Fatalf("同一次扫描不应累加 hits: %+v", a)
	}
	if a.Title != "后台管理登录" || a.Service != "http-alt" {
		t.Fatalf("标题/服务应被补全: %+v", a)
	}
	if a.FirstTaskID != t1.ID || a.LastTaskID != t1.ID {
		t.Fatalf("首末任务不对: %+v", a)
	}
	if sum.Total != 1 || sum.Hosts != 1 || sum.Ports != 1 {
		t.Fatalf("概览不对: %+v", sum)
	}
	if len(sum.ByService) != 1 || sum.ByService[0].Name != "http-alt" {
		t.Fatalf("服务分布不对: %+v", sum.ByService)
	}

	// 第二次扫描再看到：hits+1，last_task 前进，空 service/title 不覆盖旧值
	time.Sleep(2 * time.Millisecond)
	if err := db.RecordAsset(t2.ID, "10.0.0.5", 8080, "", ""); err != nil {
		t.Fatalf("写资产失败: %v", err)
	}
	list, _, _, err = db.Assets(AssetFilter{})
	if err != nil {
		t.Fatalf("查资产失败: %v", err)
	}
	a = list[0]
	if a.Hits != 2 || a.LastTaskID != t2.ID || a.FirstTaskID != t1.ID {
		t.Fatalf("跨任务聚合不对: %+v", a)
	}
	if a.Service != "http-alt" || a.Title != "后台管理登录" {
		t.Fatalf("空值不应覆盖已有标识: %+v", a)
	}
	if !a.LastSeen.After(a.FirstSeen) {
		t.Fatalf("最近发现应晚于首次发现: %v vs %v", a.LastSeen, a.FirstSeen)
	}

	// 任务维度：两次扫描各自都能看到这个端口
	for _, id := range []int64{t1.ID, t2.ID} {
		got, err := db.TaskAssets(id)
		if err != nil || len(got) != 1 {
			t.Fatalf("任务 #%d 的资产应有一条: %v %+v", id, err, got)
		}
		if got[0].Host != "10.0.0.5" || got[0].Port != 8080 || got[0].Title != "后台管理登录" {
			t.Fatalf("任务 #%d 的资产内容不对: %+v", id, got[0])
		}
	}
}

// 资产过滤：关键字、端口、项目、任务
func TestAssetFilters(t *testing.T) {
	db := openTestDB(t)

	p, err := db.CreateProject("办公网", "", "10.0.0.0/24")
	if err != nil {
		t.Fatalf("建项目失败: %v", err)
	}
	t1, err := db.CreateTaskIn(p.ID, "扫办公网", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	t2, err := db.CreateTask("未分组任务", "lscan -h 10.0.0.6", "10.0.0.6", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}

	for _, a := range []struct {
		task    int64
		host    string
		port    int
		service string
		title   string
	}{
		{t1.ID, "10.0.0.5", 22, "ssh", ""},
		{t1.ID, "10.0.0.5", 80, "http", "nginx 默认页"},
		{t2.ID, "10.0.0.6", 6379, "redis", ""},
	} {
		if err := db.RecordAsset(a.task, a.host, a.port, a.service, a.title); err != nil {
			t.Fatalf("写资产失败: %v", err)
		}
	}

	cases := []struct {
		name string
		f    AssetFilter
		want int
	}{
		{"全部", AssetFilter{}, 3},
		{"按项目", AssetFilter{ProjectID: p.ID}, 2},
		{"未分组", AssetFilter{ProjectID: -1}, 1},
		{"按任务", AssetFilter{TaskID: t2.ID}, 1},
		{"按服务", AssetFilter{Service: "redis"}, 1},
		{"关键字主机", AssetFilter{Query: "10.0.0.5"}, 2},
		{"关键字标题", AssetFilter{Query: "nginx"}, 1},
		{"关键字端口", AssetFilter{Query: "6379"}, 1},
	}
	for _, c := range cases {
		list, total, _, err := db.Assets(c.f)
		if err != nil {
			t.Fatalf("%s: 查询失败: %v", c.name, err)
		}
		if total != c.want || len(list) != c.want {
			t.Fatalf("%s: 期望 %d 条，实际 total=%d list=%d", c.name, c.want, total, len(list))
		}
	}

	// 排序：按端口升序
	list, _, _, err := db.Assets(AssetFilter{SortBy: "port"})
	if err != nil {
		t.Fatalf("排序查询失败: %v", err)
	}
	if list[0].Port != 22 || list[1].Port != 80 || list[2].Port != 6379 {
		t.Fatalf("按端口排序不对: %+v", []int{list[0].Port, list[1].Port, list[2].Port})
	}

	// 非法输入直接忽略，不产生垃圾行
	if err := db.RecordAsset(t1.ID, "", 0, "", ""); err != nil {
		t.Fatalf("空资产应被忽略: %v", err)
	}
	if _, total, _, _ := db.Assets(AssetFilter{}); total != 3 {
		t.Fatalf("空资产不应落库，实际 %d 条", total)
	}
}

// 删任务：只剩这次任务见过的资产一起删，别处也见过的按剩余扫描重算
func TestDeleteTaskPrunesAssets(t *testing.T) {
	db := openTestDB(t)

	t1, err := db.CreateTask("一次扫描", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	t2, err := db.CreateTask("二次扫描", "lscan -h 10.0.0.5,10.0.0.6", "10.0.0.5,10.0.0.6", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	_ = db.RecordAsset(t1.ID, "10.0.0.5", 80, "http", "旧标题")
	_ = db.RecordAsset(t2.ID, "10.0.0.5", 80, "http", "新标题")
	_ = db.RecordAsset(t2.ID, "10.0.0.6", 22, "ssh", "")

	if err := db.DeleteTask(t1.ID); err != nil {
		t.Fatalf("删任务失败: %v", err)
	}
	list, total, _, err := db.Assets(AssetFilter{})
	if err != nil {
		t.Fatalf("查资产失败: %v", err)
	}
	if total != 2 || len(list) != 2 {
		t.Fatalf("删任务后应剩 2 条资产: %+v", list)
	}
	for _, a := range list {
		if a.Host == "10.0.0.5" && a.Port == 80 {
			if a.Hits != 1 || a.FirstTaskID != t2.ID || a.LastTaskID != t2.ID {
				t.Fatalf("共享资产应按剩余扫描重算: %+v", a)
			}
			if a.Title != "新标题" {
				t.Fatalf("标题应取剩余记录里的最近非空值: %+v", a)
			}
		}
	}

	// 再删第二次扫描：资产全清（不留孤儿）
	if err := db.DeleteTask(t2.ID); err != nil {
		t.Fatalf("删任务失败: %v", err)
	}
	if _, total, _, _ := db.Assets(AssetFilter{}); total != 0 {
		t.Fatalf("任务都删掉后资产应为空，实际 %d 条", total)
	}
	if got, err := db.TaskAssets(t1.ID); err != nil || len(got) != 0 {
		t.Fatalf("已删任务的资产应为空: %v %+v", err, got)
	}
}

// 老台账升级：没有资产记录时用 findings 回填一次（findings 存在 ⇒ 端口当时开着）
func TestOpenBackfillsAssetsFromFindings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("打开台账失败: %v", err)
	}
	task, err := db.CreateTask("老任务", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	if _, _, err := db.Record(task.ID, plugin.Result{
		Target: "http://10.0.0.5:8080/login", Port: 8080, Plugin: "poc",
		Kind: plugin.KindVuln, Severity: plugin.SeverityHigh, Title: "后台未授权",
		Data: map[string]any{"request": "GET /login"},
	}); err != nil {
		t.Fatalf("写命中失败: %v", err)
	}
	// 模拟"升级前的老台账"：命中已经有，但没有资产表内容
	if _, err := db.db.Exec(`DELETE FROM asset_scans`); err != nil {
		t.Fatalf("清资产失败: %v", err)
	}
	if _, err := db.db.Exec(`DELETE FROM assets`); err != nil {
		t.Fatalf("清资产失败: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("关闭台账失败: %v", err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("重新打开台账失败: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	list, total, _, err := reopened.Assets(AssetFilter{})
	if err != nil {
		t.Fatalf("查资产失败: %v", err)
	}
	if total != 1 || len(list) != 1 {
		t.Fatalf("应从命中回填 1 条资产: %+v", list)
	}
	a := list[0]
	if a.Host != "10.0.0.5" || a.Port != 8080 {
		t.Fatalf("回填的资产身份不对: %+v", a)
	}
	if a.Service == "" {
		t.Fatalf("回填应带上端口默认服务: %+v", a)
	}
	if a.LastTaskID != task.ID || a.Hits != 1 {
		t.Fatalf("回填的聚合字段不对: %+v", a)
	}
}
