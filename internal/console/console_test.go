package console

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"Lscan/internal/ledger"
	"Lscan/internal/logging"
	"Lscan/internal/plugin"
)

func newTestServer(t *testing.T) (*Server, *ledger.DB) {
	return newTestServerWithPocs(t, "testdata-none")
}

func newTestServerWithPocs(t *testing.T, pocDir string) (*Server, *ledger.DB) {
	t.Helper()
	db, err := ledger.Open(filepath.Join(t.TempDir(), "console.db"))
	if err != nil {
		t.Fatalf("打开台账失败: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	log := logging.New(1, true, true)
	t.Cleanup(log.Close)
	srv, err := New(Options{Ledger: db, Addr: "127.0.0.1:0", Log: log, Password: "test-pass", PocDir: pocDir})
	if err != nil {
		t.Fatalf("构造控制台失败: %v", err)
	}
	t.Cleanup(srv.Close)
	return srv, db
}

func tokenOf(t *testing.T, srv *Server) string {
	t.Helper()
	tok, _ := srv.signJWT("admin", time.Hour)
	return tok
}

// do 发一个带 Bearer 会话的请求；返回 recorder 与解析后的 JSON（非 JSON 响应为空 map）
func do(t *testing.T, srv *Server, method, path string, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Header.Set("Authorization", "Bearer "+tokenOf(t, srv))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	out := map[string]any{}
	if ct := rec.Header().Get("Content-Type"); strings.Contains(ct, "application/json") {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec, out
}

// seed 造一条已完成任务 + 两条命中（critical 漏洞 + high 弱口令）
func seed(t *testing.T, db *ledger.DB) (int64, int64) {
	t.Helper()
	task, err := db.CreateTask("seeded", "lscan -h 10.0.0.5", "10.0.0.5", "info")
	if err != nil {
		t.Fatalf("建任务失败: %v", err)
	}
	if err := db.StartTask(task.ID); err != nil {
		t.Fatalf("置运行中失败: %v", err)
	}
	crit, _, err := db.Record(task.ID, plugin.Result{
		Target: "10.0.0.5", Port: 8080, Plugin: "poc", Kind: plugin.KindVuln,
		Severity: plugin.SeverityCritical, Title: "Actuator env 泄露",
		Detail: "GET /actuator/env -> 200",
		Data: map[string]any{
			"request":  "GET /actuator/env HTTP/1.1\r\nHost: 10.0.0.5:8080\r\n",
			"response": "HTTP/1.1 200 OK\r\n\r\n{\"activeProfiles\":[]}",
		},
		Time: time.Now(),
	})
	if err != nil {
		t.Fatalf("写台账失败: %v", err)
	}
	if _, _, err := db.Record(task.ID, plugin.Result{
		Target: "10.0.0.5", Port: 22, Plugin: "ssh", Kind: plugin.KindAuth,
		Severity: plugin.SeverityHigh, Title: "SSH 弱口令", Time: time.Now(),
	}); err != nil {
		t.Fatalf("写台账失败: %v", err)
	}
	if err := db.FinishTask(task.ID, ledger.TaskDone, "", 1, 1, 2, 2); err != nil {
		t.Fatalf("收尾失败: %v", err)
	}
	if err := db.SaveTaskLog(task.ID, "[INFO] 开始端口扫描\n[INFO] 命中 2 条"); err != nil {
		t.Fatalf("保存日志失败: %v", err)
	}
	return task.ID, crit
}

// ---------------------------------------------------------------- 页面与静态资源

func TestIndexAndAssets(t *testing.T) {
	srv, _ := newTestServer(t)

	// /console 合并进单一界面：302 回 /
	req := httptest.NewRequest(http.MethodGet, "/console", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/" {
		t.Fatalf("/console 应 302 到 /，实际 %d → %q", rec.Code, rec.Header().Get("Location"))
	}

	rec, _ = do(t, srv, http.MethodGet, "/", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("首页状态码 %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "/app.js") || !strings.Contains(body, "/app.css") {
		t.Fatal("首页应引用内置 /app.js 与 /app.css")
	}
	// 前端必须自包含：不允许外链脚本/样式/字体，保证断网可用
	for _, bad := range []string{`src="http`, `href="http`, `url(http`} {
		if strings.Contains(body, bad) {
			t.Fatalf("首页不应引用外部资源: %s", bad)
		}
	}

	for _, p := range []string{"/app.css", "/app.js", "/favicon.svg", "/fonts/geist.woff2"} {
		rec, _ := do(t, srv, http.MethodGet, p, "")
		if rec.Code != http.StatusOK || rec.Body.Len() == 0 {
			t.Fatalf("%s 静态资源异常: %d", p, rec.Code)
		}
	}

	// 单页应用不认识的路径给 404（而不是把 HTML 当资源返回）
	rec, _ = do(t, srv, http.MethodGet, "/nope", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("未知路径应 404，实际 %d", rec.Code)
	}
}

// ---------------------------------------------------------------- 会话

func TestAuthLoginAndCookie(t *testing.T) {
	srv, _ := newTestServer(t)

	// 未登录访问业务接口：401
	req := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("未登录应 401，实际 %d", rec.Code)
	}

	// 探活免登录
	req = httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/health 应免登录，实际 %d", rec.Code)
	}

	// 错误密码
	req = httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"password":"bad"}`))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("错误密码应 401，实际 %d", rec.Code)
	}

	// 正确密码 → cookie + token
	req = httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(`{"password":"test-pass"}`))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("登录失败: %d %s", rec.Code, rec.Body.String())
	}
	var lr loginResp
	if err := json.Unmarshal(rec.Body.Bytes(), &lr); err != nil || lr.Token == "" {
		t.Fatalf("登录响应缺少 token: %s", rec.Body.String())
	}
	if _, err := srv.verifyJWT(lr.Token); err != nil {
		t.Fatalf("token 校验失败: %v", err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != sessionCookie || !cookies[0].HttpOnly {
		t.Fatalf("登录应下发 HttpOnly 会话 Cookie，实际 %+v", cookies)
	}

	// 只带 Cookie 也应通过
	req = httptest.NewRequest(http.MethodGet, "/api/me", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Cookie 会话应可用，实际 %d", rec.Code)
	}
}

// ---------------------------------------------------------------- 概览 / 任务 / 台账

func TestOverviewTasksAndFindings(t *testing.T) {
	srv, db := newTestServer(t)
	taskID, critID := seed(t, db)

	rec, ov := do(t, srv, http.MethodGet, "/api/overview", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("overview 状态码 %d", rec.Code)
	}
	st, _ := ov["stats"].(map[string]any)
	if st == nil {
		t.Fatalf("overview 缺少 stats: %+v", ov)
	}
	if st["tasks"].(float64) != 1 || st["findings"].(float64) != 2 || st["occurrences"].(float64) != 2 {
		t.Fatalf("overview 统计不对: %+v", st)
	}
	if st["open"].(float64) != 2 {
		t.Fatalf("待处理数不对: %+v", st)
	}
	if _, ok := ov["poc_total"]; !ok {
		t.Fatalf("overview 应带 poc_total: %+v", ov)
	}

	// 任务列表：状态与进度字段齐全
	rec, list := do(t, srv, http.MethodGet, "/api/tasks", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/tasks 异常: %d", rec.Code)
	}
	items := list["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("任务列表应有一条: %+v", list)
	}
	first := items[0].(map[string]any)
	if first["status"] != "done" || first["percent"].(float64) != 100 {
		t.Fatalf("任务字段不对: %+v", first)
	}

	// 任务详情：命中 + 日志回放
	rec, detail := do(t, srv, http.MethodGet, "/api/tasks/"+itoa(taskID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("任务详情失败: %d", rec.Code)
	}
	if got := detail["findings"].([]any); len(got) != 2 {
		t.Fatalf("任务详情命中数不对: %d", len(got))
	}
	if live, _ := detail["live"].(bool); live {
		t.Fatal("已完成的任务不应处于 live")
	}
	if logs, _ := detail["logs"].([]any); len(logs) != 2 {
		t.Fatalf("任务结束后日志应从台账回放，实际 %+v", detail["logs"])
	}

	// 台账过滤
	rec, flist := do(t, srv, http.MethodGet, "/api/findings?severity=critical", "")
	if rec.Code != http.StatusOK || flist["total"].(float64) != 1 {
		t.Fatalf("按级别过滤失败: %d %+v", rec.Code, flist)
	}
	row := flist["items"].([]any)[0].(map[string]any)
	if row["title"] != "Actuator env 泄露" {
		t.Fatalf("命中内容不对: %+v", row)
	}

	// 台账详情带证据
	rec, fdetail := do(t, srv, http.MethodGet, "/api/findings/"+itoa(critID), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("台账详情失败: %d", rec.Code)
	}
	occ := fdetail["occurrences"].([]any)
	if len(occ) != 1 {
		t.Fatalf("台账详情出现记录数不对: %d", len(occ))
	}
	res := occ[0].(map[string]any)["result"].(map[string]any)
	data := res["data"].(map[string]any)
	if !strings.Contains(fmt.Sprint(data["request"]), "actuator/env") {
		t.Fatalf("出现记录应带请求报文: %+v", data)
	}

	// 改状态 → 过滤能查到；非法状态被拒
	rec, _ = do(t, srv, http.MethodPost, "/api/findings/"+itoa(critID)+"/status",
		`{"status":"confirmed","note":"已确认，等下个窗口修"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("改状态失败: %d %s", rec.Code, rec.Body.String())
	}
	rec, flist = do(t, srv, http.MethodGet, "/api/findings?status=confirmed", "")
	if rec.Code != http.StatusOK || flist["total"].(float64) != 1 {
		t.Fatalf("按状态过滤失败: %d %+v", rec.Code, flist)
	}
	rec, _ = do(t, srv, http.MethodPost, "/api/findings/"+itoa(critID)+"/status", `{"status":"oops"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法状态应 400，实际 %d", rec.Code)
	}

	// 导出
	rec, _ = do(t, srv, http.MethodGet, "/api/tasks/"+itoa(taskID)+"/report.html", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Actuator env 泄露") {
		t.Fatalf("HTML 报告导出失败: %d", rec.Code)
	}
	rec, _ = do(t, srv, http.MethodGet, "/api/tasks/"+itoa(taskID)+"/results.jsonl", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("JSONL 导出失败: %d", rec.Code)
	}
	if lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n"); len(lines) != 2 {
		t.Fatalf("JSONL 行数应为 2，实际 %d", len(lines))
	}
	rec, _ = do(t, srv, http.MethodGet, "/api/findings/export.csv", "")
	csv := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(csv, "target,port,plugin") || !strings.Contains(csv, "Actuator env 泄露") {
		t.Fatalf("CSV 导出内容不对: %d %s", rec.Code, csv)
	}
}

// ---------------------------------------------------------------- 命中报告

func TestOccurrencesAPI(t *testing.T) {
	srv, db := newTestServer(t)
	taskID, _ := seed(t, db)

	rec, list := do(t, srv, http.MethodGet, "/api/occurrences?size=10", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("命中列表失败: %d", rec.Code)
	}
	if list["total"].(float64) != 2 || len(list["items"].([]any)) != 2 {
		t.Fatalf("命中列表条数不对: %+v", list)
	}
	first := list["items"].([]any)[0].(map[string]any)
	if first["task_id"].(float64) != float64(taskID) {
		t.Fatalf("命中的任务号不对: %+v", first)
	}

	// 按级别过滤
	rec, list = do(t, srv, http.MethodGet, "/api/occurrences?severity=high", "")
	if rec.Code != http.StatusOK || list["total"].(float64) != 1 {
		t.Fatalf("按级别过滤命中失败: %+v", list)
	}

	// 关键字过滤（目标/标题/插件/详情）
	rec, list = do(t, srv, http.MethodGet, "/api/occurrences?q=actuator", "")
	if rec.Code != http.StatusOK || list["total"].(float64) != 1 {
		t.Fatalf("关键字过滤命中失败: %+v", list)
	}

	// 单条证据
	id := list["items"].([]any)[0].(map[string]any)["id"].(float64)
	rec, detail := do(t, srv, http.MethodGet, "/api/occurrences/"+fmt.Sprint(int64(id)), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("命中详情失败: %d", rec.Code)
	}
	if !strings.Contains(fmt.Sprint(detail["request"]), "actuator/env") {
		t.Fatalf("命中详情缺少请求报文: %+v", detail["request"])
	}
	if !strings.Contains(fmt.Sprint(detail["response"]), "200 OK") {
		t.Fatalf("命中详情缺少响应报文: %+v", detail["response"])
	}

	rec, _ = do(t, srv, http.MethodGet, "/api/occurrences/999999", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在的命中应 404，实际 %d", rec.Code)
	}
}

// ---------------------------------------------------------------- 漏洞库

func TestPocsAPI(t *testing.T) {
	// 用仓库里的一个真实 PoC 造小目录，避免加载全量规则
	src := filepath.Join("..", "..", "pocs", "disclosure", "env-file.yaml")
	if _, err := os.Stat(src); err != nil {
		t.Skipf("样例 PoC 不存在，跳过: %v", err)
	}
	dir := t.TempDir()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("读样例 PoC 失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "env-file.yaml"), b, 0o644); err != nil {
		t.Fatalf("写样例 PoC 失败: %v", err)
	}

	srv, _ := newTestServerWithPocs(t, dir)

	rec, list := do(t, srv, http.MethodGet, "/api/pocs?size=10", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("漏洞库列表失败: %d", rec.Code)
	}
	if list["total"].(float64) != 1 {
		t.Fatalf("漏洞库条数不对: %+v", list)
	}
	item := list["items"].([]any)[0].(map[string]any)
	id := fmt.Sprint(item["id"])
	if id == "" || item["name"] == "" || item["severity"] == "" {
		t.Fatalf("PoC 字段不全: %+v", item)
	}

	rec, stats := do(t, srv, http.MethodGet, "/api/pocs/stats", "")
	if rec.Code != http.StatusOK || stats["total"].(float64) != 1 {
		t.Fatalf("漏洞库统计不对: %d %+v", rec.Code, stats)
	}

	rec, detail := do(t, srv, http.MethodGet, "/api/pocs/"+id, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("PoC 详情失败: %d", rec.Code)
	}
	if !strings.Contains(fmt.Sprint(detail["yaml"]), "id:") {
		t.Fatalf("PoC 详情应带 YAML 原文: %+v", detail["yaml"])
	}

	// 关键字与级别过滤
	rec, list = do(t, srv, http.MethodGet, "/api/pocs?q=env&severity=medium,high,low,critical,info", "")
	if rec.Code != http.StatusOK || list["total"].(float64) != 1 {
		t.Fatalf("PoC 过滤失败: %+v", list)
	}
	rec, list = do(t, srv, http.MethodGet, "/api/pocs?q=不存在的关键字", "")
	if rec.Code != http.StatusOK || list["total"].(float64) != 0 {
		t.Fatalf("PoC 过滤应为空: %+v", list)
	}
}

// ---------------------------------------------------------------- 提交校验

func TestTaskCreateValidation(t *testing.T) {
	srv, _ := newTestServer(t)

	cases := []struct {
		name string
		body string
		code int
		msg  string
	}{
		{"空目标", `{"targets":""}`, http.StatusBadRequest, "目标"},
		{"目标像 flag", `{"targets":"-np"}`, http.StatusBadRequest, "-"},
		{"未知模式", `{"targets":"10.0.0.5","mode":"bogus"}`, http.StatusBadRequest, "模式"},
		{"坏 JSON", `{`, http.StatusBadRequest, "JSON"},
	}
	for _, c := range cases {
		rec, out := do(t, srv, http.MethodPost, "/api/tasks", c.body)
		if rec.Code != c.code {
			t.Fatalf("%s: 期望 %d 实际 %d", c.name, c.code, rec.Code)
		}
		msg, _ := out["error"].(string)
		if !strings.Contains(msg, c.msg) {
			t.Fatalf("%s: 错误信息不含 %q: %q", c.name, c.msg, msg)
		}
	}

	// 不存在的任务
	rec, _ := do(t, srv, http.MethodGet, "/api/tasks/999", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("不存在的任务应 404，实际 %d", rec.Code)
	}

	// 未知接口明确 404 JSON（前端不会把 HTML 当 JSON）
	rec, out := do(t, srv, http.MethodGet, "/api/nope", "")
	if rec.Code != http.StatusNotFound || out["error"] == nil {
		t.Fatalf("未知接口应 404 JSON，实际 %d %+v", rec.Code, out)
	}
}

// ---------------------------------------------------------------- 参数拼装

func TestScanRequestArgv(t *testing.T) {
	cases := []struct {
		name string
		req  ScanRequest
		want []string
		bad  bool
	}{
		{
			name: "信息收集默认",
			req:  ScanRequest{Targets: "10.0.0.0/24\n10.0.0.5:8080", Ports: "80,443"},
			want: []string{"-h", "10.0.0.0/24,10.0.0.5:8080", "-p", "80,443", "-no-color", "-o=", "-json="},
		},
		{
			name: "攻击验证 + 限速",
			req:  ScanRequest{Targets: "10.0.0.5", Mode: "attack", Rate: 100, NoProbe: true, AllPorts: true},
			want: []string{"-h", "10.0.0.5", "-satt", "-rate", "100", "-np", "-apon", "-no-color", "-o=", "-json="},
		},
		{
			name: "单插件模式",
			req:  ScanRequest{Targets: "10.0.0.5", Mode: "single", Module: "ssh,redis", Exclude: "rdp"},
			want: []string{"-h", "10.0.0.5", "-m", "ssh,redis", "-nm", "rdp", "-no-color", "-o=", "-json="},
		},
		{
			name: "只有 URL",
			req:  ScanRequest{URLs: "http://10.0.0.5:8080", PocSev: "high"},
			want: []string{"-u", "http://10.0.0.5:8080", "-pocsev", "high", "-no-color", "-o=", "-json="},
		},
		{name: "无目标", req: ScanRequest{}, bad: true},
		{name: "目标带 flag", req: ScanRequest{Targets: "-satt"}, bad: true},
		{name: "未知模式", req: ScanRequest{Targets: "1.1.1.1", Mode: "zzz"}, bad: true},
	}

	for _, c := range cases {
		got, err := c.req.Argv()
		if c.bad {
			if err == nil {
				t.Fatalf("%s: 期望报错，实际通过: %v", c.name, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: 意外错误 %v", c.name, err)
		}
		if strings.Join(got, " ") != strings.Join(c.want, " ") {
			t.Fatalf("%s:\n got %v\nwant %v", c.name, got, c.want)
		}
	}
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }
