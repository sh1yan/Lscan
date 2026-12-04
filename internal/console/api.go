package console

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"Lscan/internal/engine"
	"Lscan/internal/ledger"
	"Lscan/internal/plugin"
	"Lscan/internal/version"
)

// 本文件是控制台对前端的唯一数据契约：形状按「页面要用什么」定，不模仿任何外部产品。
//
//	/api/overview         统计摘要（台账 Stats + 资产概览 + 运行中 + 漏洞库条数）
//	/api/tasks            任务（含内存实时进度）
//	/api/assets           资产发现（开放端口清单，可按项目/任务/关键字过滤）
//	/api/occurrences      命中（每条证据一条，可按任务/级别/关键字过滤）
//	/api/findings         台账（按身份去重，可改状态）
//	/api/pocs             漏洞库（本地 PoC 清单）

// ---------------------------------------------------------------- 实例信息 / 概览

func (s *Server) handleMeta(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":       version.Version,
		"db_path":       s.led.Path(),
		"poc_dir":       s.pocDir,
		"poc_total":     len(s.pocList()),
		"base_url":      s.baseURL,
		"instance_id":   s.instanceID,
		"started_at":    s.start,
		"uptime_sec":    int(time.Since(s.start).Seconds()),
		"running_tasks": s.mgr.RunningCount(),
		"projects":      s.projectCount(),
		"schedules":     s.scheduleCount(),
	})
}

// handleHealth 免登录探活。
//
// 只回 {"ok":true}：这个接口不需要认证，把版本号、运行时长、正在跑几个任务
// 报给任何人都是在替对方做指纹与情报收集；要这些信息请登录后看 /api/me。
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleSession 免登录的会话探活：只回答「当前请求带没带有效会话」。
//
// 前端首屏用它决定显示登录页还是加载数据，避免未登录时先请求 /api/me 拿到 401，
// 在浏览器控制台留下一条红色网络错误（功能正常，但属于噪音）。
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": s.authed(r)})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	st, err := s.led.Stats()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// 运行中的任务数以内存为准（台账里的 running 在进程重启后会被收尾）
	st.Running = s.mgr.RunningCount()
	resp := map[string]any{
		"stats":      st,
		"poc_total":  len(s.pocList()),
		"projects":   s.projectCount(),
		"schedules":  s.scheduleCount(),
		"uptime_sec": int(time.Since(s.start).Seconds()),
	}
	// 资产概览取不到（老库/驱动缺失）不影响概览页其它数据
	if sum, err := s.led.AssetSummary(); err == nil {
		resp["assets"] = sum
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---------------------------------------------------------------- 任务

// taskView 任务 + 实时进度 + 耗时，够列表和详情共用
type taskView struct {
	ID          int64      `json:"id"`
	ProjectID   int64      `json:"project_id"`
	ProjectName string     `json:"project_name,omitempty"`
	Name        string     `json:"name"`
	Command     string     `json:"command"`
	Targets     string     `json:"targets"`
	Mode        string     `json:"mode"`
	Status      string     `json:"status"`
	Error       string     `json:"error,omitempty"`
	Hosts       int        `json:"hosts"`
	Alive       int        `json:"alive"`
	Ports       int        `json:"ports"`
	Findings    int        `json:"findings"`
	Plugins     int        `json:"plugins"`
	Percent     int        `json:"percent"`
	Live        bool       `json:"live"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	DurationSec float64    `json:"duration_sec"`
}

func (s *Server) taskViewOf(t ledger.Task) taskView { return s.taskViewOfWith(t, nil) }

// taskViewOfWith 列表场景传入项目名映射，避免每条任务一次查询
func (s *Server) taskViewOfWith(t ledger.Task, names map[int64]string) taskView {
	v := taskView{
		ID:        t.ID,
		ProjectID: t.ProjectID,
		Name:      t.Name,
		Command:   t.Command,
		Targets:   t.Targets,
		Mode:      t.Mode,
		Status:    t.Status,
		Error:     t.Error,
		Hosts:     t.Hosts,
		Alive:     t.Alive,
		Ports:     t.Ports,
		Findings:  t.Findings,
		StartedAt: t.StartedAt,
	}
	if !t.FinishedAt.IsZero() {
		fin := t.FinishedAt
		v.FinishedAt = &fin
		v.DurationSec = t.FinishedAt.Sub(t.StartedAt).Seconds()
	} else {
		v.DurationSec = time.Since(t.StartedAt).Seconds()
	}
	if p, ok := s.mgr.Progress(t.ID); ok {
		v.Live = true
		v.Hosts, v.Alive, v.Ports, v.Findings = p.Hosts, p.Alive, p.Ports, p.Findings
		v.Plugins = p.Plugins
		v.Percent = livePercent(p)
	} else {
		// 已结束的任务：正常完成按 100%；失败/停止没有可靠分母，用 -1 表示「进度未知」，
		// 页面据此显示 "—"，免得读成"跑完了"。
		switch t.Status {
		case ledger.TaskFailed, ledger.TaskStopped:
			v.Percent = -1
		default:
			v.Percent = 100
		}
	}
	if t.ProjectID > 0 {
		if n, ok := names[t.ProjectID]; ok {
			v.ProjectName = n
		} else if p, err := s.led.Project(t.ProjectID); err == nil {
			v.ProjectName = p.Name
		}
	}
	return v
}

// projectNames 项目 ID → 名称（列表页一次性取，避免逐行查询）
func (s *Server) projectNames() map[int64]string {
	list, err := s.led.Projects()
	if err != nil {
		return nil
	}
	out := make(map[int64]string, len(list))
	for _, p := range list {
		out[p.ID] = p.Name
	}
	return out
}

func (s *Server) projectCount() int {
	list, err := s.led.Projects()
	if err != nil {
		return 0
	}
	return len(list)
}

// livePercent 运行中任务的进度估计。
//
// Lscan 的目标数 × 插件数在开跑前不固定（取决于存活探测与指纹结果），没有精确分母，
// 因此用「阶段地板 + 已完成插件数 + 命中数」的单调估计，封顶 96%，避免假精确。
func livePercent(p engine.Progress) int {
	pct := 8 + int(float64(p.Plugins)*0.6) + int(float64(p.Findings)*1.2)
	if pct > 96 {
		pct = 96
	}
	if pct < 1 {
		pct = 1
	}
	return pct
}

// tasksList 任务列表视图。project：>0 只看该项目；-1 = 未分组；缺省/0 = 全部。
// keyword 由 SQL 过滤（与 CountTasksFiltered 同源，保证"共 N 条"与列表一致）。
func (s *Server) tasksList(projectID int64, keyword string, limit, offset int) ([]taskView, error) {
	tasks, err := s.led.TasksPage(projectID, keyword, limit, offset)
	if err != nil {
		return nil, err
	}
	names := s.projectNames()
	out := make([]taskView, 0, len(tasks))
	for _, t := range tasks {
		out = append(out, s.taskViewOfWith(t, names))
	}
	return out, nil
}

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		q := r.URL.Query()
		projectID, _ := strconv.ParseInt(q.Get("project"), 10, 64)
		// 关键字在服务端过滤：前端本地过滤只能过滤"当前这一页"，
		// 一旦分页就会搜不到后面的任务。
		keyword := strings.TrimSpace(q.Get("q"))
		// size 上限 200：任务行比命中行重得多（每行都带命令与进度）。
		size := pageSizeOf(q, 50, 200)
		// 兼容老调用方：早先只认 ?limit=（前端写死 200）。没有 size 时按 limit 取，
		// 避免脚本升级后端后"突然只拿到 50 条"。
		if q.Get("size") == "" {
			if lim := atoiDefault(q.Get("limit"), 0); lim > 0 {
				size = lim
				if size > 200 {
					size = 200
				}
			}
		}
		page := atoiDefault(q.Get("page"), 0)
		if page < 0 {
			page = 0
		}
		list, err := s.tasksList(projectID, keyword, size, page*size)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		total, err := s.led.CountTasksFiltered(projectID, keyword)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"items":         list,
			"total":         total,
			"page":          page,
			"size":          size,
			"running_tasks": s.mgr.RunningCount(),
			"project":       projectID,
		})
	case http.MethodPost:
		var req ScanRequest
		if err := decodeJSON(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		task, err := s.mgr.Start(req)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, s.taskViewOf(*task))
	default:
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET/POST")
	}
}

func (s *Server) handleTaskItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/tasks/")
	idStr, action := rest, ""
	if i := strings.Index(rest, "/"); i >= 0 {
		idStr, action = rest[:i], rest[i+1:]
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务 ID 非法")
		return
	}

	switch {
	case action == "" && r.Method == http.MethodGet:
		s.handleTaskDetail(w, id)
	case action == "" && r.Method == http.MethodDelete:
		s.handleTaskDelete(w, id)
	case action == "stop" && r.Method == http.MethodPost:
		if err := s.mgr.Stop(id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case action == "project" && r.Method == http.MethodPost:
		s.handleTaskSetProject(w, r, id)
	case action == "report.html" && r.Method == http.MethodGet:
		s.handleTaskReport(w, id)
	case action == "results.jsonl" && r.Method == http.MethodGet:
		s.handleTaskJSONL(w, id)
	default:
		writeErr(w, http.StatusNotFound, "未知的任务接口")
	}
}

func (s *Server) handleTaskDetail(w http.ResponseWriter, id int64) {
	task, err := s.led.Task(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	findings, err := s.led.TaskFindings(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if findings == nil {
		findings = []ledger.Finding{}
	}
	view := s.taskViewOf(*task)
	_, logs, live, stopErr := s.mgr.Snapshot(id)
	if !live && len(logs) == 0 && task.Log != "" {
		// 任务已结束：日志来自台账落库的那份
		logs = strings.Split(task.Log, "\n")
	}
	// 本次扫描发现（或再次看到）的资产：任务抽屉里直接看作这次扫出来哪些端口
	assets, err := s.led.TaskAssets(id)
	if err != nil {
		assets = nil
	}
	if assets == nil {
		assets = []ledger.Asset{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task":     view,
		"logs":     logs,
		"live":     live,
		"stop_err": stopErr,
		"findings": findings,
		"assets":   assets,
	})
}

func (s *Server) handleTaskDelete(w http.ResponseWriter, id int64) {
	if _, err := s.led.Task(id); err != nil {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	// 正在跑的先停再等收尾，否则删掉行之后后台还会继续写出现记录
	if s.mgr.IsRunning(id) {
		if !s.mgr.StopAndWait(id, 15*time.Second) {
			writeErr(w, http.StatusConflict, "任务仍在收尾，请稍后再删")
			return
		}
	}
	if err := s.led.DeleteTask(id); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.log.Info("任务 #%d 已删除", id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleTaskSetProject(w http.ResponseWriter, r *http.Request, id int64) {
	var body struct {
		ProjectID int64 `json:"project_id"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.ProjectID > 0 {
		if _, err := s.led.Project(body.ProjectID); err != nil {
			writeErr(w, http.StatusBadRequest, "项目不存在")
			return
		}
	}
	if err := s.led.SetTaskProject(id, body.ProjectID); err != nil {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	task, err := s.led.Task(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	writeJSON(w, http.StatusOK, s.taskViewOf(*task))
}

func (s *Server) handleTaskReport(w http.ResponseWriter, id int64) {
	task, err := s.led.Task(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	recs, err := s.taskResults(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	data, err := renderHTML(recs, task)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="lscan-task-%d.html"`, id))
	_, _ = w.Write(data)
}

func (s *Server) handleTaskJSONL(w http.ResponseWriter, id int64) {
	if _, err := s.led.Task(id); err != nil {
		writeErr(w, http.StatusNotFound, "任务不存在")
		return
	}
	recs, err := s.taskResults(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="lscan-task-%d.jsonl"`, id))
	enc := json.NewEncoder(w)
	for _, rec := range recs {
		_ = enc.Encode(rec)
	}
}

// ---------------------------------------------------------------- 命中报告

// pageSizeOf 统一分页大小的解析与夹取：默认 def，上限 max，非法值回退 def。
//
// 单独抽出来是因为 occurrences 漏过这件事：ledger 侧把超限值归成默认值，
// 而 offset 按请求原值计算，两边不一致就会翻页丢数据。
func pageSizeOf(q url.Values, def, max int) int {
	n := atoiDefault(q.Get("size"), def)
	if n <= 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

func (s *Server) handleOccurrences(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	q := r.URL.Query()
	// size 必须夹取：ledger.OccurrencesPage 会把 >500 归成 50，而 offset 用的是
	// 未夹取的 size，于是 ?size=600&page=1 会跳过 600 条却只回 50 行——翻页静默丢数据。
	size := pageSizeOf(q, 50, 500)
	taskID, _ := strconv.ParseInt(q.Get("task"), 10, 64)
	sevs, err := severityList(q.Get("severity"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	f := ledger.OccurrenceFilter{
		Keyword:    q.Get("q"),
		Severities: sevs,
		TaskID:     taskID,
		Limit:      size,
		Offset:     atoiDefault(q.Get("page"), 0) * size,
	}
	list, total, err := s.led.OccurrencesPage(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, o := range list {
		items = append(items, map[string]any{
			"id":         o.ID,
			"finding_id": o.FindingID,
			"task_id":    o.TaskID,
			"severity":   o.Severity,
			"target":     o.Result.Target,
			"port":       o.Result.Port,
			"plugin":     o.Result.Plugin,
			"title":      o.Result.Title,
			"detail":     o.Detail,
			"created_at": o.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": total,
		"page":  atoiDefault(q.Get("page"), 0),
		"size":  size,
	})
}

func (s *Server) handleOccurrenceItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, "/api/occurrences/"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "命中 ID 非法")
		return
	}
	o, err := s.led.Occurrence(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "命中记录不存在")
		return
	}
	req, resp := evidenceOf(o.Result)
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         o.ID,
		"task_id":    o.TaskID,
		"target":     o.Result.Target,
		"port":       o.Result.Port,
		"plugin":     o.Result.Plugin,
		"kind":       string(o.Result.Kind),
		"severity":   o.Severity,
		"title":      o.Result.Title,
		"detail":     o.Detail,
		"request":    req,
		"response":   resp,
		"extract":    extractorsOf(o.Result),
		"data":       o.Data,
		"created_at": o.CreatedAt,
	})
}

// evidenceOf 从 Result.Data 里取 HTTP 证据（不同插件键名不同）
func evidenceOf(r plugin.Result) (req, resp string) {
	if r.Data == nil {
		return "", ""
	}
	for _, k := range []string{"request", "raw_request", "req"} {
		if v, ok := r.Data[k].(string); ok && v != "" {
			req = v
			break
		}
	}
	for _, k := range []string{"response", "raw_response", "resp"} {
		if v, ok := r.Data[k].(string); ok && v != "" {
			resp = v
			break
		}
	}
	return req, resp
}

// extractorsOf 把 evidence 之外的标量字段整理成 k=v（页面按表格展示）
func extractorsOf(r plugin.Result) map[string]string {
	out := map[string]string{}
	for k, v := range r.Data {
		switch x := v.(type) {
		case string, bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
			out[k] = fmt.Sprint(x)
		case float64:
			// Data 经过一次 JSON 往返后数字都是 float64，直接 fmt.Sprint 会用 %g：
			// 584400791 变成 "5.84400791e+08"、-168445994 变成 "-1.68445994e+08"。
			// favicon 的 mmh3 几乎必然是 ≥6 位数，复制出去就再也对不上了。
			// 整数值按整数输出，非整数保留原始精度。
			if x == math.Trunc(x) && math.Abs(x) < 1e18 {
				out[k] = strconv.FormatInt(int64(x), 10)
			} else {
				out[k] = strconv.FormatFloat(x, 'f', -1, 64)
			}
		case json.Number:
			out[k] = x.String()
		}
	}
	return out
}

// ---------------------------------------------------------------- 资产发现

// assetFilterFrom 解析资产列表/导出的查询串（列表与 CSV 共用同一套过滤口径）
func assetFilterFrom(r *http.Request) ledger.AssetFilter {
	q := r.URL.Query()
	// size 必须和 ledger 的钳制口径一致（上限 500），并用钳制后的值算 offset：
	// 否则 ?size=600 时后端只回 100 行、offset 却按 600 步进，中间数据永远取不到。
	size := atoiDefault(q.Get("size"), 50)
	if size <= 0 {
		size = 50
	}
	if size > 500 {
		size = 500
	}
	projectID, _ := strconv.ParseInt(q.Get("project"), 10, 64)
	taskID, _ := strconv.ParseInt(q.Get("task"), 10, 64)
	return ledger.AssetFilter{
		Query:     q.Get("q"),
		Service:   q.Get("service"),
		TaskID:    taskID,
		ProjectID: projectID,
		Limit:     size,
		Offset:    atoiDefault(q.Get("page"), 0) * size,
		SortBy:    q.Get("sort"),
	}
}

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	q := r.URL.Query()
	f := assetFilterFrom(r)
	list, total, sum, err := s.led.Assets(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []ledger.Asset{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":   list,
		"total":   total,
		"page":    atoiDefault(q.Get("page"), 0),
		"size":    f.Limit,
		"summary": sum,
	})
}

// exportPageSize 导出时每页拉取的行数。
//
// 台账的列表查询把 limit 钳在 500（见 ledger.Assets / ledger.Findings），
// 导出如果只发一次「Limit: 5000」会被钳成 100 行，剩下的静默丢掉。
// 导出因此必须自己翻页，一页一页拼到没有为止。
const exportPageSize = 500

func (s *Server) exportAssets(f ledger.AssetFilter) ([]ledger.Asset, error) {
	f.Limit, f.Offset = exportPageSize, 0
	var out []ledger.Asset
	for {
		list, total, _, err := s.led.Assets(f)
		if err != nil {
			return nil, err
		}
		out = append(out, list...)
		if len(list) < exportPageSize || len(out) >= total {
			return out, nil
		}
		f.Offset += exportPageSize
	}
}

func (s *Server) exportFindings(f ledger.Filter) ([]ledger.Finding, error) {
	f.Limit, f.Offset = exportPageSize, 0
	var out []ledger.Finding
	for {
		list, total, err := s.led.Findings(f)
		if err != nil {
			return nil, err
		}
		out = append(out, list...)
		if len(list) < exportPageSize || len(out) >= total {
			return out, nil
		}
		f.Offset += exportPageSize
	}
}

func (s *Server) handleAssetsCSV(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	f := assetFilterFrom(r)
	list, err := s.exportAssets(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="lscan-assets.csv"`)
	// BOM：让 Excel 直接按 UTF-8 打开不乱码
	_, _ = io.WriteString(w, "\ufeff")
	_, _ = io.WriteString(w, "host,port,service,title,hits,first_seen,last_seen,first_task_id,last_task_id,project\r\n")
	for _, a := range list {
		row := []string{
			a.Host, strconv.Itoa(a.Port), a.Service, a.Title, strconv.Itoa(a.Hits),
			a.FirstSeen.Format("2006-01-02 15:04:05"), a.LastSeen.Format("2006-01-02 15:04:05"),
			strconv.FormatInt(a.FirstTaskID, 10), strconv.FormatInt(a.LastTaskID, 10), a.ProjectName,
		}
		for i := range row {
			row[i] = csvEscape(row[i])
		}
		_, _ = io.WriteString(w, strings.Join(row, ",")+"\r\n")
	}
}

// ---------------------------------------------------------------- 漏洞台账

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	q := r.URL.Query()
	taskID, _ := strconv.ParseInt(q.Get("task"), 10, 64)
	size := pageSizeOf(q, 50, 500)
	sevs, err := severityList(q.Get("severity"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	f := ledger.Filter{
		Statuses:   splitCSV(q.Get("status")),
		Severities: sevs,
		Plugins:    splitCSV(q.Get("plugin")),
		TaskID:     taskID,
		Query:      q.Get("q"),
		Limit:      size,
		Offset:     atoiDefault(q.Get("page"), 0) * size,
		SortBy:     q.Get("sort"),
	}
	list, total, err := s.led.Findings(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []ledger.Finding{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": list,
		"total": total,
		"page":  atoiDefault(q.Get("page"), 0),
		"size":  size,
	})
}

func (s *Server) handleFindingsCSV(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	taskID, _ := strconv.ParseInt(q.Get("task"), 10, 64)
	sevs, err := severityList(q.Get("severity"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	f := ledger.Filter{
		Statuses:   splitCSV(q.Get("status")),
		Severities: sevs,
		Plugins:    splitCSV(q.Get("plugin")),
		TaskID:     taskID,
		Query:      q.Get("q"),
		SortBy:     q.Get("sort"),
	}
	list, err := s.exportFindings(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="lscan-ledger.csv"`)
	// BOM：让 Excel 直接按 UTF-8 打开不乱码
	_, _ = io.WriteString(w, "\ufeff")
	_, _ = io.WriteString(w, "id,target,port,plugin,severity,title,status,status_label,hits,first_seen,last_seen,note,detail\r\n")
	for _, it := range list {
		row := []string{
			strconv.FormatInt(it.ID, 10), it.Target, strconv.Itoa(it.Port), it.Plugin, it.Severity,
			it.Title, it.Status, ledger.StatusLabel(it.Status), strconv.Itoa(it.Hits),
			it.FirstSeen.Format("2006-01-02 15:04:05"), it.LastSeen.Format("2006-01-02 15:04:05"),
			it.Note, it.Detail,
		}
		for i := range row {
			row[i] = csvEscape(row[i])
		}
		_, _ = io.WriteString(w, strings.Join(row, ",")+"\r\n")
	}
}

func (s *Server) handleFindingItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/findings/")
	idStr, action := rest, ""
	if i := strings.Index(rest, "/"); i >= 0 {
		idStr, action = rest[:i], rest[i+1:]
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "台账 ID 非法")
		return
	}
	switch {
	case action == "" && r.Method == http.MethodGet:
		f, occ, err := s.led.Finding(id)
		if err != nil {
			writeErr(w, http.StatusNotFound, "台账记录不存在")
			return
		}
		if occ == nil {
			occ = []ledger.Occurrence{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"finding": f, "occurrences": occ})
	case action == "status" && r.Method == http.MethodPost:
		var body struct {
			Status string `json:"status"`
			Note   string `json:"note"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if !ledger.ValidStatus(body.Status) {
			writeErr(w, http.StatusBadRequest, "状态只能是 pending/confirmed/false_positive/fixed")
			return
		}
		if err := s.led.SetStatus(id, body.Status, body.Note); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeErr(w, http.StatusNotFound, "台账记录不存在")
				return
			}
			writeErr(w, http.StatusInternalServerError, "更新台账状态失败")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": body.Status, "note": body.Note})
	default:
		writeErr(w, http.StatusNotFound, "未知的台账接口")
	}
}

// ---------------------------------------------------------------- 漏洞库

func (s *Server) handlePocs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	q := r.URL.Query()
	// 页码与其它列表接口保持一致：从 0 开始（历史实现从 1 开始，外部脚本很容易踩）
	page := atoiDefault(q.Get("page"), 0)
	if page < 0 {
		page = 0
	}
	size := atoiDefault(q.Get("size"), 20)
	if size <= 0 {
		size = 20
	}
	all := s.pocList()
	keyword := strings.ToLower(strings.TrimSpace(q.Get("q")))
	severities, err := severityList(q.Get("severity"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	filtered := make([]pocItem, 0, len(all))
	for _, p := range all {
		if keyword != "" &&
			!strings.Contains(strings.ToLower(p.ID+" "+p.Name+" "+strings.Join(p.Tags, " ")), keyword) {
			continue
		}
		if len(severities) > 0 && !containsFold(severities, p.Severity) {
			continue
		}
		filtered = append(filtered, p)
	}
	// 页码夹取必须两头都管：page*size 在 page 很大时会整数溢出成负数，
	// 只判上界的话 filtered[start:end] 直接 panic（slice bounds out of range [-20:]），
	// 连接被断开、只留一行服务端堆栈。
	start := page * size
	if start < 0 || start > len(filtered) {
		start = len(filtered)
	}
	end := start + size
	if end > len(filtered) {
		end = len(filtered)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":     filtered[start:end],
		"page":      page,
		"size":      size,
		"total":     len(filtered),
		"dir":       s.pocDir,
		"all_total": len(all),
	})
}

func (s *Server) handlePocStats(w http.ResponseWriter) {
	bySeverity := map[string]int{}
	byTag := map[string]int{}
	all := s.pocList()
	for _, p := range all {
		bySeverity[p.Severity]++
		for _, t := range p.Tags {
			byTag[t]++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"total":       len(all),
		"by_severity": bySeverity,
		"by_tag":      byTag,
		"dir":         s.pocDir,
	})
}

func (s *Server) handlePocItem(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/pocs/")
	if id == "stats" {
		s.handlePocStats(w)
		return
	}
	item, ok := s.pocByID(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "PoC 不存在")
		return
	}
	content := ""
	if item.Path != "" {
		if b, err := os.ReadFile(item.Path); err == nil {
			content = string(b)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"item":    item,
		"yaml":    content,
		"content": content,
	})
}
