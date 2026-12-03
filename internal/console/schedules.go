package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"Lscan/internal/ledger"
)

// 计划扫描：按固定节奏重扫某个项目。
//
// 一条计划 = 项目 + 扫描参数（payload）+ 间隔秒数。控制台进程内有个 20 秒一跳的
// 调度器，到点就按计划参数起一次普通扫描任务（历史任务累加，不覆盖上一次结果）。
// 计划里没写目标时，用项目的默认目标 —— 这样"项目定好范围，计划只管节奏"。

// scheduleRequest 创建/修改计划的请求体。
// scan 是一套标准 ScanRequest（与新建任务表单同构），计划只负责到点把它跑起来。
type scheduleRequest struct {
	Name        string      `json:"name"`
	ProjectID   int64       `json:"project_id"`
	IntervalSec int64       `json:"interval_sec"`
	Enabled     *bool       `json:"enabled"`
	RunNow      bool        `json:"run_now"`
	Scan        ScanRequest `json:"scan"`
}

// scheduleView 计划 + 项目名 + 解析出的参数，页面直接渲染
type scheduleView struct {
	ledger.Schedule
	ProjectName string      `json:"project_name,omitempty"`
	Scan        ScanRequest `json:"scan"`
}

func (s *Server) handleSchedules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.led.Schedules()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		names := s.projectNames()
		items := make([]scheduleView, 0, len(list))
		for _, sc := range list {
			items = append(items, scheduleView{
				Schedule:    sc,
				ProjectName: names[sc.ProjectID],
				Scan:        s.scanOfSchedule(sc),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})

	case http.MethodPost:
		var body scheduleRequest
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		sc, err := s.createSchedule(body)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		view := scheduleView{Schedule: *sc, ProjectName: s.projectName(sc.ProjectID), Scan: s.scanOfSchedule(*sc)}
		if body.RunNow {
			// 与 ticker 共用一把调度锁：手动"立即执行"不能和 20s ticker 同时起两轮
			s.schedMu.Lock()
			msg := s.runSchedule(*sc)
			s.schedMu.Unlock()
			if msg != "" {
				// 计划已经落库但这一轮起不来：留着就是个永远失败/永远不会执行的孤儿。
				_ = s.led.DeleteSchedule(sc.ID)
				writeErr(w, http.StatusBadRequest, msg)
				return
			}
			if fresh, err := s.led.Schedule(sc.ID); err == nil {
				view = scheduleView{Schedule: *fresh, ProjectName: view.ProjectName, Scan: view.Scan}
			}
		}
		writeJSON(w, http.StatusOK, view)

	default:
		writeErr(w, http.StatusMethodNotAllowed, "仅支持 GET/POST")
	}
}

// createSchedule 校验并落库：项目必须存在；目标缺省时用项目默认目标。
func (s *Server) createSchedule(body scheduleRequest) (*ledger.Schedule, error) {
	req := body.Scan
	req.ProjectID = body.ProjectID
	if body.ProjectID > 0 {
		p, err := s.led.Project(body.ProjectID)
		if err != nil {
			return nil, errors.New("项目不存在")
		}
		if strings.TrimSpace(req.Targets) == "" && strings.TrimSpace(req.URLs) == "" {
			req.Targets = p.Targets
		}
	}
	if strings.TrimSpace(req.Targets) == "" && strings.TrimSpace(req.URLs) == "" {
		return nil, errors.New("没有目标：请填写目标，或给项目设置默认目标")
	}
	if _, err := req.Argv(); err != nil {
		return nil, err
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	interval := body.IntervalSec
	if interval == 0 {
		interval = 24 * 3600
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		name = "定时重扫"
	}
	return s.led.CreateSchedule(ledger.Schedule{
		Name:        name,
		ProjectID:   body.ProjectID,
		Payload:     string(payload),
		IntervalSec: interval,
		Enabled:     enabled,
	})
}

func (s *Server) handleScheduleItem(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/schedules/")
	idStr, action := rest, ""
	if i := strings.Index(rest, "/"); i >= 0 {
		idStr, action = rest[:i], rest[i+1:]
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "计划 ID 非法")
		return
	}
	sc, err := s.led.Schedule(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "计划不存在")
		return
	}

	switch {
	case action == "" && r.Method == http.MethodDelete:
		if err := s.led.DeleteSchedule(id); err != nil {
			writeErr(w, http.StatusNotFound, "计划不存在")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})

	case action == "" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, scheduleView{
			Schedule: *sc, ProjectName: s.projectName(sc.ProjectID), Scan: s.scanOfSchedule(*sc),
		})

	case action == "toggle" && r.Method == http.MethodPost:
		var body struct {
			Enabled *bool `json:"enabled"`
		}
		if err := decodeJSON(r, &body); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		enabled := !sc.Enabled
		if body.Enabled != nil {
			enabled = *body.Enabled
		}
		fresh, err := s.led.SetScheduleEnabled(id, enabled)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, scheduleView{
			Schedule: *fresh, ProjectName: s.projectName(fresh.ProjectID), Scan: s.scanOfSchedule(*fresh),
		})

	case action == "run" && r.Method == http.MethodPost:
		s.schedMu.Lock()
		msg := s.runSchedule(*sc)
		s.schedMu.Unlock()
		if msg != "" {
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		fresh, _ := s.led.Schedule(id)
		if fresh == nil {
			fresh = sc
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"task_id": fresh.LastTaskID,
			"schedule": scheduleView{
				Schedule: *fresh, ProjectName: s.projectName(fresh.ProjectID), Scan: s.scanOfSchedule(*fresh),
			},
		})

	default:
		writeErr(w, http.StatusNotFound, "未知的计划接口")
	}
}

// scanOfSchedule 把 payload 还原成 ScanRequest（坏了就当空参数，页面照样能显示计划）
func (s *Server) scanOfSchedule(sc ledger.Schedule) ScanRequest {
	var req ScanRequest
	if strings.TrimSpace(sc.Payload) != "" {
		_ = json.Unmarshal([]byte(sc.Payload), &req)
	}
	req.ProjectID = sc.ProjectID
	return req
}

func (s *Server) projectName(id int64) string {
	if id <= 0 {
		return ""
	}
	if p, err := s.led.Project(id); err == nil {
		return p.Name
	}
	return ""
}

// runSchedule 立即按计划参数起一次扫描；返回空串表示成功。
//
// 调用方必须持有 s.schedMu（ticker 与手动触发都走这里），确保同一时刻只有
// 一个调度动作在跑；函数内部再按最新行做一次"上一轮是否还在跑"的判断，
// 避免跨进程/跨入口的重复触发。
func (s *Server) runSchedule(sc ledger.Schedule) string {
	// 重新读一次：传入的 sc 可能是几秒前的快照，期间可能被停用、改参数或删除
	if fresh, err := s.led.Schedule(sc.ID); err == nil && fresh != nil {
		if !fresh.Enabled {
			return "" // 已停用：跳过不算失败
		}
		if fresh.LastTaskID > 0 && s.mgr.IsRunning(fresh.LastTaskID) {
			return fmt.Sprintf("计划 #%d 上一轮（任务 #%d）仍在运行，本次跳过", sc.ID, fresh.LastTaskID)
		}
		sc = *fresh
	}
	req := s.scanOfSchedule(sc)
	if strings.TrimSpace(req.Targets) == "" && strings.TrimSpace(req.URLs) == "" && sc.ProjectID > 0 {
		if p, err := s.led.Project(sc.ProjectID); err == nil {
			req.Targets = p.Targets
		}
	}
	if strings.TrimSpace(req.Targets) == "" && strings.TrimSpace(req.URLs) == "" {
		msg := fmt.Sprintf("计划 #%d 没有目标：请填写目标或给项目设置默认目标", sc.ID)
		_ = s.led.MarkScheduleRun(sc.ID, 0, s.nextRun(sc, time.Now()), "目标为空，已跳过")
		return msg
	}
	now := time.Now()
	name := s.scheduleTaskName(sc, now)
	req.Name = name
	req.ProjectID = sc.ProjectID

	task, err := s.mgr.Start(req)
	if err != nil {
		s.log.Warning("计划 #%d 触发失败: %v", sc.ID, err)
		_ = s.led.MarkScheduleRun(sc.ID, 0, s.nextRun(sc, now), "触发失败: "+err.Error())
		return "计划触发失败: " + err.Error()
	}
	_ = s.led.MarkScheduleRun(sc.ID, task.ID, s.nextRun(sc, now), "已触发")
	s.log.Info("计划 #%d %s 触发任务 #%d", sc.ID, sc.Name, task.ID)
	return ""
}

// scheduleTaskName 计划触发的任务名：项目·计划名 时间，列表里一眼能认出来
func (s *Server) scheduleTaskName(sc ledger.Schedule, now time.Time) string {
	parts := make([]string, 0, 3)
	if n := s.projectName(sc.ProjectID); n != "" {
		parts = append(parts, n)
	}
	parts = append(parts, sc.Name)
	return strings.Join(parts, "·") + " " + now.Format("01-02 15:04")
}

// nextRun 下一次执行时间 = 现在 + 间隔（固定节奏按触发时刻顺延，不追赶错过的轮次）
func (s *Server) nextRun(sc ledger.Schedule, now time.Time) time.Time {
	return now.Add(time.Duration(sc.IntervalSec) * time.Second)
}

func (s *Server) scheduleCount() int {
	list, err := s.led.Schedules()
	if err != nil {
		return 0
	}
	return len(list)
}

// ---------------------------------------------------------------- 调度器

// startScheduler 启动进程内调度器（Serve 时调用一次）
func (s *Server) startScheduler(ctx context.Context) {
	s.schedStart.Do(func() {
		go func() {
			// 启动先补偿一次：控制台关着的时候错过的计划，起来就补跑
			s.schedulerTick()
			t := time.NewTicker(20 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-s.schedStop:
					return
				case <-ctx.Done():
					return
				case <-t.C:
					s.schedulerTick()
				}
			}
		}()
	})
}

func (s *Server) stopScheduler() {
	s.schedStopOnce.Do(func() { close(s.schedStop) })
}

// schedulerTick 检查到点的计划并触发（同一时刻只跑一个 tick）
func (s *Server) schedulerTick() {
	s.schedMu.Lock()
	defer s.schedMu.Unlock()

	due, err := s.led.DueSchedules(time.Now())
	if err != nil {
		s.log.Warning("读取计划失败: %v", err)
		return
	}
	for _, sc := range due {
		s.runSchedule(sc)
	}
}
