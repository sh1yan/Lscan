package ledger

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 计划扫描：把"某个项目 + 一套扫描参数 + 固定节奏"落成一行，
// 控制台的调度器到点就按这行参数起一次新的扫描任务（历史任务不会互相覆盖）。

// ErrScheduleInterval 节奏不合法
var ErrScheduleInterval = errors.New("扫描节奏必须是 60 秒到 365 天之间")

// Schedule 一条计划扫描
type Schedule struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	ProjectID   int64     `json:"project_id"`
	Payload     string    `json:"payload"` // 扫描参数（ScanRequest JSON），控制台层解释
	IntervalSec int64     `json:"interval_sec"`
	Enabled     bool      `json:"enabled"`
	NextRunAt   time.Time `json:"next_run_at"`
	LastRunAt   time.Time `json:"last_run_at"`
	LastTaskID  int64     `json:"last_task_id"`
	Runs        int       `json:"runs"`
	LastStatus  string    `json:"last_status"`
	CreatedAt   time.Time `json:"created_at"`
}

// 节奏上下限：1 分钟 ~ 365 天
const (
	MinIntervalSec int64 = 60
	MaxIntervalSec int64 = 365 * 24 * 3600
)

const scheduleCols = `id,name,project_id,payload,interval_sec,enabled,next_run_at,last_run_at,last_task_id,runs,last_status,created_at`

func scanSchedules(rows *sql.Rows) ([]Schedule, error) {
	var out []Schedule
	for rows.Next() {
		var s Schedule
		var enabled int
		var next, last, created string
		if err := rows.Scan(&s.ID, &s.Name, &s.ProjectID, &s.Payload, &s.IntervalSec, &enabled,
			&next, &last, &s.LastTaskID, &s.Runs, &s.LastStatus, &created); err != nil {
			return nil, err
		}
		s.Enabled = enabled != 0
		s.NextRunAt = parseTime(next)
		s.LastRunAt = parseTime(last)
		s.CreatedAt = parseTime(created)
		out = append(out, s)
	}
	return out, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// CreateSchedule 新建计划
func (d *DB) CreateSchedule(s Schedule) (*Schedule, error) {
	if s.IntervalSec < MinIntervalSec || s.IntervalSec > MaxIntervalSec {
		return nil, ErrScheduleInterval
	}
	if strings.TrimSpace(s.Name) == "" {
		s.Name = "计划扫描"
	}
	now := time.Now()
	// 只有"启用"的计划才有下一次执行时间。停用计划填一个未来时间会让页面/接口
	// 显示一个永远不会触发的日期（v2.3.2 只修了 toggle 与手动执行两条路径，
	// 创建这条路径漏了）。
	if s.Enabled && s.NextRunAt.IsZero() {
		s.NextRunAt = now.Add(time.Duration(s.IntervalSec) * time.Second)
	}
	res, err := d.db.Exec(`INSERT INTO schedules(name,project_id,payload,interval_sec,enabled,next_run_at,last_run_at,last_task_id,runs,last_status,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		strings.TrimSpace(s.Name), s.ProjectID, s.Payload, s.IntervalSec, boolInt(s.Enabled),
		s.NextRunAt.Format(time.RFC3339Nano), "", 0, 0, "", now.Format(time.RFC3339Nano))
	if err != nil {
		return nil, fmt.Errorf("创建计划失败: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return d.Schedule(id)
}

// Schedules 全部计划（按下一次执行时间正序，停用的排后面）
func (d *DB) Schedules() ([]Schedule, error) {
	rows, err := d.db.Query(`SELECT ` + scheduleCols + ` FROM schedules
		ORDER BY enabled DESC, CASE WHEN next_run_at='' THEN 1 ELSE 0 END, next_run_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanSchedules(rows)
}

// Schedule 单条计划
func (d *DB) Schedule(id int64) (*Schedule, error) {
	rows, err := d.db.Query(`SELECT `+scheduleCols+` FROM schedules WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	list, err := scanSchedules(rows)
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, sql.ErrNoRows
	}
	return &list[0], nil
}

// SetScheduleEnabled 启停计划
func (d *DB) SetScheduleEnabled(id int64, enabled bool) (*Schedule, error) {
	cur, err := d.Schedule(id)
	if err != nil {
		return nil, err
	}
	next := time.Now().Add(time.Duration(cur.IntervalSec) * time.Second)
	if !enabled {
		next = time.Time{}
	}
	if _, err := d.db.Exec(`UPDATE schedules SET enabled=?, next_run_at=? WHERE id=?`,
		boolInt(enabled), next.Format(time.RFC3339Nano), id); err != nil {
		return nil, err
	}
	return d.Schedule(id)
}

// DeleteSchedule 删计划
func (d *DB) DeleteSchedule(id int64) error {
	res, err := d.db.Exec(`DELETE FROM schedules WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DueSchedules 到点该跑的计划（enabled 且 next_run_at <= now）
func (d *DB) DueSchedules(now time.Time) ([]Schedule, error) {
	rows, err := d.db.Query(`SELECT `+scheduleCols+` FROM schedules
		WHERE enabled=1 AND next_run_at<>'' AND next_run_at<=? ORDER BY next_run_at ASC`,
		now.Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, err := scanSchedules(rows)
	if err != nil {
		return nil, err
	}
	// next_run_at 是 RFC3339Nano 文本，字典序在同年内可用；跨年由 parseTime 兜一层
	out := make([]Schedule, 0, len(list))
	for _, s := range list {
		if s.NextRunAt.IsZero() || !s.NextRunAt.After(now) {
			out = append(out, s)
		}
	}
	return out, nil
}

// MarkScheduleRun 记录一次执行结果并排下一次
func (d *DB) MarkScheduleRun(id, taskID int64, nextRun time.Time, status string) error {
	_, err := d.db.Exec(`UPDATE schedules SET last_run_at=?, last_task_id=?, runs=runs+1, last_status=?, next_run_at=? WHERE id=?`,
		nowText(), taskID, status, nextRun.Format(time.RFC3339Nano), id)
	return err
}

// TouchScheduleNext 只改下一次执行时间（立即执行一次时用，不打乱节奏累计）
func (d *DB) TouchScheduleNext(id int64, nextRun time.Time) error {
	_, err := d.db.Exec(`UPDATE schedules SET next_run_at=? WHERE id=?`, nextRun.Format(time.RFC3339Nano), id)
	return err
}
