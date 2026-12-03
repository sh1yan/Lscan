package ledger

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// 项目：把扫描任务挂到具体资产/业务线下面，方便后期索引。
// 一个任务最多属于一个项目；删除项目不删任务（任务退回"未分组"），历史不丢。

// ErrProjectName 项目名不合法（空或超长）
var ErrProjectName = errors.New("项目名不能为空，且不超过 60 个字符")

// ErrProjectExists 项目名重复
var ErrProjectExists = errors.New("项目名已存在")

// Project 项目 + 汇总指标（列表页一次取全）
type Project struct {
	ID         int64     `json:"id"`
	Name       string    `json:"name"`
	Note       string    `json:"note"`
	Targets    string    `json:"targets"` // 项目默认目标：计划扫描没写目标时用它
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
	Tasks      int       `json:"tasks"`        // 挂载的任务数
	Running    int       `json:"running"`      // 其中进行中
	Findings   int       `json:"findings"`     // 该项目任务首次发现的台账条数
	LastTaskAt time.Time `json:"last_task_at"` // 最近一次扫描开始时间
	LastStatus string    `json:"last_status"`  // 最近一次扫描状态
	Schedules  int       `json:"schedules"`    // 该项目下的计划扫描数
}

// normalizeProjectName 统一项目名的写法（去空白、限长）
func normalizeProjectName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", ErrProjectName
	}
	if len([]rune(name)) > 60 {
		return "", ErrProjectName
	}
	return name, nil
}

const projectSelect = `SELECT p.id,p.name,p.note,p.targets,p.created_at,p.updated_at,
	(SELECT COUNT(*) FROM tasks t WHERE t.project_id=p.id),
	(SELECT COUNT(*) FROM tasks t WHERE t.project_id=p.id AND t.status IN ('pending','running')),
	(SELECT COUNT(*) FROM findings f WHERE f.first_task_id IN (SELECT id FROM tasks WHERE project_id=p.id)),
	(SELECT MAX(started_at) FROM tasks WHERE project_id=p.id),
	(SELECT status FROM tasks WHERE project_id=p.id ORDER BY id DESC LIMIT 1),
	(SELECT COUNT(*) FROM schedules s WHERE s.project_id=p.id)
	FROM projects p`

func scanProjects(rows *sql.Rows) ([]Project, error) {
	var out []Project
	for rows.Next() {
		var p Project
		var created, updated, lastAt, lastStatus sql.NullString
		if err := rows.Scan(&p.ID, &p.Name, &p.Note, &p.Targets, &created, &updated,
			&p.Tasks, &p.Running, &p.Findings, &lastAt, &lastStatus, &p.Schedules); err != nil {
			return nil, err
		}
		p.CreatedAt = parseTime(created.String)
		p.UpdatedAt = parseTime(updated.String)
		p.LastTaskAt = parseTime(lastAt.String)
		p.LastStatus = lastStatus.String
		out = append(out, p)
	}
	return out, rows.Err()
}

// Projects 全部项目（按创建时间倒序）
func (d *DB) Projects() ([]Project, error) {
	rows, err := d.db.Query(projectSelect + ` ORDER BY p.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanProjects(rows)
}

// Project 单个项目
func (d *DB) Project(id int64) (*Project, error) {
	rows, err := d.db.Query(projectSelect+` WHERE p.id=?`, id)
	if err != nil {
		return nil, err
	}
	list, err := scanProjects(rows)
	rows.Close()
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, sql.ErrNoRows
	}
	return &list[0], nil
}

// CreateProject 建项目
func (d *DB) CreateProject(name, note, targets string) (*Project, error) {
	name, err := normalizeProjectName(name)
	if err != nil {
		return nil, err
	}
	now := nowText()
	res, err := d.db.Exec(`INSERT INTO projects(name,note,targets,created_at,updated_at) VALUES(?,?,?,?,?)`,
		name, strings.TrimSpace(note), strings.TrimSpace(targets), now, now)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrProjectExists
		}
		return nil, fmt.Errorf("创建项目失败: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return d.Project(id)
}

// UpdateProject 改名 / 改备注 / 改默认目标
func (d *DB) UpdateProject(id int64, name, note, targets string) (*Project, error) {
	name, err := normalizeProjectName(name)
	if err != nil {
		return nil, err
	}
	res, err := d.db.Exec(`UPDATE projects SET name=?, note=?, targets=?, updated_at=? WHERE id=?`,
		name, strings.TrimSpace(note), strings.TrimSpace(targets), nowText(), id)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return nil, ErrProjectExists
		}
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// name/targets 没变化时 RowsAffected 也可能是 0，用存在性再判一次
		if _, err := d.Project(id); err != nil {
			return nil, sql.ErrNoRows
		}
	}
	return d.Project(id)
}

// DeleteProject 删项目：任务退回未分组、项目下计划扫描一并删除。
func (d *DB) DeleteProject(id int64) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`UPDATE tasks SET project_id=0 WHERE project_id=?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM schedules WHERE project_id=?`, id); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM projects WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

// UnfiledTasks 未挂项目的历史任务数（项目页用来提示"还有多少没归档"）
func (d *DB) UnfiledTasks() (int, error) {
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM tasks WHERE project_id=0`).Scan(&n)
	return n, err
}
