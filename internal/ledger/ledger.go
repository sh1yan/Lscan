// Package ledger 是 Lscan 的本地台账：一个 SQLite 文件，记录每次扫描任务、
// 每条命中（漏洞/信息）、以及每次命中的证据快照。
//
// 为什么要有台账：
//   - 命令行扫描的产物是"快照"（outcome.txt / JSONL / HTML），扫完就散了，
//     想知道"上周那台机器的高危修没修"只能人肉 diff 两个文件；
//   - 台账把同一台机器、同一个插件、同一个标题的命中收敛成一条记录，
//     保留首次/最近出现时间与出现次数，并允许人工把状态标成
//     待确认 / 已确认 / 误报 / 已修复 —— 也就是"账本"的核心。
//
// 数据模型（三张表，刻意保持最小）：
//
//	tasks        一次扫描 = 一行，含参数、进度、统计、状态
//	findings     一条命中 = 一行，(target,port,plugin,title) 为身份，跨任务复用
//	occurrences  一次命中在某次扫描里的出现 = 一行，带证据与完整 Result
//
// 事务与并发：sql.DB 只开一个连接（MaxOpenConns=1），配合 WAL + busy_timeout，
// 从根上避免 "database is locked"。台账是本机单用户的写少读多场景，
// 单连接不会有吞吐问题，但省掉了所有重试逻辑。
//
// 依赖：驱动在 driver_cgo.go 里注册（mattn/go-sqlite3，需要 CGO）。
// 纯静态构建（CGO_ENABLED=0）时 driver_stub.go 生效，Open 会返回
// ErrNoDriver，调用方据此退化为"不记台账"而不是让整个扫描失败。
package ledger

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"Lscan/internal/plugin"
)

// ErrNoDriver 当前构建没有 sqlite 驱动（CGO_ENABLED=0 编译）
var ErrNoDriver = errors.New("当前构建未启用 sqlite 驱动（需 CGO_ENABLED=1 重新编译），台账不可用")

// 任务状态
const (
	TaskPending = "pending"
	TaskRunning = "running"
	TaskDone    = "done"
	TaskStopped = "stopped"
	TaskFailed  = "failed"
)

// 台账状态：命中的人工判定，顺序即"处理链路"
const (
	StatusPending       = "pending"        // 待确认
	StatusConfirmed     = "confirmed"      // 已确认
	StatusFalsePositive = "false_positive" // 误报
	StatusFixed         = "fixed"          // 已修复
)

// Statuses 全部合法台账状态
var Statuses = []string{StatusPending, StatusConfirmed, StatusFalsePositive, StatusFixed}

// ValidStatus 判断状态是否合法
func ValidStatus(s string) bool {
	for _, v := range Statuses {
		if v == s {
			return true
		}
	}
	return false
}

// StatusLabel 中文标签（控制台与导出共用，保证一处口径）
func StatusLabel(s string) string {
	switch s {
	case StatusPending:
		return "待确认"
	case StatusConfirmed:
		return "已确认"
	case StatusFalsePositive:
		return "误报"
	case StatusFixed:
		return "已修复"
	default:
		return s
	}
}

// Task 一次扫描任务
type Task struct {
	ID         int64     `json:"id"`
	ProjectID  int64     `json:"project_id"` // 归属项目（0 = 未分组）
	Name       string    `json:"name"`
	Command    string    `json:"command"`       // 可复现的命令行
	Targets    string    `json:"targets"`       // 目标原始输入
	Mode       string    `json:"mode"`          // info / attack / single
	Status     string    `json:"status"`        // pending / running / done / stopped / failed
	Error      string    `json:"error"`         // 失败原因
	Hosts      int       `json:"hosts"`         // 目标主机数
	Alive      int       `json:"alive"`         // 存活主机数
	Ports      int       `json:"ports"`         // 开放端口数
	Findings   int       `json:"findings"`      // 命中条数
	Log        string    `json:"log,omitempty"` // 执行日志尾巴（任务结束后从台账回看）
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
}

// Duration 任务耗时（未结束时按当前时刻算，供控制台展示）
func (t Task) Duration() time.Duration {
	if t.StartedAt.IsZero() {
		return 0
	}
	end := t.FinishedAt
	if end.IsZero() {
		end = time.Now()
	}
	return end.Sub(t.StartedAt)
}

// Finding 台账里的一条命中（身份 = target/port/plugin/title）
type Finding struct {
	ID          int64     `json:"id"`
	Key         string    `json:"key"`
	Target      string    `json:"target"`
	Port        int       `json:"port"`
	Plugin      string    `json:"plugin"`
	Kind        string    `json:"kind"`
	Severity    string    `json:"severity"`
	Title       string    `json:"title"`
	Detail      string    `json:"detail"`
	Status      string    `json:"status"`
	Note        string    `json:"note"`
	Hits        int       `json:"hits"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	FirstTaskID int64     `json:"first_task_id"`
	LastTaskID  int64     `json:"last_task_id"`
}

// Occurrence 一条命中在某次扫描中的出现（带证据）
type Occurrence struct {
	ID        int64          `json:"id"`
	FindingID int64          `json:"finding_id"`
	TaskID    int64          `json:"task_id"`
	Severity  string         `json:"severity"`
	Detail    string         `json:"detail"`
	Data      map[string]any `json:"data,omitempty"`
	Result    plugin.Result  `json:"result"`
	CreatedAt time.Time      `json:"created_at"`
}

// Filter 台账查询条件
type Filter struct {
	Statuses   []string // 空 = 全部
	Severities []string // 空 = 全部
	Plugins    []string // 空 = 全部
	TaskID     int64    // >0 只看某次扫描的命中
	Query      string   // 模糊匹配 target / title / detail / note
	Limit      int
	Offset     int
	SortBy     string // "" = 最近出现优先；severity = 按级别
}

// Stats 概览统计（控制台首屏一次取全）
type Stats struct {
	Tasks          int            `json:"tasks"`
	Running        int            `json:"running"`
	Findings       int            `json:"findings"`
	Occurrences    int            `json:"occurrences"`
	Open           int            `json:"open"`  // 待确认 + 已确认
	Fixed          int            `json:"fixed"` // 已修复
	BySeverity     map[string]int `json:"by_severity"`
	ByStatus       map[string]int `json:"by_status"`
	ByPlugin       []Count        `json:"by_plugin"`
	RecentTasks    []Task         `json:"recent_tasks"`
	RecentFindings []Finding      `json:"recent_findings"`
}

// Count 名称-数量对
type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// DB 台账句柄。零值不可用，必须 Open。
type DB struct {
	db   *sql.DB
	path string

	mu   sync.Mutex
	stmt map[string]*sql.Stmt
}

const schemaSQL = `
CREATE TABLE IF NOT EXISTS tasks (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	project_id  INTEGER NOT NULL DEFAULT 0,
	name        TEXT    NOT NULL DEFAULT '',
	command     TEXT    NOT NULL DEFAULT '',
	targets     TEXT    NOT NULL DEFAULT '',
	mode        TEXT    NOT NULL DEFAULT '',
	status      TEXT    NOT NULL DEFAULT 'pending',
	error       TEXT    NOT NULL DEFAULT '',
	hosts       INTEGER NOT NULL DEFAULT 0,
	alive       INTEGER NOT NULL DEFAULT 0,
	ports       INTEGER NOT NULL DEFAULT 0,
	findings    INTEGER NOT NULL DEFAULT 0,
	log         TEXT    NOT NULL DEFAULT '',
	started_at  TEXT    NOT NULL DEFAULT '',
	finished_at TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS projects (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	name       TEXT    NOT NULL UNIQUE,
	note       TEXT    NOT NULL DEFAULT '',
	targets    TEXT    NOT NULL DEFAULT '',
	created_at TEXT    NOT NULL,
	updated_at TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS schedules (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	name         TEXT    NOT NULL DEFAULT '',
	project_id   INTEGER NOT NULL DEFAULT 0,
	payload      TEXT    NOT NULL DEFAULT '',
	interval_sec INTEGER NOT NULL DEFAULT 86400,
	enabled      INTEGER NOT NULL DEFAULT 1,
	next_run_at  TEXT    NOT NULL DEFAULT '',
	last_run_at  TEXT    NOT NULL DEFAULT '',
	last_task_id INTEGER NOT NULL DEFAULT 0,
	runs         INTEGER NOT NULL DEFAULT 0,
	last_status  TEXT    NOT NULL DEFAULT '',
	created_at   TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	key           TEXT    NOT NULL UNIQUE,
	target        TEXT    NOT NULL,
	port          INTEGER NOT NULL DEFAULT 0,
	plugin        TEXT    NOT NULL,
	kind          TEXT    NOT NULL DEFAULT '',
	severity      TEXT    NOT NULL DEFAULT 'info',
	title         TEXT    NOT NULL,
	detail        TEXT    NOT NULL DEFAULT '',
	status        TEXT    NOT NULL DEFAULT 'pending',
	note          TEXT    NOT NULL DEFAULT '',
	hits          INTEGER NOT NULL DEFAULT 1,
	first_seen    TEXT    NOT NULL,
	last_seen     TEXT    NOT NULL,
	first_task_id INTEGER NOT NULL DEFAULT 0,
	last_task_id  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS occurrences (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	finding_id INTEGER NOT NULL,
	task_id    INTEGER NOT NULL,
	severity   TEXT    NOT NULL DEFAULT '',
	detail     TEXT    NOT NULL DEFAULT '',
	data       TEXT    NOT NULL DEFAULT '',
	result     TEXT    NOT NULL DEFAULT '',
	created_at TEXT    NOT NULL
);

-- 资产发现：一台主机的一个开放端口 = 一行；(host,port) 为身份，跨任务复用。
-- 注意与 findings 的区别：findings 记「发现了什么问题」，assets 记「有什么东西在那儿」，
-- 端口开放本身不是漏洞，因此不能塞进台账状态机（没有误报/已修复的说法）。
CREATE TABLE IF NOT EXISTS assets (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	host          TEXT    NOT NULL,
	port          INTEGER NOT NULL,
	service       TEXT    NOT NULL DEFAULT '',
	title         TEXT    NOT NULL DEFAULT '',
	hits          INTEGER NOT NULL DEFAULT 1,
	first_seen    TEXT    NOT NULL,
	last_seen     TEXT    NOT NULL,
	first_task_id INTEGER NOT NULL DEFAULT 0,
	last_task_id  INTEGER NOT NULL DEFAULT 0,
	UNIQUE(host, port)
);

-- 资产 × 任务：哪次扫描看到了这个端口（删任务时据此重算资产聚合）
CREATE TABLE IF NOT EXISTS asset_scans (
	id       INTEGER PRIMARY KEY AUTOINCREMENT,
	asset_id INTEGER NOT NULL,
	task_id  INTEGER NOT NULL,
	service  TEXT    NOT NULL DEFAULT '',
	title    TEXT    NOT NULL DEFAULT '',
	seen_at  TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_started     ON tasks(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_schedules_next    ON schedules(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_findings_last     ON findings(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_findings_status   ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_last_task ON findings(last_task_id);
-- 任务详情查询是 (last_task_id=? OR first_task_id=?)：两列都要有索引，
-- 否则 OR 的另一半会把整条查询拖成全表扫。
CREATE INDEX IF NOT EXISTS idx_findings_first_task ON findings(first_task_id);
CREATE INDEX IF NOT EXISTS idx_occ_task          ON occurrences(task_id);
CREATE INDEX IF NOT EXISTS idx_occ_finding       ON occurrences(finding_id);
CREATE INDEX IF NOT EXISTS idx_occ_severity      ON occurrences(severity);
CREATE INDEX IF NOT EXISTS idx_occ_finding_time  ON occurrences(finding_id, created_at);
CREATE INDEX IF NOT EXISTS idx_assets_last       ON assets(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_assets_host       ON assets(host);
CREATE INDEX IF NOT EXISTS idx_assets_port       ON assets(port);
CREATE INDEX IF NOT EXISTS idx_asset_scans_task  ON asset_scans(task_id);
CREATE INDEX IF NOT EXISTS idx_asset_scans_asset ON asset_scans(asset_id);
-- RecordAsset 每次都要按 (asset_id, task_id) 查重
CREATE INDEX IF NOT EXISTS idx_asset_scans_pair ON asset_scans(asset_id, task_id);
-- 控制台按状态统计/清理遗留任务
CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);
`

// Open 打开（必要时创建）台账文件。path 为空时使用 lscan.db。
func Open(path string) (*DB, error) {
	if driverName == "" {
		return nil, ErrNoDriver
	}
	if strings.TrimSpace(path) == "" {
		path = "lscan.db"
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("创建台账目录失败: %w", err)
		}
	}
	// WAL 提升并发读写；busy_timeout 兜底（正常路径下由单连接规避锁竞争）。
	dsn := fmt.Sprintf("file:%s?_busy_timeout=8000&_journal_mode=WAL&_synchronous=NORMAL&_foreign_keys=off", path)
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, fmt.Errorf("打开台账失败: %w", err)
	}
	// 单连接：写入串行化，永远不会有 SQLITE_BUSY；台账场景读也很轻。
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if err := db.Ping(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("连接台账失败: %w", err)
	}
	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("初始化台账表失败: %w", err)
	}
	if err := ensureColumn(db, "tasks", "log", "TEXT NOT NULL DEFAULT ''"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("升级台账结构失败: %w", err)
	}
	// 老台账升级：任务表补 project_id（老任务落到 0 = 未分组）。
	// 索引必须等补列之后再建，否则老库在 schemaSQL 阶段就会因为没有 project_id 报错。
	if err := ensureColumn(db, "tasks", "project_id", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("升级台账结构失败: %w", err)
	}
	if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_tasks_project ON tasks(project_id)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("升级台账索引失败: %w", err)
	}
	// 老台账没有资产表：用已有命中回填一次开放端口，页面不至于升级后一片空白
	if err := backfillAssets(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("回填资产数据失败: %w", err)
	}
	return &DB{db: db, path: path, stmt: map[string]*sql.Stmt{}}, nil
}

// Path 台账文件路径
func (d *DB) Path() string { return d.path }

// Close 关闭台账
func (d *DB) Close() error {
	if d == nil || d.db == nil {
		return nil
	}
	d.mu.Lock()
	for _, s := range d.stmt {
		_ = s.Close()
	}
	d.stmt = nil
	d.mu.Unlock()
	return d.db.Close()
}

// nowText 统一用 RFC3339Nano：秒级精度会让"同一秒内创建并结束"的任务耗时变成 0。
func nowText() string { return time.Now().Format(time.RFC3339Nano) }

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	return time.Time{}
}

// ---------------------------------------------------------------- 任务

// CreateTask 新建任务行（pending，未分组）
func (d *DB) CreateTask(name, command, targets, mode string) (*Task, error) {
	return d.CreateTaskIn(0, name, command, targets, mode)
}

// CreateTaskIn 新建任务行并挂到项目下（projectID = 0 表示未分组）
func (d *DB) CreateTaskIn(projectID int64, name, command, targets, mode string) (*Task, error) {
	if projectID < 0 {
		projectID = 0
	}
	// 连接是 foreign_keys=off 打开的，悬空的 project_id 会写进去：
	// 页面显示"未分组"，按该项目过滤时又冒出来。创建前显式校验。
	if projectID > 0 {
		var n int
		if err := d.db.QueryRow(`SELECT COUNT(*) FROM projects WHERE id = ?`, projectID).Scan(&n); err != nil {
			return nil, fmt.Errorf("校验项目失败: %w", err)
		}
		if n == 0 {
			return nil, fmt.Errorf("项目 #%d 不存在", projectID)
		}
	}
	now := nowText()
	res, err := d.db.Exec(`INSERT INTO tasks(project_id,name,command,targets,mode,status,started_at) VALUES(?,?,?,?,?,?,?)`,
		projectID, name, command, targets, mode, TaskPending, now)
	if err != nil {
		return nil, fmt.Errorf("创建任务失败: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return d.Task(id)
}

// SetTaskProject 把已有任务挂到另一个项目（0 = 未分组）
func (d *DB) SetTaskProject(id, projectID int64) error {
	if projectID < 0 {
		projectID = 0
	}
	res, err := d.db.Exec(`UPDATE tasks SET project_id=? WHERE id=?`, projectID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteTask 删除一次扫描任务及其出现记录，并把因此失去全部出现记录的台账行一起清掉。
// 任务行本身是历史，删了不会影响其它任务；台账行只有在没有任何任务再引用时才删除，
// 这样"删掉一次误扫"不会把别处仍在引用的漏洞身份抹掉。
func (d *DB) DeleteTask(id int64) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.Query(`SELECT DISTINCT finding_id FROM occurrences WHERE task_id=?`, id)
	if err != nil {
		return err
	}
	var fids []int64
	for rows.Next() {
		var fid int64
		if err := rows.Scan(&fid); err != nil {
			rows.Close()
			return err
		}
		fids = append(fids, fid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	if _, err := tx.Exec(`DELETE FROM occurrences WHERE task_id=?`, id); err != nil {
		return err
	}
	for _, fid := range fids {
		var hits int
		var first, last, firstTask, lastTask sql.NullString
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM occurrences WHERE finding_id=?`, fid).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec(`DELETE FROM findings WHERE id=?`, fid); err != nil {
				return err
			}
			continue
		}
		// 用剩下的出现记录重算身份行：命中次数、首末出现时间与首末任务
		if err := tx.QueryRow(`SELECT COUNT(*), MIN(created_at), MAX(created_at), MIN(task_id), MAX(task_id)
			FROM occurrences WHERE finding_id=?`, fid).Scan(&hits, &first, &last, &firstTask, &lastTask); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE findings SET hits=?, first_seen=?, last_seen=?, first_task_id=?, last_task_id=? WHERE id=?`,
			hits, first.String, last.String, firstTask.String, lastTask.String, fid); err != nil {
			return err
		}
	}
	// 计划里指向这次任务的引用一并清掉，避免计划页链到已删除的任务
	if _, err := tx.Exec(`UPDATE schedules SET last_task_id=0 WHERE last_task_id=?`, id); err != nil {
		return err
	}
	// 资产发现记录同样按任务回收：只剩这次任务见过的端口会被一起删掉，
	// 别处也见过的端口只用剩下的扫描重算首末时间与次数。
	if err := pruneTaskAssets(tx, id); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM tasks WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

// StartTask 任务开始执行
func (d *DB) StartTask(id int64) error {
	_, err := d.db.Exec(`UPDATE tasks SET status=?, error='' WHERE id=?`, TaskRunning, id)
	return err
}

// UpdateProgress 记录进度（控制台展示；结束时会再写一次最终值）。
//
// 只更新仍在 running 的任务：控制台的进度 ticker 是异步的，任务收尾时可能还有
// 一次 tick 在路上，晚到的旧数字会把 FinishTask 写下的收尾值覆盖掉（页面上的
// 统计会回退一小截）。状态守卫放在 SQL 里，调用方不需要额外协调。
func (d *DB) UpdateProgress(id int64, hosts, alive, ports, findings int) error {
	_, err := d.db.Exec(`UPDATE tasks SET hosts=?, alive=?, ports=?, findings=? WHERE id=? AND status=?`,
		hosts, alive, ports, findings, id, TaskRunning)
	return err
}

// FinishTask 任务结束。status 取值见 Task* 常量。
func (d *DB) FinishTask(id int64, status, errMsg string, hosts, alive, ports, findings int) error {
	_, err := d.db.Exec(`UPDATE tasks SET status=?, error=?, hosts=?, alive=?, ports=?, findings=?, finished_at=? WHERE id=?`,
		status, errMsg, hosts, alive, ports, findings, nowText(), id)
	return err
}

// CloseStale 进程重启时把遗留的 pending/running 任务收尾成 stopped。
// 否则台账会永远显示"运行中"，控制台的进度条也永远转。
func (d *DB) CloseStale(reason string) (int64, error) {
	res, err := d.db.Exec(`UPDATE tasks SET status=?, error=?, finished_at=? WHERE status IN (?,?)`,
		TaskStopped, reason, nowText(), TaskPending, TaskRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// SaveTaskLog 把执行日志尾巴写进任务行。控制台的日志只在内存里，
// 任务结束后要能回看"当时为什么没命中"，所以收尾时落一份。
func (d *DB) SaveTaskLog(id int64, log string) error {
	_, err := d.db.Exec(`UPDATE tasks SET log=? WHERE id=?`, log, id)
	return err
}

// ensureColumn 轻量迁移：老台账文件缺列时补上（SQLite 的 ALTER TABLE ADD COLUMN 是 O(1)）
func ensureColumn(db *sql.DB, table, column, decl string) error {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	rows.Close()
	_, err = db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + column + ` ` + decl)
	return err
}

// Tasks 最近的任务列表（全部项目）
func (d *DB) Tasks(limit int) ([]Task, error) { return d.TasksBy(0, limit) }

// TasksBy 按项目过滤的任务列表。projectID > 0 只看该项目；projectID == 0 看全部；
// projectID == -1 只看未分组（project_id = 0）。
func (d *DB) TasksBy(projectID int64, limit int) ([]Task, error) {
	return d.TasksPage(projectID, "", limit, 0)
}

// TasksPage 分页读取任务（id 倒序），keyword 命中名称/目标/命令（大小写不敏感）。
//
// 控制台任务列表需要真正的分页：早先前端写死 limit=200 并在本地过滤，
// 超过 200 条的库会被静默截断，而「共 N 条」只数得到当前页。
func (d *DB) TasksPage(projectID int64, keyword string, limit, offset int) ([]Task, error) {
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	where, args := taskFilterSQL(projectID, keyword)
	rows, err := d.db.Query(`SELECT id,project_id,name,command,targets,mode,status,error,hosts,alive,ports,findings,started_at,finished_at
		FROM tasks`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTasks(rows, false)
}

// CountTasks 统计任务数，过滤口径与 TasksBy 完全一致。
// 控制台列表需要给"共 N 条"一个权威数字（前端自己数只能数到当前 limit 内）。
func (d *DB) CountTasks(projectID int64) (int, error) {
	return d.CountTasksFiltered(projectID, "")
}

// CountTasksFiltered 统计任务数，过滤口径与 TasksPage 完全一致（项目 + 关键字）。
func (d *DB) CountTasksFiltered(projectID int64, keyword string) (int, error) {
	where, args := taskFilterSQL(projectID, keyword)
	var n int
	err := d.db.QueryRow(`SELECT COUNT(*) FROM tasks`+where, args...).Scan(&n)
	return n, err
}

// taskFilterSQL 拼项目 + 关键字条件（两处必须同源，否则"共 N 条"会和列表对不上）。
func taskFilterSQL(projectID int64, keyword string) (string, []any) {
	var conds []string
	var args []any
	switch {
	case projectID > 0:
		conds = append(conds, "project_id=?")
		args = append(args, projectID)
	case projectID < 0:
		conds = append(conds, "project_id=0")
	}
	if kw := strings.TrimSpace(keyword); kw != "" {
		// LIKE 的通配符要转义，否则用户搜 "10%" 会命中一切
		kw = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(kw)
		like := "%" + strings.ToLower(kw) + "%"
		conds = append(conds, "(LOWER(name) LIKE ? ESCAPE '\\' OR LOWER(targets) LIKE ? ESCAPE '\\' OR LOWER(command) LIKE ? ESCAPE '\\')")
		args = append(args, like, like, like)
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// Task 读取单个任务
func (d *DB) Task(id int64) (*Task, error) {
	rows, err := d.db.Query(`SELECT id,project_id,name,command,targets,mode,status,error,hosts,alive,ports,findings,started_at,finished_at,log
		FROM tasks WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, err := scanTasks(rows, true)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, sql.ErrNoRows
	}
	return &list[0], nil
}

func scanTasks(rows *sql.Rows, withLog bool) ([]Task, error) {
	var out []Task
	for rows.Next() {
		var t Task
		var started, finished string
		dest := []any{&t.ID, &t.ProjectID, &t.Name, &t.Command, &t.Targets, &t.Mode, &t.Status, &t.Error,
			&t.Hosts, &t.Alive, &t.Ports, &t.Findings, &started, &finished}
		if withLog {
			dest = append(dest, &t.Log)
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		t.StartedAt = parseTime(started)
		t.FinishedAt = parseTime(finished)
		out = append(out, t)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- 命中

// findingKey 命中身份：同一目标同一插件同一标题视为同一条台账记录。
// 不含 detail/level，避免"证据变了就多一行"。
func findingKey(r plugin.Result) string {
	return fmt.Sprintf("%s|%d|%s|%s", r.Target, r.Port, r.Plugin, r.Title)
}

// Record 写入一条命中：更新台账身份行 + 追加一条出现记录（同一事务）。
// 返回台账行 ID 与是否首次出现。
func (d *DB) Record(taskID int64, r plugin.Result) (int64, bool, error) {
	key := findingKey(r)
	now := nowText()

	dataJSON := ""
	if len(r.Data) > 0 {
		if b, err := json.Marshal(r.Data); err == nil {
			dataJSON = string(b)
		}
	}
	resultJSON := ""
	if b, err := json.Marshal(r); err == nil {
		resultJSON = string(b)
	}

	tx, err := d.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()

	var fid int64
	var hits int
	err = tx.QueryRow(`SELECT id, hits FROM findings WHERE key=?`, key).Scan(&fid, &hits)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, ierr := tx.Exec(`INSERT INTO findings(key,target,port,plugin,kind,severity,title,detail,status,note,hits,first_seen,last_seen,first_task_id,last_task_id)
			VALUES(?,?,?,?,?,?,?,?,?, '',1,?,?,?,?)`,
			key, r.Target, r.Port, r.Plugin, string(r.Kind), string(r.Severity), r.Title, r.Detail,
			StatusPending, now, now, taskID, taskID)
		if ierr != nil {
			return 0, false, ierr
		}
		if fid, err = res.LastInsertId(); err != nil {
			return 0, false, err
		}
		hits = 0
	case err != nil:
		return 0, false, err
	default:
		if _, err := tx.Exec(`UPDATE findings SET severity=?, detail=?, last_seen=?, last_task_id=?, hits=hits+1 WHERE id=?`,
			string(r.Severity), r.Detail, now, taskID, fid); err != nil {
			return 0, false, err
		}
	}

	if _, err := tx.Exec(`INSERT INTO occurrences(finding_id,task_id,severity,detail,data,result,created_at) VALUES(?,?,?,?,?,?,?)`,
		fid, taskID, string(r.Severity), r.Detail, dataJSON, resultJSON, now); err != nil {
		return 0, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return fid, hits == 0, nil
}

const findingCols = `id,key,target,port,plugin,kind,severity,title,detail,status,note,hits,first_seen,last_seen,first_task_id,last_task_id`

func scanFindings(rows *sql.Rows) ([]Finding, error) {
	var out []Finding
	for rows.Next() {
		var f Finding
		var first, last string
		if err := rows.Scan(&f.ID, &f.Key, &f.Target, &f.Port, &f.Plugin, &f.Kind, &f.Severity,
			&f.Title, &f.Detail, &f.Status, &f.Note, &f.Hits, &first, &last, &f.FirstTaskID, &f.LastTaskID); err != nil {
			return nil, err
		}
		f.FirstSeen = parseTime(first)
		f.LastSeen = parseTime(last)
		out = append(out, f)
	}
	return out, rows.Err()
}

// Findings 台账列表查询（带总数）
func (d *DB) Findings(f Filter) ([]Finding, int, error) {
	where, args := buildFindingWhere(f)
	total := 0
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM findings`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	order := " ORDER BY last_seen DESC, id DESC"
	if f.SortBy == "severity" {
		// critical > high > medium > low > info，同级别按最近出现
		order = ` ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
			WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, last_seen DESC`
	}
	q := `SELECT ` + findingCols + ` FROM findings` + where + order + ` LIMIT ? OFFSET ?`
	rows, err := d.db.Query(q, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	list, err := scanFindings(rows)
	return list, total, err
}

// TaskFindings 某次扫描产生的命中（按台账身份去重，附带该次出现）
func (d *DB) TaskFindings(taskID int64) ([]Finding, error) {
	rows, err := d.db.Query(`SELECT `+findingCols+` FROM findings WHERE last_task_id=? OR first_task_id=?
		ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3
		WHEN 'low' THEN 2 ELSE 1 END DESC, id ASC`, taskID, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanFindings(rows)
}

// Finding 读取台账行与其全部出现记录（证据）
func (d *DB) Finding(id int64) (*Finding, []Occurrence, error) {
	rows, err := d.db.Query(`SELECT `+findingCols+` FROM findings WHERE id=?`, id)
	if err != nil {
		return nil, nil, err
	}
	list, err := scanFindings(rows)
	rows.Close()
	if err != nil {
		return nil, nil, err
	}
	if len(list) == 0 {
		return nil, nil, sql.ErrNoRows
	}
	occ, err := d.occurrences(`SELECT id,finding_id,task_id,severity,detail,data,result,created_at
		FROM occurrences WHERE finding_id=? ORDER BY id DESC LIMIT 20`, id)
	if err != nil {
		return nil, nil, err
	}
	return &list[0], occ, nil
}

// Occurrences 某次扫描的全部出现记录（用于导出报告）
func (d *DB) Occurrences(taskID int64) ([]Occurrence, error) {
	return d.occurrences(`SELECT id,finding_id,task_id,severity,detail,data,result,created_at
		FROM occurrences WHERE task_id=? ORDER BY id ASC`, taskID)
}

func (d *DB) occurrences(q string, args ...any) ([]Occurrence, error) {
	rows, err := d.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Occurrence
	for rows.Next() {
		var o Occurrence
		var data, result, created string
		if err := rows.Scan(&o.ID, &o.FindingID, &o.TaskID, &o.Severity, &o.Detail, &data, &result, &created); err != nil {
			return nil, err
		}
		if data != "" {
			_ = json.Unmarshal([]byte(data), &o.Data)
		}
		if result != "" {
			_ = json.Unmarshal([]byte(result), &o.Result)
		}
		o.CreatedAt = parseTime(created)
		out = append(out, o)
	}
	return out, rows.Err()
}

// SetStatus 人工更新台账状态与备注
func (d *DB) SetStatus(id int64, status, note string) error {
	if !ValidStatus(status) {
		return fmt.Errorf("非法台账状态: %q", status)
	}
	res, err := d.db.Exec(`UPDATE findings SET status=?, note=? WHERE id=?`, status, note, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// OccurrenceFilter 出现记录的分页筛选（控制台「命中报告」页用）
type OccurrenceFilter struct {
	Keyword    string
	Severities []string
	TaskID     int64
	Limit      int
	Offset     int
}

// OccurrencesPage 跨任务分页查询出现记录，联表带出台账身份信息
func (d *DB) OccurrencesPage(f OccurrenceFilter) ([]Occurrence, int, error) {
	var conds []string
	var args []any
	if len(f.Severities) > 0 {
		conds = append(conds, "o.severity IN ("+placeholders(len(f.Severities))+")")
		for _, v := range f.Severities {
			args = append(args, strings.ToLower(strings.TrimSpace(v)))
		}
	}
	if f.TaskID > 0 {
		conds = append(conds, "o.task_id=?")
		args = append(args, f.TaskID)
	}
	if q := strings.TrimSpace(f.Keyword); q != "" {
		like := "%" + q + "%"
		conds = append(conds, "(fd.target LIKE ? OR fd.title LIKE ? OR fd.plugin LIKE ? OR o.detail LIKE ?)")
		args = append(args, like, like, like, like)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	total := 0
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM occurrences o JOIN findings fd ON fd.id=o.finding_id`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	q := `SELECT o.id,o.finding_id,o.task_id,o.severity,o.detail,o.data,o.result,o.created_at
		FROM occurrences o JOIN findings fd ON fd.id=o.finding_id` + where + ` ORDER BY o.id DESC LIMIT ? OFFSET ?`
	list, err := d.occurrences(q, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	return list, total, nil
}

// Occurrence 读取单条出现记录（报告详情页用）
func (d *DB) Occurrence(id int64) (*Occurrence, error) {
	list, err := d.occurrences(`SELECT id,finding_id,task_id,severity,detail,data,result,created_at
		FROM occurrences WHERE id=?`, id)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, sql.ErrNoRows
	}
	return &list[0], nil
}

// Stats 概览数据
func (d *DB) Stats() (*Stats, error) {
	s := &Stats{
		BySeverity: map[string]int{},
		ByStatus:   map[string]int{},
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM tasks`).Scan(&s.Tasks); err != nil {
		return nil, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM tasks WHERE status IN ('pending','running')`).Scan(&s.Running); err != nil {
		return nil, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM findings`).Scan(&s.Findings); err != nil {
		return nil, err
	}
	if err := d.db.QueryRow(`SELECT COUNT(*) FROM occurrences`).Scan(&s.Occurrences); err != nil {
		return nil, err
	}
	if err := scanCountMap(d.db, `SELECT severity, COUNT(*) FROM findings GROUP BY severity`, s.BySeverity); err != nil {
		return nil, err
	}
	if err := scanCountMap(d.db, `SELECT status, COUNT(*) FROM findings GROUP BY status`, s.ByStatus); err != nil {
		return nil, err
	}
	s.Open = s.ByStatus[StatusPending] + s.ByStatus[StatusConfirmed]
	s.Fixed = s.ByStatus[StatusFixed]

	rows, err := d.db.Query(`SELECT plugin, COUNT(*) c FROM findings GROUP BY plugin ORDER BY c DESC, plugin ASC LIMIT 12`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var c Count
		if err := rows.Scan(&c.Name, &c.Count); err != nil {
			return nil, err
		}
		s.ByPlugin = append(s.ByPlugin, c)
	}

	if s.RecentTasks, err = d.Tasks(8); err != nil {
		return nil, err
	}
	list, _, err := d.Findings(Filter{Limit: 8})
	if err != nil {
		return nil, err
	}
	s.RecentFindings = list
	return s, nil
}

func scanCountMap(db *sql.DB, q string, dst map[string]int) error {
	rows, err := db.Query(q)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return err
		}
		dst[k] = n
	}
	return rows.Err()
}

// buildFindingWhere 拼装 WHERE（列名固定，值全部走占位符）
func buildFindingWhere(f Filter) (string, []any) {
	var conds []string
	var args []any

	if len(f.Statuses) > 0 {
		conds = append(conds, "status IN ("+placeholders(len(f.Statuses))+")")
		for _, v := range f.Statuses {
			args = append(args, v)
		}
	}
	if len(f.Severities) > 0 {
		conds = append(conds, "severity IN ("+placeholders(len(f.Severities))+")")
		for _, v := range f.Severities {
			args = append(args, v)
		}
	}
	if len(f.Plugins) > 0 {
		conds = append(conds, "plugin IN ("+placeholders(len(f.Plugins))+")")
		for _, v := range f.Plugins {
			args = append(args, v)
		}
	}
	if f.TaskID > 0 {
		conds = append(conds, "(last_task_id=? OR first_task_id=?)")
		args = append(args, f.TaskID, f.TaskID)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		conds = append(conds, "(target LIKE ? OR title LIKE ? OR detail LIKE ? OR plugin LIKE ? OR note LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func placeholders(n int) string {
	if n <= 0 {
		return ""
	}
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}
