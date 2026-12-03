package ledger

// 资产发现（assets / asset_scans）。
//
// 为什么单独一张表：
//   - findings 的身份是「问题」：目标+端口+插件+标题，带处置状态机（待确认/误报/已修复）。
//     开放端口不是问题，没有"误报"这一说，塞进 findings 会污染台账口径；
//   - 端口开放结果过去只写进日志，任务结束就散了，页面上看不到"这台机器到底开了什么"。
//
// 数据模型：
//
//	assets       一台主机的一个开放端口 = 一行，(host,port) 唯一
//	asset_scans  某次扫描看到某个端口的记录 = 一行，同一任务同一端口只记一条
//
// 聚合列（hits/首末时间/首末任务）由 asset_scans 推导，删任务时按剩余记录重算，
// 因此"删掉一次误扫"不会留下凭空出现的资产。

import (
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"Lscan/pkg/portdb"
)

// Asset 资产发现行：一台主机的一个开放端口
type Asset struct {
	ID          int64     `json:"id"`
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	Service     string    `json:"service"`    // 端口对应服务（ssh/http/redis…，来自端口表或指纹）
	Title       string    `json:"title"`      // web 标题 / 指纹等可读标识
	Hits        int       `json:"hits"`       // 在多少次扫描里见过
	FirstSeen   time.Time `json:"first_seen"` // 首次发现
	LastSeen    time.Time `json:"last_seen"`  // 最近发现
	FirstTaskID int64     `json:"first_task_id"`
	LastTaskID  int64     `json:"last_task_id"`
	ProjectID   int64     `json:"project_id"`             // 最近一次扫描所属项目（0 = 未分组）
	ProjectName string    `json:"project_name,omitempty"` // 项目名（联表带出，省得前端再查）
}

// AssetFilter 资产查询条件
type AssetFilter struct {
	Query     string // 模糊匹配 host / service / title / port
	Service   string // 精确匹配服务名（如 http）
	TaskID    int64  // >0 只看某次扫描发现过的资产
	ProjectID int64  // >0 只看该项目；-1 = 未分组；0 = 全部
	Limit     int
	Offset    int
	SortBy    string // "" = 最近发现优先；host = 按主机；port = 按端口
}

// PortCount 端口-数量对
type PortCount struct {
	Port  int `json:"port"`
	Count int `json:"count"`
}

// AssetSummary 资产概览：条数、主机数、端口种类 + 高频服务/端口
type AssetSummary struct {
	Total     int         `json:"total"`
	Hosts     int         `json:"hosts"`
	Ports     int         `json:"ports"`
	ByService []Count     `json:"by_service,omitempty"`
	ByPort    []PortCount `json:"by_port,omitempty"`
}

const assetCols = `a.id,a.host,a.port,a.service,a.title,a.hits,a.first_seen,a.last_seen,
	a.first_task_id,a.last_task_id,COALESCE(t.project_id,0),COALESCE(p.name,'')`

const assetFrom = ` FROM assets a
	LEFT JOIN tasks t ON t.id=a.last_task_id
	LEFT JOIN projects p ON p.id=t.project_id`

// RecordAsset 记录"某次扫描看到某个开放端口"。
//
// 幂等：同一任务重复上报同一端口只保留一条 asset_scans（端口扫描先写服务名、
// webtitle 之后补标题，走的是同一个入口），hits 只在"这次扫描第一次看到"时 +1。
// 空的 service/title 不会把已有值覆盖掉。
func (d *DB) RecordAsset(taskID int64, host string, port int, service, title string) error {
	host = normalizeAssetHost(host)
	if host == "" || port <= 0 || port > 65535 {
		return nil // 缺主机/端口的调用（纯 URL 扫描里的无端口结果）直接忽略
	}
	service = clip(strings.TrimSpace(service), 64)
	title = clip(strings.TrimSpace(title), 200)
	now := nowText()

	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var aid int64
	newAsset := false
	err = tx.QueryRow(`SELECT id FROM assets WHERE host=? AND port=?`, host, port).Scan(&aid)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, ierr := tx.Exec(`INSERT INTO assets(host,port,service,title,hits,first_seen,last_seen,first_task_id,last_task_id)
			VALUES(?,?,?,?,1,?,?,?,?)`, host, port, service, title, now, now, taskID, taskID)
		if ierr != nil {
			return fmt.Errorf("写入资产失败: %w", ierr)
		}
		if aid, err = res.LastInsertId(); err != nil {
			return err
		}
		newAsset = true
	case err != nil:
		return err
	default:
		if _, err := tx.Exec(`UPDATE assets SET last_seen=?, last_task_id=?,
			service=CASE WHEN ?<>'' THEN ? ELSE service END,
			title=CASE WHEN ?<>'' THEN ? ELSE title END WHERE id=?`,
			now, taskID, service, service, title, title, aid); err != nil {
			return err
		}
	}

	var seen int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM asset_scans WHERE asset_id=? AND task_id=?`, aid, taskID).Scan(&seen); err != nil {
		return err
	}
	switch {
	case seen == 0:
		if _, err := tx.Exec(`INSERT INTO asset_scans(asset_id,task_id,service,title,seen_at) VALUES(?,?,?,?,?)`,
			aid, taskID, service, title, now); err != nil {
			return err
		}
		if !newAsset {
			// 新资产插入时 hits 已经是 1，这里只给"老资产再次被扫到"累加
			if _, err := tx.Exec(`UPDATE assets SET hits=hits+1 WHERE id=?`, aid); err != nil {
				return err
			}
		}
	case service != "" || title != "":
		if _, err := tx.Exec(`UPDATE asset_scans SET
			service=CASE WHEN ?<>'' THEN ? ELSE service END,
			title=CASE WHEN ?<>'' THEN ? ELSE title END
			WHERE asset_id=? AND task_id=?`, service, service, title, title, aid, taskID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Assets 资产列表（带过滤后的总数与概览）。
func (d *DB) Assets(f AssetFilter) ([]Asset, int, AssetSummary, error) {
	where, args := buildAssetWhere(f)
	sum, err := d.assetSummary(where, args)
	if err != nil {
		return nil, 0, AssetSummary{}, err
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	order := " ORDER BY a.last_seen DESC, a.id DESC"
	switch f.SortBy {
	case "host":
		order = " ORDER BY a.host ASC, a.port ASC"
	case "port":
		order = " ORDER BY a.port ASC, a.host ASC"
	}
	rows, err := d.db.Query(`SELECT `+assetCols+assetFrom+where+order+` LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, AssetSummary{}, err
	}
	defer rows.Close()
	list, err := scanAssets(rows)
	if err != nil {
		return nil, 0, AssetSummary{}, err
	}
	return list, sum.Total, sum, nil
}

// TaskAssets 某次扫描发现的资产（任务详情用，按主机+端口排序）
func (d *DB) TaskAssets(taskID int64) ([]Asset, error) {
	rows, err := d.db.Query(`SELECT a.id,a.host,a.port,a.service,
		COALESCE(NULLIF(s.title,''),a.title),a.hits,s.seen_at,s.seen_at,a.first_task_id,a.last_task_id,0,''
		FROM asset_scans s JOIN assets a ON a.id=s.asset_id
		WHERE s.task_id=? ORDER BY a.host ASC, a.port ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAssets(rows)
}

// AssetSummary 全量资产概览（不做过滤，概览页用）
func (d *DB) AssetSummary() (AssetSummary, error) {
	return d.assetSummary("", nil)
}

func (d *DB) assetSummary(where string, args []any) (AssetSummary, error) {
	var sum AssetSummary
	err := d.db.QueryRow(`SELECT COUNT(*), COUNT(DISTINCT a.host), COUNT(DISTINCT a.port)`+assetFrom+where, args...).
		Scan(&sum.Total, &sum.Hosts, &sum.Ports)
	if err != nil {
		return sum, err
	}
	svcWhere := " WHERE a.service<>''"
	if strings.TrimSpace(where) != "" {
		svcWhere = where + " AND a.service<>''"
	}
	svcRows, err := d.db.Query(`SELECT a.service, COUNT(*) c`+assetFrom+svcWhere+
		` GROUP BY a.service ORDER BY c DESC, a.service ASC LIMIT 8`, args...)
	if err == nil {
		for svcRows.Next() {
			var c Count
			if err := svcRows.Scan(&c.Name, &c.Count); err != nil {
				break
			}
			sum.ByService = append(sum.ByService, c)
		}
		svcRows.Close()
	}
	portWhere := where
	if strings.TrimSpace(portWhere) == "" {
		portWhere = " WHERE 1=1"
	}
	portRows, err := d.db.Query(`SELECT a.port, COUNT(*) c`+assetFrom+portWhere+
		` GROUP BY a.port ORDER BY c DESC, a.port ASC LIMIT 8`, args...)
	if err == nil {
		for portRows.Next() {
			var p PortCount
			if err := portRows.Scan(&p.Port, &p.Count); err != nil {
				break
			}
			sum.ByPort = append(sum.ByPort, p)
		}
		portRows.Close()
	}
	return sum, nil
}

// pruneTaskAssets 删任务时回收资产记录（在调用方的事务里执行）
func pruneTaskAssets(tx *sql.Tx, taskID int64) error {
	rows, err := tx.Query(`SELECT DISTINCT asset_id FROM asset_scans WHERE task_id=?`, taskID)
	if err != nil {
		return err
	}
	var aids []int64
	for rows.Next() {
		var aid int64
		if err := rows.Scan(&aid); err != nil {
			rows.Close()
			return err
		}
		aids = append(aids, aid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM asset_scans WHERE task_id=?`, taskID); err != nil {
		return err
	}
	for _, aid := range aids {
		var n int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM asset_scans WHERE asset_id=?`, aid).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.Exec(`DELETE FROM assets WHERE id=?`, aid); err != nil {
				return err
			}
			continue
		}
		var hits int
		var first, last, firstTask, lastTask, service, title string
		// 服务名/标题取剩余记录里最近一次的非空值，避免删任务后标识变空
		err := tx.QueryRow(`SELECT COUNT(*), MIN(seen_at), MAX(seen_at), MIN(task_id), MAX(task_id),
			COALESCE((SELECT service FROM asset_scans WHERE asset_id=? AND service<>'' ORDER BY id DESC LIMIT 1),''),
			COALESCE((SELECT title FROM asset_scans WHERE asset_id=? AND title<>'' ORDER BY id DESC LIMIT 1),'')
			FROM asset_scans WHERE asset_id=?`, aid, aid, aid).
			Scan(&hits, &first, &last, &firstTask, &lastTask, &service, &title)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE assets SET hits=?, first_seen=?, last_seen=?, first_task_id=?, last_task_id=?,
			service=?, title=? WHERE id=?`,
			hits, first, last, firstTask, lastTask, service, title, aid); err != nil {
			return err
		}
	}
	return nil
}

func scanAssets(rows *sql.Rows) ([]Asset, error) {
	var out []Asset
	for rows.Next() {
		var a Asset
		var first, last string
		if err := rows.Scan(&a.ID, &a.Host, &a.Port, &a.Service, &a.Title, &a.Hits,
			&first, &last, &a.FirstTaskID, &a.LastTaskID, &a.ProjectID, &a.ProjectName); err != nil {
			return nil, err
		}
		a.FirstSeen = parseTime(first)
		a.LastSeen = parseTime(last)
		out = append(out, a)
	}
	return out, rows.Err()
}

// buildAssetWhere 拼装 WHERE（列名固定，值全部走占位符）
func buildAssetWhere(f AssetFilter) (string, []any) {
	var conds []string
	var args []any

	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		conds = append(conds, "(a.host LIKE ? OR a.service LIKE ? OR a.title LIKE ? OR CAST(a.port AS TEXT) LIKE ?)")
		args = append(args, like, like, like, like)
	}
	if svc := strings.TrimSpace(f.Service); svc != "" {
		conds = append(conds, "a.service=?")
		args = append(args, svc)
	}
	if f.TaskID > 0 {
		conds = append(conds, "EXISTS(SELECT 1 FROM asset_scans s WHERE s.asset_id=a.id AND s.task_id=?)")
		args = append(args, f.TaskID)
	}
	switch {
	case f.ProjectID > 0:
		conds = append(conds, "COALESCE(t.project_id,0)=?")
		args = append(args, f.ProjectID)
	case f.ProjectID < 0:
		conds = append(conds, "COALESCE(t.project_id,0)=0")
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// normalizeAssetHost 统一主机写法：去 scheme/path、去端口、去 IPv6 方括号、转小写
func normalizeAssetHost(h string) string {
	h = strings.TrimSpace(h)
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	h = strings.TrimSpace(h)
	if strings.HasPrefix(h, "[") {
		// [fe80::1]:8080 → fe80::1
		if i := strings.Index(h, "]"); i > 0 {
			return strings.TrimSpace(h[1:i])
		}
		return strings.Trim(h, "[]")
	}
	// "10.0.0.5:8080" 这类带端口的写法只保留主机部分
	if i := strings.LastIndex(h, ":"); i > 0 && strings.Count(h, ":") == 1 {
		if _, err := strconv.Atoi(h[i+1:]); err == nil {
			h = h[:i]
		}
	}
	return strings.ToLower(strings.TrimSpace(h))
}

// clip 截断过长文本（资产标识来自目标页面，不让它把表格撑爆）
func clip(s string, max int) string {
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	return string([]rune(s)[:max]) + "…"
}

// backfillAssets 老台账第一次升级到带资产表时，用 findings 回填一次。
//
// findings 的存在本身就说明那个端口当时是开放的，因此这是无损推断；
// 只在 assets 为空时执行，不覆盖已经积累的资产数据。服务名取端口表的默认协议。
func backfillAssets(db *sql.DB) error {
	var assets, findings int
	if err := db.QueryRow(`SELECT COUNT(*) FROM assets`).Scan(&assets); err != nil {
		return err
	}
	if assets > 0 {
		return nil
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM findings WHERE port>0`).Scan(&findings); err != nil {
		return err
	}
	if findings == 0 {
		return nil
	}

	type agg struct {
		first, last      string
		firstTask, lastT int64
	}
	rows, err := db.Query(`SELECT target,port,first_seen,last_seen,first_task_id,last_task_id
		FROM findings WHERE port>0 ORDER BY id ASC`)
	if err != nil {
		return err
	}
	merged := map[string]*agg{}
	order := make([]string, 0, findings)
	for rows.Next() {
		var target, first, last string
		var port int
		var firstTask, lastTask int64
		if err := rows.Scan(&target, &port, &first, &last, &firstTask, &lastTask); err != nil {
			rows.Close()
			return err
		}
		host := normalizeAssetHost(target)
		if host == "" {
			continue
		}
		key := host + "|" + strconv.Itoa(port)
		a, ok := merged[key]
		if !ok {
			merged[key] = &agg{first: first, last: last, firstTask: firstTask, lastT: lastTask}
			order = append(order, key)
			continue
		}
		// 字符串按 RFC3339 可直接比较先后
		if first != "" && (a.first == "" || first < a.first) {
			a.first = first
		}
		if last > a.last {
			a.last = last
		}
		if firstTask > 0 && (a.firstTask == 0 || firstTask < a.firstTask) {
			a.firstTask = firstTask
		}
		if lastTask > a.lastT {
			a.lastT = lastTask
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(order) == 0 {
		return nil
	}

	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, key := range order {
		a := merged[key]
		host, portStr, _ := strings.Cut(key, "|")
		port, _ := strconv.Atoi(portStr)
		service := portdb.PortDefaultProtocol(port)
		res, err := tx.Exec(`INSERT OR IGNORE INTO assets(host,port,service,title,hits,first_seen,last_seen,first_task_id,last_task_id)
			VALUES(?,?,?,'',1,?,?,?,?)`, host, port, service, a.first, a.last, a.firstTask, a.lastT)
		if err != nil {
			return err
		}
		aid, _ := res.LastInsertId()
		if aid == 0 {
			// OR IGNORE 命中已有行时 LastInsertId 不可靠，回查一次
			if err := tx.QueryRow(`SELECT id FROM assets WHERE host=? AND port=?`, host, port).Scan(&aid); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT INTO asset_scans(asset_id,task_id,service,title,seen_at) VALUES(?,?,?,'',?)`,
			aid, a.lastT, service, a.last); err != nil {
			return err
		}
	}
	return tx.Commit()
}
