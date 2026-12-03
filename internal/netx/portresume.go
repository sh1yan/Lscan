package netx

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// 断点文件版本。格式不兼容时改版本号，旧文件会被明确拒绝而不是解析出半套数据。
const resumeVersion = 2

// 断点写入节奏：每 2000 个探测或 5s 落一次盘（bufio → 操作系统）。
//
// 为什么不每个探测都写：端口扫描的探测速率是千级/秒，逐条 fsync 会把扫描
// 变成磁盘基准测试。这里选择“批量 flush + 至少一次语义”：崩溃时最多丢掉
// 最后一批进度，重启后从最后一个 cursor 之后重扫，connect 扫描是幂等的，
// 重扫不会产生错误结果，只是多花一点时间。
const (
	resumeFlushProbes   = 2000
	resumeFlushInterval = 5 * time.Second
)

// resumeHeader 是断点文件的第一行。
//
// signature 覆盖「排序后的主机 + 全局端口 + 逐主机端口覆盖表」：用它而不是
// 目标字符串，是因为用户可能用不同的写法表达同一批目标（-h 和 -hf），
// 而签名只关心“扫描空间是否相同”。
type resumeHeader struct {
	Kind      string `json:"kind"`
	Version   int    `json:"version"`
	Signature string `json:"signature"`
	// Order 是「按传入顺序」计算的主机指纹。
	//
	// Signature 对主机排序后哈希（容忍 -h / -hf 的不同写法），但 cursor 是
	// scanPlan 里的位置索引：主机顺序一变，cursor 前缀就会落在别的主机上，
	// 造成静默漏扫（A 没扫却已经"完成"）。所以额外记录顺序指纹，顺序不一致
	// 时直接拒绝续扫，而不是把进度套到错误的主机上。
	Order   string `json:"order"`
	Total   int64  `json:"total"`
	Created string `json:"created"`
}

// resumeRecord 是 header 之后的每一行：host（该主机全部端口已尝试）、
// open（已确认开放）、cursor（已连续完成的任务前缀长度）。三种记录都很小，
// 且与端口总数无关，因此 /24 全端口（1677 万探测）时文件里也不会有
// 千万级条目——只有主机数级别的记录加上按开放端口数的记录。
type resumeRecord struct {
	Kind string `json:"kind"`
	Host string `json:"host,omitempty"`
	Port int    `json:"port,omitempty"`
	N    int64  `json:"n,omitempty"`
}

// ResumeStats 是打开断点文件时读到的既有进度。
type ResumeStats struct {
	Resumed     bool
	Hosts       int              // 已完成主机数
	Probes      int64            // 可跳过的探测数（由扫描层结合计划算出）
	Opens       int              // 已记录开放端口数
	OpensByHost map[string][]int // 已记录开放端口（按主机）
	// Created 断点文件创建时间（文件头里的 created 字段，原样字符串）。
	// 续扫时把它打出来：一个三天前的断点文件和十分钟前的，可信度完全不同。
	Created string
}

// PortScanSignature 生成扫描空间的指纹（sha256 hex）。
//
// 排序是必须的：主机/端口的传入顺序可能因为 -h、-hf、-p 的组合而变化，
// 但扫描空间没变；不排序会让同一个文件在下次启动时被误判成“换了目标”。
func PortScanSignature(hosts []string, ports []int, perHost map[string][]int) string {
	h := sha256.New()
	hs := append([]string(nil), hosts...)
	sort.Strings(hs)
	for _, x := range hs {
		h.Write([]byte("H"))
		h.Write([]byte(x))
		h.Write([]byte{0})
	}
	ps := append([]int(nil), ports...)
	sort.Ints(ps)
	for _, p := range ps {
		h.Write([]byte("P"))
		h.Write([]byte(strconv.Itoa(p)))
		h.Write([]byte{0})
	}
	keys := make([]string, 0, len(perHost))
	for k := range perHost {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		h.Write([]byte("K"))
		h.Write([]byte(k))
		h.Write([]byte{0})
		list := append([]int(nil), perHost[k]...)
		sort.Ints(list)
		for _, p := range list {
			h.Write([]byte(strconv.Itoa(p)))
			h.Write([]byte{','})
		}
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// PortOrderSignature 生成「按传入顺序」的主机指纹（sha256 hex）。
//
// 与 PortScanSignature 互补：后者回答"扫的是不是同一批目标"，前者回答
// "这几台目标是不是同一个顺序"。cursor 是位置索引，只有顺序一致时才有意义。
func PortOrderSignature(hosts []string) string {
	h := sha256.New()
	for _, x := range hosts {
		h.Write([]byte("H"))
		h.Write([]byte(x))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// PortResume 是同一次扫描的「读 + 写」进度文件句柄。
//
// 存在的意义是把“扫到一半被 Ctrl-C / 断网 / 机器重启”从“全部重来”变成
// “只补尾部”。它刻意只记三种近乎固定大小的状态：主机完成标记、开放端口、
// 连续完成任务前缀（cursor）。绝不为每台主机的每个端口建集合：/24 全端口
// 是 1677 万个探测，按端口记状态就是几百 MB 内存，扫描器自己先 OOM。
type PortResume struct {
	path  string
	sig   string
	order string
	logf  func(format string, args ...any)

	mu     sync.Mutex
	f      *os.File
	w      *bufio.Writer
	closed bool
	warned bool
	cursor int64
	dirty  bool
	hosts  map[string]struct{}
	stats  ResumeStats
}

// OpenPortResume 打开（或创建）断点文件。
//
// path 为空时返回 (nil, nil)：调用方所有 resume 逻辑都 nil 安全，未指定
// -resume 的扫描不会为此多付一点开销。
func OpenPortResume(path, signature, order string, total int64, logf func(string, ...any)) (*PortResume, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	pr := &PortResume{
		path:  path,
		sig:   signature,
		order: order,
		logf:  logf,
		hosts: make(map[string]struct{}),
	}
	st, err := os.Stat(path)
	switch {
	case err == nil && st.Size() > 0:
		if err := pr.load(total); err != nil {
			return nil, err
		}
		pr.stats.Resumed = true
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("断点文件 %s 无法读取: %w（请换一个路径）", path, err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("断点文件 %s 无法写入: %w（请换一个路径）", path, err)
	}
	pr.f = f
	pr.w = bufio.NewWriterSize(f, 64<<10)
	if !pr.stats.Resumed {
		if err := pr.writeHeader(total); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return pr, nil
}

// load 解析既有断点文件。
//
// 签名不匹配一律报错，绝不静默忽略：静默忽略会把上一批目标的结果当成这一批
// 的结果混进报告，而“结果串批”比“重扫一遍”危险得多，用户也无法从日志里
// 看出自己拿到的是混合数据。
func (pr *PortResume) load(total int64) error {
	data, err := os.ReadFile(pr.path)
	if err != nil {
		return fmt.Errorf("断点文件 %s 无法读取: %w", pr.path, err)
	}

	var (
		first = true
		off   = 0
		good  = 0 // 最后一个完整行结束处的文件偏移
	)
	for off < len(data) {
		start := off
		nl := bytes.IndexByte(data[off:], '\n')
		complete := nl >= 0
		var line []byte
		if complete {
			line = data[off : off+nl]
			off += nl + 1
			good = off
		} else {
			line = data[off:]
			off = len(data)
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if first {
			var hd resumeHeader
			if err := json.Unmarshal(line, &hd); err != nil || hd.Kind != "header" {
				return fmt.Errorf("断点文件 %s 头部损坏或不是断点文件：请删除该文件或换一个路径（-resume）", pr.path)
			}
			if hd.Version != resumeVersion {
				return fmt.Errorf("断点文件 %s 版本 %d 与当前实现（%d）不兼容：请删除该文件或换一个路径（-resume）",
					pr.path, hd.Version, resumeVersion)
			}
			if hd.Signature != pr.sig {
				// 把两边规模都打出来：签名是哈希，用户看不出差在哪，
				// 但"上次 256000 个探测、这次 254000 个"一眼就能定位是改了目标还是改了端口。
				return fmt.Errorf("断点文件 %s 的目标/端口集与本次扫描不一致"+
					"（断点记录 %d 个探测，本次计划 %d 个；签名覆盖主机集合+端口集合，改过其中任何一个都会失效）："+
					"请删除该文件或换一个路径（-resume）", pr.path, hd.Total, total)
			}
			if hd.Order != pr.order {
				return fmt.Errorf("断点文件 %s 记录的目标顺序与本次不同"+
					"（cursor 按位置记录，主机顺序变化会跳过错误的主机）："+
					"请按原来的目标顺序重跑，或删除该文件重新开始（-resume）", pr.path)
			}
			pr.stats.Created = hd.Created
			if hd.Total != total {
				return fmt.Errorf("断点文件 %s 记录的探测总数 %d 与本次计划 %d 不一致：请删除该文件或换一个路径（-resume）",
					pr.path, hd.Total, total)
			}
			first = false
			continue
		}
		if !complete {
			// 崩溃可能把最后一行写了一半：这行不可信，直接丢弃并截断文件，
			// 否则下次追加会粘在这半行后面，把一条坏行变成两条坏行。
			break
		}
		var rec resumeRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			// 坏行之后的内容都不能按位置信任：把可信偏移退回到这一行之前，
			// 否则后续追加的记录会被下一次截断一起删掉。
			good = start
			if pr.logf != nil {
				pr.logf("断点文件 %s 存在无法解析的行，按已解析的进度续扫", pr.path)
			}
			break
		}
		switch rec.Kind {
		case "host":
			pr.hosts[rec.Host] = struct{}{}
		case "open":
			if pr.stats.OpensByHost == nil {
				pr.stats.OpensByHost = make(map[string][]int)
			}
			pr.stats.OpensByHost[rec.Host] = append(pr.stats.OpensByHost[rec.Host], rec.Port)
			pr.stats.Opens++
		case "cursor":
			if rec.N > pr.cursor {
				pr.cursor = rec.N
			}
		}
	}
	if first {
		return fmt.Errorf("断点文件 %s 为空或缺少头部：请删除该文件或换一个路径（-resume）", pr.path)
	}
	if good < len(data) {
		if err := os.Truncate(pr.path, int64(good)); err != nil && pr.logf != nil {
			pr.logf("断点文件 %s 截断尾部失败: %v（续扫仍可进行，但该文件可能继续累积坏行）", pr.path, err)
		}
	}
	pr.stats.Hosts = len(pr.hosts)
	return nil
}

func (pr *PortResume) writeHeader(total int64) error {
	hd := resumeHeader{
		Kind:      "header",
		Version:   resumeVersion,
		Signature: pr.sig,
		Order:     pr.order,
		Total:     total,
		Created:   time.Now().Format(time.RFC3339),
	}
	line, err := json.Marshal(hd)
	if err != nil {
		return err
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if _, err := pr.w.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("断点文件 %s 写入失败: %w", pr.path, err)
	}
	return pr.w.Flush()
}

// Cursor 返回上次已连续完成的任务前缀长度
func (pr *PortResume) Cursor() int64 {
	if pr == nil {
		return 0
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	return pr.cursor
}

// HostDone 报告该主机上次是否已经扫完
func (pr *PortResume) HostDone(host string) bool {
	if pr == nil {
		return false
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	_, ok := pr.hosts[host]
	return ok
}

// Stats 返回打开时读到的既有进度（只读快照）
func (pr *PortResume) Stats() ResumeStats {
	if pr == nil {
		return ResumeStats{}
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	return pr.stats
}

func (pr *PortResume) appendLocked(rec resumeRecord) {
	if pr.closed || pr.w == nil {
		return
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	if _, err := pr.w.Write(append(line, '\n')); err != nil {
		pr.warnErrLocked(err)
	}
}

func (pr *PortResume) warnErrLocked(err error) {
	if pr.warned || pr.logf == nil {
		pr.warned = true
		return
	}
	pr.warned = true
	pr.logf("断点文件 %s 写入失败: %v（扫描继续，但续扫进度可能不完整）", pr.path, err)
}

func (pr *PortResume) markHost(host string) {
	if pr == nil {
		return
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if _, ok := pr.hosts[host]; ok {
		return
	}
	pr.hosts[host] = struct{}{}
	pr.appendLocked(resumeRecord{Kind: "host", Host: host})
}

func (pr *PortResume) markOpen(host string, port int) {
	if pr == nil {
		return
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	pr.appendLocked(resumeRecord{Kind: "open", Host: host, Port: port})
}

// setCursor 只更新内存里的前缀长度，真正落盘在 flush 时一起做（cursor 记录
// 写在 host/open 记录之后，重放时先补齐主机/端口再推进前缀，顺序无关紧要，
// 但一次性 flush 更省 syscall）。
func (pr *PortResume) setCursor(n int64) {
	if pr == nil {
		return
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if n > pr.cursor {
		pr.cursor = n
		pr.dirty = true
	}
}

// Flush 把缓冲写入磁盘，并顺带写一条 cursor 记录
func (pr *PortResume) Flush() {
	if pr == nil {
		return
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	pr.flushLocked()
}

func (pr *PortResume) flushLocked() {
	if pr.closed || pr.w == nil {
		return
	}
	if pr.dirty {
		pr.dirty = false
		pr.appendLocked(resumeRecord{Kind: "cursor", N: pr.cursor})
	}
	if err := pr.w.Flush(); err != nil {
		pr.warnErrLocked(err)
	}
}

// Close 落盘并关闭文件（可重复调用）
func (pr *PortResume) Close() {
	if pr == nil {
		return
	}
	pr.mu.Lock()
	defer pr.mu.Unlock()
	if pr.closed {
		return
	}
	pr.flushLocked()
	pr.closed = true
	if pr.f != nil {
		_ = pr.f.Close()
	}
}

// ---------------------------------------------------------------------------
// resumeTracker：把「任务完成」翻译成断点记录
// ---------------------------------------------------------------------------

// resumeTracker 跟踪任务完成情况，维护两类可持久化进度：
//
//  1. 主机完成标记：某主机的全部端口都尝试过，写一条 host 记录；
//  2. 连续完成任务前缀 cursor：worker 按原子游标顺序取任务，完成顺序基本
//     单调，只有少量乱序。乱序完成的索引放进 pending 集合，等缺口补上再一起
//     前推。pending 的大小受并发（在飞任务数）约束，最多到 pendingCap，
//     不会随探测总数增长。
//
// 注意 cursor 的语义是「已经完成」，而不是「下一条要扫的」：重启后 idx <
// cursor 的任务直接跳过。
type resumeTracker struct {
	pr         *PortResume
	cursor     int64 // 打开文件时的初始前缀（不可变）
	remaining  []atomic.Int64
	cont       atomic.Int64
	mu         sync.Mutex
	pending    map[int64]struct{}
	pendingCap int
	since      int
	last       time.Time
}

func newResumeTracker(pr *PortResume, plan *scanPlan) *resumeTracker {
	if pr == nil || plan == nil {
		return nil
	}
	t := &resumeTracker{
		pr:         pr,
		cursor:     pr.Cursor(),
		remaining:  make([]atomic.Int64, len(plan.hosts)),
		pending:    make(map[int64]struct{}, 1024),
		pendingCap: 65536,
		last:       time.Now(),
	}
	for i := range plan.hosts {
		t.remaining[i].Store(int64(plan.hostPortCount(i)))
	}
	t.cont.Store(t.cursor)
	return t
}

// skip 报告任务是否已被上次扫描覆盖（cursor 前缀内，或整台主机已完成）
func (t *resumeTracker) skip(idx int64, host string) bool {
	if t == nil {
		return false
	}
	return idx < t.cursor || t.pr.HostDone(host)
}

// note 记录一个任务的结果。state 为 open 时写 open 记录；
// 该主机最后一个任务完成时写 host 记录；随后尝试前推 cursor。
func (t *resumeTracker) note(idx int64, hostIdx int, host string, port int, st PortState) {
	if t == nil {
		return
	}
	if st == StateOpen {
		t.pr.markOpen(host, port)
	}
	if t.remaining[hostIdx].Add(-1) == 0 {
		t.pr.markHost(host)
	}
	t.advance(idx)
	if t.shouldFlush() {
		t.flush()
	}
}

// shouldFlush 判断是否该落盘。计数与时间戳都在锁内读写：note 会被多个
// worker 并发调用，裸自增是数据竞争。
func (t *resumeTracker) shouldFlush() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.since++
	return t.since >= resumeFlushProbes || time.Since(t.last) >= resumeFlushInterval
}

func (t *resumeTracker) advance(idx int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.cont.Load()
	if idx < c {
		return
	}
	if idx == c {
		c++
		for {
			if _, ok := t.pending[c]; ok {
				delete(t.pending, c)
				c++
				continue
			}
			break
		}
		t.cont.Store(c)
		return
	}
	// 乱序完成：先挂起，等缺口补上再合并。上限防止极端情况下（一个任务
	// 卡在重试里很久、其它任务一路跑完）这个集合无限增长。
	if len(t.pending) < t.pendingCap {
		t.pending[idx] = struct{}{}
	}
}

func (t *resumeTracker) flush() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.since = 0
	t.last = time.Now()
	t.mu.Unlock()
	t.pr.setCursor(t.cont.Load())
	t.pr.Flush()
}

func (t *resumeTracker) close() {
	if t == nil {
		return
	}
	t.flush()
	t.pr.Close()
}
