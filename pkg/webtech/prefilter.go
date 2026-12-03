package webtech

import (
	"sort"
	"strconv"
	"strings"
	"sync"
)

// 为什么需要预筛
//
// 内置库有 1.6 万条规则、2 万条正则。素材再大也只有几百 KB，但如果对每条正则都跑
// 一遍，一页就是「2 万次正则 × 每页文本」的成本，扫上百个 URL 直接把时间吃光。
//
// 做法：每条匹配式先用 literalHint 抽一个「必现字面量」，把所有字面量建成一个
// Aho-Corasick 自动机；扫一遍素材就能知道「哪些字面量真的出现在这页里」，只有这些
// 规则需要跑正则。抽不出字面量的规则（存在性判据、以字符类开头的正则）进 always
// 集合，它们大多是对 cookie / meta / header 的 map 查找，几乎零成本。
//
// 为什么不用「3 字节窗口表」那种更短的写法：它只保证是超集，碰到 4MB 的大页面会放进
// 几百条假候选，每条候选的字面量校验都要扫完整个页面——实测单页 7 秒。自动机给出的
// 是精确集合，一页通常只剩几十条候选，单页 1ms 量级。
//
// 为什么不引第三方 AC 库：这里只需要「存在性」一个能力，实现一百多行、内存几 MB，
// 比引依赖更可控。
const minLiteral = 3

// prefilter 规则预筛索引（构建后只读，可并发使用）
type prefilter struct {
	// 自动机的 CSR 布局：节点 v 的边在 [edgeStart[v], edgeStart[v+1]) 区间
	edgeChar   []byte
	edgeTarget []int32
	edgeStart  []int32
	fail       []int32
	// 输出链：节点自身的输出挂在 outHead，outLink 指向 fail 链上最近的输出节点
	outHead []int32
	outLink []int32
	// outNext 把同一节点上的多个字面量串起来（下标是字面量号）
	outNext []int32
	// patternRule 字面量号 → 规则下标
	patternRule []int32
	// always 没有可用字面量的规则：每题都要跑正则
	always []int32
	nodes  int32
}

func buildPrefilter(rules []*Rule) *prefilter {
	pf := &prefilter{}
	// 1) 收集字面量：同一规则的多条匹配式各算一条，任一命中即为候选
	var literals []string
	for i, r := range rules {
		always := len(r.Match) == 0
		for j := range r.Match {
			m := &r.Match[j]
			if !m.hasPattern || !m.hasLit || len(m.literal) < minLiteral {
				always = true
				continue
			}
			literals = append(literals, strings.ToLower(m.literal))
			pf.patternRule = append(pf.patternRule, int32(i))
		}
		if always {
			pf.always = append(pf.always, int32(i))
		}
	}

	// 2) 建 trie：用一张全局 map 存 (节点, 字节) → 子节点，比每节点一个 map 省得多
	type key struct {
		node int32
		ch   byte
	}
	children := make(map[key]int32, len(literals)*4)
	pf.nodes = 1 // 0 号是根
	terminal := make(map[int32][]int32, len(literals))
	for pid, lit := range literals {
		state := int32(0)
		for i := 0; i < len(lit); i++ {
			k := key{state, lit[i]}
			next, ok := children[k]
			if !ok {
				next = pf.nodes
				pf.nodes++
				children[k] = next
			}
			state = next
		}
		terminal[state] = append(terminal[state], int32(pid))
	}

	// 3) 转 CSR：每个节点的边按字节排序，匹配时二分
	type edge struct {
		ch byte
		to int32
	}
	edges := make([][]edge, pf.nodes)
	for k, to := range children {
		edges[k.node] = append(edges[k.node], edge{k.ch, to})
	}
	pf.edgeStart = make([]int32, pf.nodes+1)
	pf.edgeChar = make([]byte, 0, len(children))
	pf.edgeTarget = make([]int32, 0, len(children))
	for n := int32(0); n < pf.nodes; n++ {
		pf.edgeStart[n] = int32(len(pf.edgeChar))
		list := edges[n]
		sort.Slice(list, func(a, b int) bool { return list[a].ch < list[b].ch })
		for _, e := range list {
			pf.edgeChar = append(pf.edgeChar, e.ch)
			pf.edgeTarget = append(pf.edgeTarget, e.to)
		}
	}
	pf.edgeStart[pf.nodes] = int32(len(pf.edgeChar))

	// 4) fail 链 + 输出链
	pf.fail = make([]int32, pf.nodes)
	pf.outHead = make([]int32, pf.nodes)
	pf.outLink = make([]int32, pf.nodes)
	pf.outNext = make([]int32, len(pf.patternRule))
	for n := int32(0); n < pf.nodes; n++ {
		pf.outHead[n] = -1
		pf.outLink[n] = -1
	}
	for i := range pf.outNext {
		pf.outNext[i] = -1
	}
	for node, pids := range terminal {
		for i, pid := range pids {
			if i == 0 {
				pf.outHead[node] = pid
			} else {
				pf.outNext[pids[i-1]] = pid
			}
		}
	}
	pf.buildFail()
	return pf
}

func (pf *prefilter) buildFail() {
	queue := make([]int32, 0, 1024)
	for e := pf.edgeStart[0]; e < pf.edgeStart[1]; e++ {
		pf.fail[pf.edgeTarget[e]] = 0
		queue = append(queue, pf.edgeTarget[e])
	}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		// 输出链：指向 fail 链上最近的「有输出」节点。根没有输出（fail 链到此为止）。
		if fv := pf.fail[v]; fv != 0 {
			if pf.outHead[fv] != -1 {
				pf.outLink[v] = fv
			} else {
				pf.outLink[v] = pf.outLink[fv]
			}
		}
		for e := pf.edgeStart[v]; e < pf.edgeStart[v+1]; e++ {
			ch := pf.edgeChar[e]
			u := pf.edgeTarget[e]
			// 每条边各自从 fail[v] 起走，不能复用一个被改写的 f：
			// 复用会让第二个子节点继承上一个子节点的 fail，整棵自动机随之失真。
			f := pf.fail[v]
			for {
				if next, ok := pf.step(f, ch); ok {
					pf.fail[u] = next
					break
				}
				if f == 0 {
					pf.fail[u] = 0
					break
				}
				f = pf.fail[f]
			}
			queue = append(queue, u)
		}
	}
}

// step 在 CSR 边上二分查找一次转移
func (pf *prefilter) step(state int32, ch byte) (int32, bool) {
	lo, hi := pf.edgeStart[state], pf.edgeStart[state+1]
	for lo < hi {
		mid := (lo + hi) / 2
		switch c := pf.edgeChar[mid]; {
		case c < ch:
			lo = mid + 1
		case c > ch:
			hi = mid
		default:
			return pf.edgeTarget[mid], true
		}
	}
	return 0, false
}

// 候选掩码用定长 []bool，复用以避免每页一次分配
var candPool = sync.Pool{New: func() any { return new([]bool) }}

func getCandidateBuf(n int) []bool {
	ptr := candPool.Get().(*[]bool)
	buf := *ptr
	if cap(buf) < n {
		buf = make([]bool, n)
	}
	buf = buf[:n]
	for i := range buf {
		buf[i] = false
	}
	return buf
}

func putCandidateBuf(buf []bool) {
	if cap(buf) < 1024 {
		return
	}
	candPool.Put(&buf)
}

// candidates 返回「需要跑正则验证」的规则掩码。
// blob 必须是已小写化的素材，n 是规则总数（掩码长度）。
func (pf *prefilter) candidates(blob []byte, n int) []bool {
	out := getCandidateBuf(n)
	for _, i := range pf.always {
		out[i] = true
	}
	if pf.nodes == 0 || len(pf.edgeStart) == 0 {
		return out
	}
	state := int32(0)
	for i := 0; i < len(blob); i++ {
		ch := blob[i]
		for {
			if next, ok := pf.step(state, ch); ok {
				state = next
				break
			}
			if state == 0 {
				break
			}
			state = pf.fail[state]
		}
		for v := state; v >= 0; v = pf.outLink[v] {
			if pf.outHead[v] == -1 {
				continue
			}
			for pid := pf.outHead[v]; pid >= 0; pid = pf.outNext[pid] {
				out[pf.patternRule[pid]] = true
			}
		}
	}
	return out
}

// blob 把一次响应的全部素材小写化拼成一段文本，供预筛扫描。
//
// 合并成一个 blob 是安全的：预筛只判断「这些字节是否出现过」，某个字面量只要出现在
// 任何一个素材里，就一定出现在拼出来的 blob 里；跨素材边界的假阳性最多让一条规则多
// 跑一次正则，不会产生误报。
//
// 小写化同样只影响预筛：字面量一律按小写登记，正文小写后比较，大小写敏感的规则也
// 只是多进候选集，最终仍由正则定案。
func (db *DB) blob(m Material) []byte {
	var b strings.Builder
	size := len(m.Body) + len(m.HeaderBlock) + len(m.Title) + len(m.ScriptSrc) +
		len(m.Scripts) + len(m.CSS) + 64
	for _, v := range m.Header {
		size += len(v) + 8
	}
	for _, v := range m.Cookies {
		size += len(v) + 8
	}
	for k, v := range m.Meta {
		size += len(k) + len(v) + 8
	}
	b.Grow(size)

	b.WriteString(m.HeaderBlock)
	b.WriteByte('\n')
	b.Write(m.Body)
	b.WriteByte('\n')
	b.WriteString(m.Title)
	b.WriteByte('\n')
	b.WriteString(m.ScriptSrc)
	b.WriteByte('\n')
	b.WriteString(m.Scripts)
	b.WriteByte('\n')
	b.WriteString(m.CSS)
	b.WriteByte('\n')
	b.WriteString(m.URL)
	for k, v := range m.Header {
		b.WriteByte('\n')
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(v)
	}
	for k, v := range m.Cookies {
		b.WriteByte('\n')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
	}
	for k, v := range m.Meta {
		b.WriteByte('\n')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(v)
	}
	if m.HasFavicon {
		b.WriteByte('\n')
		b.WriteString(strconv.FormatInt(m.FaviconHash, 10))
	}
	raw := b.String()

	// 只做一次 ASCII 小写化：比 strings.ToLower 少一次 Unicode 扫描，
	// 且对非 ASCII 内容保持原样（中文标题的正则匹配仍然有效）。
	out := make([]byte, len(raw))
	changed := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
			changed = true
		}
		out[i] = c
	}
	if !changed {
		return []byte(raw)
	}
	return out
}
