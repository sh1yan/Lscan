package pocengine

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"Lscan/pkg/expr"
	"Lscan/pkg/poc"
)

// extractOne 执行单个提取器，返回变量值与是否成功。
func (r *runner) extractOne(e poc.Extractor) (any, bool) {
	typ := strings.ToLower(strings.TrimSpace(e.Type))
	if typ == "" {
		typ = "regex"
	}
	switch typ {
	case "regex", "re":
		return r.extractRegex(e)
	case "kval", "kv":
		return r.extractKV(e)
	case "json":
		return r.extractJSON(e)
	case "literal", "word":
		return r.render(e.Value), true
	case "cel":
		prog, err := getProgram(r.render(e.Value))
		if err != nil {
			r.addErr("提取器 %s 表达式编译失败: %v", e.Name, err)
			return nil, false
		}
		v, err := prog.Eval(r.vars)
		if err != nil {
			r.addErr("提取器 %s 求值失败: %v", e.Name, err)
			return nil, false
		}
		return v, true
	default:
		// 未知类型按正则处理（xray 里 regex 是默认值）
		return r.extractRegex(e)
	}
}

// partSource 按 part 取响应的某一部分（字符串/字节/数字）
func (r *runner) partSource(part string) (any, bool) {
	switch strings.ToLower(strings.TrimSpace(part)) {
	case "", "body":
		if r.lastResp == nil {
			return nil, false
		}
		return r.lastResp["body"], true
	case "raw", "response_raw":
		if r.lastResp == nil {
			return nil, false
		}
		return r.lastResp["raw"], true
	case "header", "headers", "raw_header", "response_header":
		if r.lastResp == nil {
			return nil, false
		}
		return r.lastResp["headers"], true
	case "text", "response_text":
		if r.lastResp == nil {
			return nil, false
		}
		return r.lastResp["body"], true
	case "status", "code":
		if r.lastResp == nil {
			return nil, false
		}
		return r.lastResp["status"], true
	case "request", "request_raw":
		if r.lastReq == nil {
			return nil, false
		}
		return r.lastReq["raw"], true
	case "request_body":
		if r.lastReq == nil {
			return nil, false
		}
		return r.lastReq["body"], true
	case "request_header":
		if r.lastReq == nil {
			return nil, false
		}
		return r.lastReq["headers"], true
	default:
		if r.lastResp == nil {
			return nil, false
		}
		return r.lastResp["body"], true
	}
}

func (r *runner) extractRegex(e poc.Extractor) (any, bool) {
	src, ok := r.partSource(e.Part)
	if !ok {
		return nil, false
	}
	var text string
	switch v := src.(type) {
	case []byte:
		text = string(v)
	case string:
		text = v
	default:
		text = expr.ToString(v)
	}
	re, err := regexp.Compile(e.Regex)
	if err != nil {
		r.addErr("提取器 %s 正则编译失败: %v", e.Name, err)
		return nil, false
	}
	pick := func(m []string) (any, bool) {
		if m == nil {
			return nil, false
		}
		group := strings.TrimSpace(e.Group)
		if group == "" {
			return m[0], true
		}
		if idx, err := strconv.Atoi(group); err == nil {
			if idx >= 0 && idx < len(m) {
				return m[idx], true
			}
			return nil, false
		}
		for i, name := range re.SubexpNames() {
			if name == group && i < len(m) {
				return m[i], true
			}
		}
		return nil, false
	}
	if e.All {
		matches := re.FindAllStringSubmatch(text, -1)
		var out []any
		for _, m := range matches {
			if v, ok := pick(m); ok {
				out = append(out, v)
			}
		}
		return out, len(out) > 0
	}
	return pick(re.FindStringSubmatch(text))
}

func (r *runner) extractKV(e poc.Extractor) (any, bool) {
	src, ok := r.partSource(e.Part)
	if !ok {
		return nil, false
	}
	key := strings.TrimSpace(e.Key)
	if key == "" {
		return nil, false
	}
	// 响应头直接查表（大小写不敏感）
	if m, isMap := src.(map[string]string); isMap {
		for k, v := range m {
			if strings.EqualFold(k, key) {
				return v, true
			}
		}
		return nil, false
	}
	var text string
	switch v := src.(type) {
	case []byte:
		text = string(v)
	case string:
		text = v
	default:
		return nil, false
	}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var k, v string
		if idx := strings.Index(line, ":"); idx > 0 {
			k, v = strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:])
		} else if idx := strings.Index(line, "="); idx > 0 {
			k, v = strings.TrimSpace(line[:idx]), strings.TrimSpace(line[idx+1:])
		} else {
			continue
		}
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func (r *runner) extractJSON(e poc.Extractor) (any, bool) {
	src, ok := r.partSource(e.Part)
	if !ok {
		return nil, false
	}
	var data []byte
	switch v := src.(type) {
	case []byte:
		data = v
	case string:
		data = []byte(v)
	default:
		return nil, false
	}
	val, ok := jsonLookup(data, e.Path)
	if !ok {
		return nil, false
	}
	return val, true
}

// jsonLookup 简化版 JSON Path：支持 $.a.b[0].c / a.b / [0]。
func jsonLookup(data []byte, path string) (any, bool) {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, false
	}
	path = strings.TrimSpace(path)
	path = strings.TrimPrefix(path, "$")
	path = strings.TrimPrefix(path, ".")
	if path == "" {
		return root, true
	}
	// 归一成段：a, b, [0]
	var segs []string
	var cur strings.Builder
	for i := 0; i < len(path); i++ {
		c := path[i]
		switch c {
		case '.':
			if cur.Len() > 0 {
				segs = append(segs, cur.String())
				cur.Reset()
			}
		case '[':
			if cur.Len() > 0 {
				segs = append(segs, cur.String())
				cur.Reset()
			}
			j := strings.IndexByte(path[i:], ']')
			if j < 0 {
				return nil, false
			}
			segs = append(segs, path[i:i+j+1])
			i += j
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		segs = append(segs, cur.String())
	}

	cur2 := root
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		if strings.HasPrefix(seg, "[") && strings.HasSuffix(seg, "]") {
			idxStr := strings.Trim(seg, "[]")
			idx, err := strconv.Atoi(idxStr)
			if err != nil {
				return nil, false
			}
			arr, ok := cur2.([]any)
			if !ok || idx < 0 || idx >= len(arr) {
				return nil, false
			}
			cur2 = arr[idx]
			continue
		}
		m, ok := cur2.(map[string]any)
		if !ok {
			return nil, false
		}
		mv, ok := m[seg]
		if !ok {
			// 宽松处理键名大小写
			found := false
			for k, v := range m {
				if strings.EqualFold(k, seg) {
					mv, found = v, true
					break
				}
			}
			if !found {
				return nil, false
			}
		}
		cur2 = mv
	}
	return cur2, true
}
