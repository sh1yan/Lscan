package expr

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"Lscan/pkg/mmh3"
)

// builtins 是表达式可用的全部内置函数/方法。
//
// 约定：方法调用 s.contains(x) 与函数调用 contains(s, x) 完全等价——求值器
// 会把接收者作为第一个参数传进来。这与 xray v2 的 DSL 用法一致。
var builtins map[string]func(args []any) (any, error)

func init() {
	builtins = map[string]func(args []any) (any, error){
		// ---------- 字符串 ----------
		"contains":    func(a []any) (any, error) { return strContains(a, false) },
		"icontains":   func(a []any) (any, error) { return strContains(a, true) },
		"startswith":  strStartsWith,
		"startsWith":  strStartsWith,
		"endswith":    strEndsWith,
		"endsWith":    strEndsWith,
		"matches":     func(a []any) (any, error) { return regexMatch(a) },
		"rmatches":    func(a []any) (any, error) { return regexMatch(a) },
		"bmatches":    func(a []any) (any, error) { return regexMatch(a) },
		"repeat":      strRepeat,
		"substr":      strSubstr,
		"replaceAll":  strReplaceAll,
		"replaceall":  strReplaceAll,
		"trim":        strTrim,
		"tolower":     strToLower,
		"toLower":     strToLower,
		"lower":       strToLower,
		"toupper":     strToUpper,
		"toUpper":     strToUpper,
		"upper":       strToUpper,
		"printable":   strPrintable,
		"split":       strSplit,
		"length":      valueLength,
		"len":         valueLength,
		"string":      func(a []any) (any, error) { return argString(a, 0) },
		"tostring":    func(a []any) (any, error) { return argString(a, 0) },
		"int":         strToInt,
		"float":       strToFloat,
		"bool":        toBool,
		"bytes":       func(a []any) (any, error) { return argBytes(a, 0) },
		"toBytes":     func(a []any) (any, error) { return argBytes(a, 0) },
		"tobytes":     func(a []any) (any, error) { return argBytes(a, 0) },
		"toUtf8":      func(a []any) (any, error) { return argString(a, 0) },
		"format":      noopUnsupported("format"),
		"join":        strJoin,
		"indexOf":     strIndex,
		"lastIndexOf": strIndex,

		// ---------- 字节串 ----------
		"bcontains":   func(a []any) (any, error) { return bytesContains(a, false) },
		"ibcontains":  func(a []any) (any, error) { return bytesContains(a, true) },
		"bstartsWith": bytesStartsWith,

		// ---------- 正则提取 ----------
		"submatch":     func(a []any) (any, error) { return submatch(a, false) },
		"bsubmatch":    func(a []any) (any, error) { return submatch(a, false) },
		"submatchall":  func(a []any) (any, error) { return submatch(a, true) },
		"bsubmatchall": func(a []any) (any, error) { return submatch(a, true) },
		"rcount":       func(a []any) (any, error) { return regexCount(a) },
		"bcount":       func(a []any) (any, error) { return regexCount(a) },

		// ---------- 编码 / 摘要 ----------
		"md5": func(a []any) (any, error) { return digestHex(a, "md5") }, "sha1": func(a []any) (any, error) { return digestHex(a, "sha1") },
		"sha256":       func(a []any) (any, error) { return digestHex(a, "sha256") },
		"sha512":       func(a []any) (any, error) { return digestHex(a, "sha512") },
		"hex":          func(a []any) (any, error) { return hexEncode(a) },
		"hexdecode":    func(a []any) (any, error) { return hexDecode(a) },
		"base64":       func(a []any) (any, error) { return base64Encode(a) },
		"base64Decode": func(a []any) (any, error) { return base64Decode(a) },
		"base64decode": func(a []any) (any, error) { return base64Decode(a) },
		"urlencode":    func(a []any) (any, error) { return urlEncode(a) },
		"urldecode":    func(a []any) (any, error) { return urlDecode(a) },
		"faviconHash":  func(a []any) (any, error) { return faviconHash(a) },

		// ---------- 加密构造（Shiro / Weblogic / JWT 类模板的判定前提）----------
		"aesCBC":        aesCBCEncrypt,
		"aescbc":        aesCBCEncrypt,
		"aesGCM":        aesGCMEncrypt,
		"aesgcm":        aesGCMEncrypt,
		"aesCBCDecrypt": aesCBCDecrypt,
		"shiroKey":      shiroKey,
		"shirokey":      shiroKey,

		// ---------- 随机 / 时间 ----------
		"randomInt":       randomInt,
		"randomLowercase": randomLowercase,
		"randomString":    randomLowercase,
		"year":            func(a []any) (any, error) { return time.Now().Format("2006"), nil },
		"shortyear":       func(a []any) (any, error) { return time.Now().Format("06"), nil },
		"month":           func(a []any) (any, error) { return time.Now().Format("01"), nil },
		"day":             func(a []any) (any, error) { return time.Now().Format("02"), nil },
		"timestamp_second": func(a []any) (any, error) {
			return strconv.FormatInt(time.Now().Unix(), 10), nil
		},
		"timestamp_milli": func(a []any) (any, error) {
			return strconv.FormatInt(time.Now().UnixMilli(), 10), nil
		},

		// ---------- 其它 ----------
		"versionCompare": versionCompare,
		"versioncompare": versionCompare,
		"sleep":          sleepFn,
	}
}

// argString 取第 i 个参数的字符串形式。
func argString(args []any, i int) (string, error) {
	if i >= len(args) {
		return "", fmt.Errorf("缺少第 %d 个参数", i+1)
	}
	switch v := args[i].(type) {
	case string:
		return v, nil
	case []byte:
		return string(v), nil
	case int64:
		return strconv.FormatInt(v, 10), nil
	case int:
		return strconv.Itoa(v), nil
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), nil
	case bool:
		return strconv.FormatBool(v), nil
	case nil:
		return "", nil
	default:
		return ToString(v), nil
	}
}

func argBytes(args []any, i int) ([]byte, error) {
	if i >= len(args) {
		return nil, fmt.Errorf("缺少第 %d 个参数", i+1)
	}
	switch v := args[i].(type) {
	case []byte:
		return v, nil
	case string:
		return []byte(v), nil
	default:
		s, err := argString(args, i)
		if err != nil {
			return nil, err
		}
		return []byte(s), nil
	}
}

func argInt(args []any, i int) (int64, error) {
	if i >= len(args) {
		return 0, fmt.Errorf("缺少第 %d 个参数", i+1)
	}
	return ToInt(args[i])
}

func noopUnsupported(name string) func([]any) (any, error) {
	return func([]any) (any, error) {
		return nil, fmt.Errorf("不支持函数 %s", name)
	}
}

// ---------- 字符串实现 ----------

func strContains(args []any, fold bool) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("contains 需要 2 个参数")
	}
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	sub, err := argString(args, 1)
	if err != nil {
		return nil, err
	}
	if fold {
		return strings.Contains(strings.ToLower(s), strings.ToLower(sub)), nil
	}
	return strings.Contains(s, sub), nil
}

func strStartsWith(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("startsWith 需要 2 个参数")
	}
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	sub, err := argString(args, 1)
	if err != nil {
		return nil, err
	}
	return strings.HasPrefix(s, sub), nil
}

func strEndsWith(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("endsWith 需要 2 个参数")
	}
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	sub, err := argString(args, 1)
	if err != nil {
		return nil, err
	}
	return strings.HasSuffix(s, sub), nil
}

func strRepeat(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("repeat 需要 2 个参数")
	}
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	n, err := argInt(args, 1)
	if err != nil {
		return nil, err
	}
	if n < 0 {
		n = 0
	}
	if n > 1<<16 {
		n = 1 << 16
	}
	return strings.Repeat(s, int(n)), nil
}

func strSubstr(args []any) (any, error) {
	if len(args) < 3 {
		return nil, fmt.Errorf("substr 需要 3 个参数（s, start, length）")
	}
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	start, err := argInt(args, 1)
	if err != nil {
		return nil, err
	}
	length, err := argInt(args, 2)
	if err != nil {
		return nil, err
	}
	rs := []rune(s)
	if start < 0 {
		start = 0
	}
	if length < 0 {
		return nil, fmt.Errorf("substr 长度不能为负")
	}
	if start > int64(len(rs)) {
		return "", nil
	}
	end := start + length
	if end > int64(len(rs)) {
		end = int64(len(rs))
	}
	return string(rs[start:end]), nil
}

func strReplaceAll(args []any) (any, error) {
	if len(args) < 3 {
		return nil, fmt.Errorf("replaceAll 需要 3 个参数")
	}
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	old, err := argString(args, 1)
	if err != nil {
		return nil, err
	}
	newS, err := argString(args, 2)
	if err != nil {
		return nil, err
	}
	return strings.ReplaceAll(s, old, newS), nil
}

func strTrim(args []any) (any, error) {
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	if len(args) > 1 {
		cut, _ := argString(args, 1)
		return strings.Trim(s, cut), nil
	}
	return strings.TrimSpace(s), nil
}

func strToLower(args []any) (any, error) {
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	return strings.ToLower(s), nil
}

func strToUpper(args []any) (any, error) {
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	return strings.ToUpper(s), nil
}

func strPrintable(args []any) (any, error) {
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		b.WriteByte('.')
	}
	return b.String(), nil
}

func strSplit(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("split 需要 2 个参数")
	}
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	sep, err := argString(args, 1)
	if err != nil {
		return nil, err
	}
	var parts []string
	if sep == "" {
		parts = strings.Split(s, "")
	} else {
		parts = strings.Split(s, sep)
	}
	return toAnySlice(parts), nil
}

func strJoin(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("join 需要 2 个参数")
	}
	sep, err := argString(args, 1)
	if err != nil {
		return nil, err
	}
	var parts []string
	switch v := args[0].(type) {
	case []any:
		for _, it := range v {
			parts = append(parts, ToString(it))
		}
	case []string:
		parts = v
	default:
		return nil, fmt.Errorf("join 的第一个参数必须是列表")
	}
	return strings.Join(parts, sep), nil
}

func strIndex(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("indexOf 需要 2 个参数")
	}
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	sub, err := argString(args, 1)
	if err != nil {
		return nil, err
	}
	return int64(strings.Index(s, sub)), nil
}

func valueLength(args []any) (any, error) {
	if len(args) < 1 {
		return nil, fmt.Errorf("length 需要 1 个参数")
	}
	switch v := args[0].(type) {
	case string:
		return int64(utf8.RuneCountInString(v)), nil
	case []byte:
		return int64(len(v)), nil
	case []any:
		return int64(len(v)), nil
	case []string:
		return int64(len(v)), nil
	case map[string]any:
		return int64(len(v)), nil
	case map[string]string:
		return int64(len(v)), nil
	case nil:
		return int64(0), nil
	default:
		return nil, fmt.Errorf("length 不支持类型 %s", TypeName(v))
	}
}

func strToInt(args []any) (any, error) {
	if len(args) < 1 {
		return nil, fmt.Errorf("int 需要 1 个参数")
	}
	return argInt(args, 0)
}

func strToFloat(args []any) (any, error) {
	if len(args) < 1 {
		return nil, fmt.Errorf("float 需要 1 个参数")
	}
	switch v := args[0].(type) {
	case float64:
		return v, nil
	case int64:
		return float64(v), nil
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			return nil, fmt.Errorf("无法把 %q 转成 float", v)
		}
		return f, nil
	default:
		return nil, fmt.Errorf("无法把 %s 转成 float", TypeName(v))
	}
}

func toBool(args []any) (any, error) {
	if len(args) < 1 {
		return nil, fmt.Errorf("bool 需要 1 个参数")
	}
	switch v := args[0].(type) {
	case bool:
		return v, nil
	case string:
		b, err := strconv.ParseBool(v)
		if err != nil {
			return len(v) > 0, nil
		}
		return b, nil
	case int64:
		return v != 0, nil
	case nil:
		return false, nil
	default:
		return true, nil
	}
}

func bytesContains(args []any, fold bool) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("bcontains 需要 2 个参数")
	}
	hay, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	needle, err := argBytes(args, 1)
	if err != nil {
		return nil, err
	}
	if fold {
		return strings.Contains(strings.ToLower(string(hay)), strings.ToLower(string(needle))), nil
	}
	return strings.Contains(string(hay), string(needle)), nil
}

func bytesStartsWith(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("bstartsWith 需要 2 个参数")
	}
	hay, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	needle, err := argBytes(args, 1)
	if err != nil {
		return nil, err
	}
	return strings.HasPrefix(string(hay), string(needle)), nil
}

// regexMatch 兼容 text.matches(pattern) 与 pattern.matches(text) 两种写法：
// 先尝试把第 2 个参数当正则；编译失败再交换。
func regexMatch(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("matches 需要 2 个参数")
	}
	a, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	b, err := argString(args, 1)
	if err != nil {
		return nil, err
	}
	if re, err := regexp.Compile(b); err == nil {
		return re.MatchString(a), nil
	}
	re, err := regexp.Compile(a)
	if err != nil {
		return nil, fmt.Errorf("正则编译失败: %v", err)
	}
	return re.MatchString(b), nil
}

func regexCount(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("rcount 需要 2 个参数")
	}
	textIdx, patIdx := 0, 1
	if _, isBytes := args[1].([]byte); isBytes {
		textIdx, patIdx = 1, 0
	}
	text, err := argString(args, textIdx)
	if err != nil {
		return nil, err
	}
	pat, err := argString(args, patIdx)
	if err != nil {
		return nil, err
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		// 交换顺序再试一次（兼容 pattern.bcount(bytes) 写法）
		if re2, err2 := regexp.Compile(text); err2 == nil {
			return int64(len(re2.FindAllString(pat, -1))), nil
		}
		return nil, fmt.Errorf("正则编译失败: %v", err)
	}
	return int64(len(re.FindAllString(text, -1))), nil
}

func submatch(args []any, all bool) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("submatch 需要 2 个参数")
	}
	// 兼容两种写法：
	//   text.submatch(pattern)      —— receiver 是文本
	//   pattern.bsubmatch(bytes)    —— receiver 是正则、参数是响应字节
	// 判定依据：第二个参数是 bytes 时，receiver 一定是正则（存量模板大量这么写）。
	textIdx, patIdx := 0, 1
	if _, isBytes := args[1].([]byte); isBytes {
		textIdx, patIdx = 1, 0
	}
	text, err := argString(args, textIdx)
	if err != nil {
		return nil, err
	}
	pat, err := argString(args, patIdx)
	if err != nil {
		return nil, err
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, fmt.Errorf("正则编译失败: %v", err)
	}
	names := re.SubexpNames()
	if all {
		out := make(map[string]any)
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			for i, name := range names {
				if i == 0 || name == "" {
					continue
				}
				if i >= len(m) {
					continue
				}
				cur, _ := out[name].([]any)
				out[name] = append(cur, m[i])
			}
		}
		if len(out) == 0 {
			// 没有命名组时退回组序号
			out["0"] = re.FindAllString(text, -1)
		}
		return out, nil
	}
	m := re.FindStringSubmatch(text)
	if m == nil {
		return map[string]any{}, nil
	}
	out := make(map[string]any)
	hasNamed := false
	for i, name := range names {
		if i == 0 || name == "" || i >= len(m) {
			continue
		}
		out[name] = m[i]
		hasNamed = true
	}
	if !hasNamed {
		for i := range m {
			out[strconv.Itoa(i)] = m[i]
		}
	}
	return out, nil
}

// ---------- 编码 / 摘要 ----------

func digestHex(args []any, alg string) (any, error) {
	if len(args) < 1 {
		return nil, fmt.Errorf("%s 需要 1 个参数", alg)
	}
	data, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	switch alg {
	case "md5":
		sum := md5.Sum(data)
		return hex.EncodeToString(sum[:]), nil
	case "sha1":
		sum := sha1.Sum(data)
		return hex.EncodeToString(sum[:]), nil
	case "sha256":
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:]), nil
	case "sha512":
		sum := sha512.Sum512(data)
		return hex.EncodeToString(sum[:]), nil
	}
	return nil, fmt.Errorf("未知摘要算法 %s", alg)
}

func hexEncode(args []any) (any, error) {
	data, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	return hex.EncodeToString(data), nil
}

func hexDecode(args []any) (any, error) {
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	s = strings.ReplaceAll(s, " ", "")
	s = strings.TrimPrefix(s, "0x")
	data, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("hex 解码失败: %v", err)
	}
	return string(data), nil
}

func base64Encode(args []any) (any, error) {
	data, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.EncodeToString(data), nil
}

func base64Decode(args []any) (any, error) {
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		if data2, err2 := base64.RawStdEncoding.DecodeString(strings.TrimSpace(s)); err2 == nil {
			return string(data2), nil
		}
		return nil, fmt.Errorf("base64 解码失败: %v", err)
	}
	return string(data), nil
}

func urlEncode(args []any) (any, error) {
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	return url.QueryEscape(s), nil
}

func urlDecode(args []any) (any, error) {
	s, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	out, err := url.QueryUnescape(s)
	if err != nil {
		return nil, fmt.Errorf("URL 解码失败: %v", err)
	}
	return out, nil
}

func faviconHash(args []any) (any, error) {
	data, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	return mmh3.FaviconHash(data), nil
}

// ---------- 随机 / 时间 ----------

const lowerAlphabet = "abcdefghijklmnopqrstuvwxyz"

func randomInt(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("randomInt 需要 2 个参数")
	}
	from, err := argInt(args, 0)
	if err != nil {
		return nil, err
	}
	to, err := argInt(args, 1)
	if err != nil {
		return nil, err
	}
	if to <= from {
		return from, nil
	}
	return from + rand.Int63n(to-from), nil
}

func randomLowercase(args []any) (any, error) {
	n, err := argInt(args, 0)
	if err != nil {
		return nil, err
	}
	if n <= 0 || n > 4096 {
		n = 8
	}
	var b strings.Builder
	for i := int64(0); i < n; i++ {
		b.WriteByte(lowerAlphabet[rand.Intn(len(lowerAlphabet))])
	}
	return b.String(), nil
}

func sleepFn(args []any) (any, error) {
	sec, err := argInt(args, 0)
	if err != nil {
		return nil, err
	}
	// 防止恶意/误写模板把扫描拖死
	if sec > 10 {
		sec = 10
	}
	if sec > 0 {
		time.Sleep(time.Duration(sec) * time.Second)
	}
	return nil, nil
}

// ---------- 版本比较 ----------

// versionCompare(v1, op, v2) 按 "." 分段比较版本号；任一侧为空返回 false。
func versionCompare(args []any) (any, error) {
	if len(args) < 3 {
		return nil, fmt.Errorf("versionCompare 需要 3 个参数（v1, 操作符, v2）")
	}
	v1, err := argString(args, 0)
	if err != nil {
		return nil, err
	}
	op, err := argString(args, 1)
	if err != nil {
		return nil, err
	}
	v2, err := argString(args, 2)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(v1) == "" || strings.TrimSpace(v2) == "" {
		return false, nil
	}
	cmp := compareVersion(v1, v2)
	switch strings.TrimSpace(op) {
	case ">":
		return cmp > 0, nil
	case ">=":
		return cmp >= 0, nil
	case "<":
		return cmp < 0, nil
	case "<=":
		return cmp <= 0, nil
	case "==", "=":
		return cmp == 0, nil
	case "!=":
		return cmp != 0, nil
	default:
		return nil, fmt.Errorf("versionCompare 不支持操作符 %q", op)
	}
}

func compareVersion(a, b string) int {
	as := strings.Split(strings.TrimSpace(a), ".")
	bs := strings.Split(strings.TrimSpace(b), ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		ap, bp := "0", "0"
		if i < len(as) {
			ap = as[i]
		}
		if i < len(bs) {
			bp = bs[i]
		}
		ai, aerr := strconv.Atoi(ap)
		bi, berr := strconv.Atoi(bp)
		if aerr == nil && berr == nil {
			if ai != bi {
				if ai < bi {
					return -1
				}
				return 1
			}
			continue
		}
		if c := strings.Compare(ap, bp); c != 0 {
			return c
		}
	}
	return 0
}
