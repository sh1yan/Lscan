package webtech

import (
	"strings"
	"testing"
)

// TestBuiltinLoads 内置库必须真的被 embed 进来、并且合并后规模够大。
// 这条测试是「规则文件没被误删/误改」的守门人——没有它，构建能过但能力会静默消失。
func TestBuiltinLoads(t *testing.T) {
	db, err := Builtin()
	if err != nil {
		t.Fatalf("内置库加载失败: %v", err)
	}
	n, sources := db.Stats()
	if n < 15000 {
		t.Fatalf("内置规则数偏少: %d", n)
	}
	if len(sources) < 5 {
		t.Fatalf("规则素材类型异常: %v", sources)
	}
	// 两个来源都应该贡献了规则（header 主要来自 rules.yaml，scriptsrc 主要来自 wappalyzer）
	if sources["scriptsrc"] == 0 || sources["header"] == 0 {
		t.Fatalf("规则来源不全: %v", sources)
	}
}

// TestBuiltinMatchesRealWorld 用几组典型响应验证「规则库真的能识别东西」，
// 而不是只有条数在瞎涨。
func TestBuiltinMatchesRealWorld(t *testing.T) {
	db, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		m    Material
		want []string
	}{
		{
			name: "nginx+php",
			m: Material{
				Header:      map[string]string{"server": "nginx/1.24.0", "x-powered-by": "PHP/8.1.2"},
				HeaderBlock: "Server: nginx/1.24.0\r\nX-Powered-By: PHP/8.1.2\r\n",
				Body:        []byte("<html><title>index</title></html>"),
				Title:       "index",
			},
			want: []string{"Nginx", "PHP"},
		},
		{
			name: "wordpress+jquery",
			m: Material{
				Header:      map[string]string{"server": "Apache"},
				HeaderBlock: "Server: Apache\r\n",
				Body:        []byte(`<meta name="generator" content="WordPress 6.4"><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>`),
				Title:       "Blog",
				Meta:        map[string]string{"generator": "WordPress 6.4"},
			},
			want: []string{"WordPress"},
		},
		{
			name: "favicon mmh3（有符号十进制，与 shodan 对齐）",
			m: Material{
				FaviconHash: 1691956220, // XXL-JOB
				HasFavicon:  true,
			},
			want: []string{"XXL-JOB"},
		},
		{
			name: "vue 版本从 body 抓",
			m: Material{
				Body: []byte(`<html><script src="/js/vue.global.prod.3.4.21.js"></script><div id="app"></div></html>`),
			},
			want: []string{"Vue.js"},
		},
		{
			name: "vue 从同源脚本地址抓（wappalyzer 合并进来的条目）",
			m: Material{
				ScriptSrc: "http://10.0.0.5:8080/js/vue.js",
				Body:      []byte("<html><div id=app></div></html>"),
			},
			want: []string{"Vue.js"},
		},
		{
			name: "thinkphp cookie 存在性判据",
			m: Material{
				Cookies: map[string]string{"thinkphp_show_page_trace": "1"},
				Body:    []byte("<html></html>"),
			},
			want: []string{"ThinkPHP"},
		},
	}
	for _, c := range cases {
		got := map[string]bool{}
		for _, tech := range db.Match(c.m) {
			got[tech.Name] = true
		}
		for _, want := range c.want {
			if !got[want] {
				t.Errorf("%s: 缺少 %q，实际命中 %v", c.name, want, keys(got))
			}
		}
	}
}

// TestPrefilterDoesNotChangeResult 预筛只能加速，不能改变结果：
// 用同一批素材分别走「有预筛」和「无预筛」两条路，命中集合必须完全一致。
func TestPrefilterDoesNotChangeResult(t *testing.T) {
	db, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	plain := &DB{Rules: db.Rules, byID: db.byID, source: db.source} // pf == nil

	materials := []Material{
		{
			Header:      map[string]string{"server": "nginx"},
			HeaderBlock: "Server: nginx\r\nX-Powered-By: ASP.NET\r\n",
			Body:        []byte(`<html><script src="/js/react.production.min.js"></script><div id="root"></div></html>`),
			Title:       "Dashboard",
		},
		{
			Header:      map[string]string{"set-cookie": "PHPSESSID=abc; THINKPHP=1"},
			HeaderBlock: "Set-Cookie: PHPSESSID=abc\r\n",
			Cookies:     map[string]string{"PHPSESSID": "abc", "THINKPHP": "1"},
			Body:        []byte("<html><body>Welcome</body></html>"),
			Title:       "Welcome",
		},
		{Body: []byte("<html>hello</html>"), Title: "hello"},
	}
	for i, m := range materials {
		fast := techKeys(db.Match(m))
		slow := techKeys(plain.Match(m))
		if fast != slow {
			t.Fatalf("素材 %d 预筛改变了结果:\n有预筛: %s\n无预筛: %s", i, fast, slow)
		}
	}
}

// TestMergeFirstWins 后一份规则不能覆盖先出现的那条（手工库优先）。
func TestMergeFirstWins(t *testing.T) {
	first := []byte(`
- id: dup
  name: Curated
  match:
    - source: header
      header: server
      pattern: 'curated'
`)
	second := []byte(`[{"id":"dup","name":"Wappalyzer","match":[{"source":"header","header":"server","pattern":"wap"}]}]`)
	db, err := Merge(first, second)
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Rules) != 1 || db.Rules[0].Name != "Curated" {
		t.Fatalf("合并应以先出现的为准: %+v", db.Rules)
	}
	// 同 id 的 match 应该并进来：手工规则只认 "curated"，合并后也认 "wap"
	if n := len(db.Rules[0].Match); n != 2 {
		t.Fatalf("match 应被合并（2 条），实际 %d 条", n)
	}
	got := db.Match(Material{Header: map[string]string{"server": "wap-test"}, HeaderBlock: "Server: wap-test\r\n"})
	if len(got) != 1 {
		t.Fatalf("合并进来的 match 未生效: %+v", got)
	}

	// 单文件 Parse 仍然是「后者覆盖前者」，保持历史行为
	both := append(append([]byte{}, first...), []byte(`
- id: dup
  name: Second
  match:
    - source: header
      header: server
      pattern: 'second'
`)...)
	db2, err := Parse(both)
	if err != nil {
		t.Fatal(err)
	}
	if len(db2.Rules) != 1 || db2.Rules[0].Name != "Second" {
		t.Fatalf("Parse 语义变了: %+v", db2.Rules)
	}
}

// TestMaterialBlobIncludesAssets blob 必须覆盖所有素材，否则预筛会误杀资源类规则。
func TestMaterialBlobIncludesAssets(t *testing.T) {
	db, _ := Builtin()
	m := Material{
		ScriptSrc: "http://h/app/vendor.js",
		Scripts:   "var X_VUE_APP = 1",
		CSS:       ".el-button{color:red}",
		Cookies:   map[string]string{"SESSION": "s1"},
		Meta:      map[string]string{"generator": "Hugo"},
		Title:     "t",
	}
	blob := string(db.blob(m))
	for _, want := range []string{"vendor.js", "x_vue_app", "el-button", "session", "hugo"} {
		if !strings.Contains(blob, want) {
			t.Fatalf("blob 缺少 %q:\n%s", want, blob)
		}
	}
}

func techKeys(techs []Technology) string {
	names := Names(techs)
	return strings.Join(names, ",")
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
