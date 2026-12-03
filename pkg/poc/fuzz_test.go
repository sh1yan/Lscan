package poc

import "testing"

// FuzzParse 用随机 YAML 喂模板解析器：模板来自外部语料/用户目录，
// 任何 panic 都等于"一条坏模板搞崩整个扫描进程"。
func FuzzParse(f *testing.F) {
	seeds := []string{
		"id: test\ninfo:\n  name: x\n  severity: high\nrules:\n  r0:\n    request:\n      method: GET\n      path: /{{a}}\n    expression: response.status == 200\n",
		"id: t\nrules:\n  r0:\n    request:\n      method: POST\n      path: /\n    expression: \"true\"\n    search: \"(?i)root\"\n",
		"rules:\n  r0:\n    expression: response.body.bcontains(b\"x\")\n",
		"id: t\ninfo:\n  name: n\nrules:\n  r0:\n    expression: |\n      response.status == 200 &&\n      response.body.bcontains(b\"a\")\n",
		"!!binary x",
		"",
		"rules: []\n",
		"rules:\n  r0: 1\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data, "fuzz.yaml")
		if err != nil {
			return
		}
		// 解析成功时顺带摸一下后续阶段会读的字段，确保没有懒初始化留下的空指针
		if p == nil {
			return
		}
		_ = p.ID
		_ = p.Rules
		_ = p.Expression
	})
}
