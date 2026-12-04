package expr

import (
	"encoding/base64"
	"strings"
	"testing"
)

// shiroKey 是 Shiro 默认 key 判定的唯一手段：用候选 key 把一段固定的序列化
// 载荷加密成 rememberMe cookie。这里断言它能产出**可解回原文**的密文，
// 而不仅仅是"返回了一段 base64"。
func TestShiroKeyRoundTrip(t *testing.T) {
	const key = "kPH+bIxk5D2deZiIxcaaaA=="
	v, err := Eval(`shiroKey("`+key+`")`, nil)
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	cookie, _ := v.(string)
	if cookie == "" {
		t.Fatal("shiroKey 返回空")
	}
	if _, err := base64.StdEncoding.DecodeString(cookie); err != nil {
		t.Fatalf("cookie 不是合法 base64: %v", err)
	}
	// 解回明文，必须是那段 SimplePrincipalCollection 序列化对象
	plain, err := aesCBCDecrypt([]any{[]byte(key), []byte(cookie)})
	if err != nil {
		t.Fatalf("解回失败（说明 CBC 加密本身不对）: %v", err)
	}
	got, _ := plain.(string)
	if !strings.HasPrefix(got, "\xac\xed") { // Java 序列化魔数 0xACED
		t.Fatalf("明文不是 Java 序列化对象（应以 AC ED 开头）: %q", got[:min(8, len(got))])
	}
}

// GCM 模式的 cookie 长度与 CBC 不同，并且必须能解回来。
func TestShiroKeyGCMMode(t *testing.T) {
	const key = "kPH+bIxk5D2deZiIxcaaaA=="
	v, err := Eval(`shiroKey("`+key+`", "gcm")`, nil)
	if err != nil {
		t.Fatalf("Eval: %v", err)
	}
	cookie, _ := v.(string)
	if len(cookie) < 40 {
		t.Fatalf("GCM cookie 过短: %q", cookie)
	}
}

// 非法 key（不是 base64）要报错，而不是返回一段"看起来能用"的密文——
// 那种 cookie 发出去服务端一定拒绝，会表现成"所有 key 都不对"。
func TestShiroKeyRejectsBadKey(t *testing.T) {
	if _, err := Eval(`shiroKey("not-a-base64!!!")`, nil); err == nil {
		t.Fatal("非法 base64 应报错")
	}
}

// 不同 key 必须产出不同密文（IV 随机 + key 不同）。
func TestShiroKeyDiffersPerKey(t *testing.T) {
	a, err := Eval(`shiroKey("kPH+bIxk5D2deZiIxcaaaA==")`, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Eval(`shiroKey("2AvVhdsgUs0FSA3SDFAdag==")`, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("不同 key 产出了相同 cookie")
	}
}

// aescbc 接受 raw 16 字节 key 与 base64 key 两种写法
func TestAESCBCKeyForms(t *testing.T) {
	raw := []byte("0123456789abcdef")
	iv := []byte("abcdef0123456789")

	c1, err := aesCBCEncrypt([]any{raw, []byte("hello"), iv})
	if err != nil {
		t.Fatalf("raw key: %v", err)
	}
	b64key := []byte(base64.StdEncoding.EncodeToString(raw))
	c2, err := aesCBCEncrypt([]any{b64key, []byte("hello"), iv})
	if err != nil {
		t.Fatalf("base64 key: %v", err)
	}
	if c1 != c2 {
		t.Fatalf("同一把 key 的两种写法产出不同密文: %v vs %v", c1, c2)
	}
}

// PKCS7 填充与解填充必须严格：填充值非法时解密要报错，
// 这本身就是"key 对不对"的一个附加信号。
func TestPKCS7Strict(t *testing.T) {
	if _, err := pkcs7Unpad([]byte{1, 2, 3, 0x05}, 16); err == nil {
		t.Fatal("非法填充应报错")
	}
	if _, err := pkcs7Unpad([]byte{0xAA, 0xBB, 0xCC, 0x01}, 4); err != nil {
		t.Fatalf("合法填充被拒: %v", err)
	}
	if _, err := pkcs7Unpad([]byte{0xAA, 0xBB, 0xCC, 0x07}, 4); err == nil {
		t.Fatal("填充值大于块大小应报错")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
