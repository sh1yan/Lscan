package expr

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// 加解密原语。
//
// 为什么必须有这一层：**大量真实漏洞的判定需要先构造一个加密载荷**，
// 而不是直接发明文请求。最典型的是 Shiro：判定是否用了默认 key，唯一的办法是
// 用该 key 把一段序列化对象加密成 rememberMe cookie 发过去，看服务端回不回
// deleteMe。没有 AES 原语，这条路在模板里根本写不出来——不是"缺一条 POC"，
// 而是"这类 POC 一条都写不出来"。
//
// 同一层能力顺带覆盖：Weblogic T3 的加密载荷、JWT 的 HS256 签名、
// 各类自定义 AES 加密票据的业务系统。
//
// 设计取舍：只提供 **AES-CBC / AES-GCM** 两种最常用的构造原语，不引入
// 完整的密码学套件。理由是与扫描器的实际需求匹配——PoC 里需要的是
// "用已知 key 加密一段固定 plaintext"，不是通用加解密框架。

// aesCBCEncrypt 用 key 对 plaintext 做 AES-CBC 加密，返回 base64。
//
// 参数：aesCBC(key, plaintext) 或 aesCBC(key, plaintext, iv)
//   - key 支持 raw 字节串，也支持 base64（Shiro key 都是 base64 形式，用
//     keyBase64=true 时直接解码；默认先按 raw 用，长度不对再按 base64 解）；
//   - iv 省略时随机 16 字节（GCM/CBC 都不该用固定 IV，但按需可指定）。
//
// 输出 base64（Shiro 的 rememberMe 就是 base64 的密文）。
func aesCBCEncrypt(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("aesCBC 需要参数 (key, plaintext[, iv])")
	}
	key, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	plain, err := argBytes(args, 1)
	if err != nil {
		return nil, err
	}
	key = normalizeAESKey(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aesCBC: key 非法（长度 %d）: %w", len(key), err)
	}
	bs := block.BlockSize()
	var iv []byte
	if len(args) >= 3 {
		iv, err = argBytes(args, 2)
		if err != nil {
			return nil, err
		}
		if len(iv) != bs {
			return nil, fmt.Errorf("aesCBC: iv 长度应为 %d（当前 %d）", bs, len(iv))
		}
	} else {
		iv = make([]byte, bs)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
	}
	padded := pkcs7Pad(plain, bs)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, padded)
	// 与 Shiro 一致：IV 前置拼在密文前，整体 base64
	return base64.StdEncoding.EncodeToString(append(iv, out...)), nil
}

// aesGCMEncrypt 用 key 对 plaintext 做 AES-GCM 加密，返回 base64。
//
// 参数：aesGCM(key, plaintext[, nonce])
func aesGCMEncrypt(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("aesGCM 需要参数 (key, plaintext[, nonce])")
	}
	key, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	plain, err := argBytes(args, 1)
	if err != nil {
		return nil, err
	}
	key = normalizeAESKey(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aesGCM: key 非法（长度 %d）: %w", len(key), err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	var nonce []byte
	if len(args) >= 3 {
		nonce, err = argBytes(args, 2)
		if err != nil {
			return nil, err
		}
		if len(nonce) != gcm.NonceSize() {
			return nil, fmt.Errorf("aesGCM: nonce 长度应为 %d（当前 %d）", gcm.NonceSize(), len(nonce))
		}
	} else {
		nonce = make([]byte, gcm.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
	}
	return base64.StdEncoding.EncodeToString(gcm.Seal(nil, nonce, plain, nil)), nil
}

// aesCBCDecrypt 解密 aesCBC 的输出（排查模板时用；也用于"回显加密"类判定）
func aesCBCDecrypt(args []any) (any, error) {
	if len(args) < 2 {
		return nil, fmt.Errorf("aesCBCDecrypt 需要参数 (key, base64ciphertext)")
	}
	key, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	raw, err := argBytes(args, 1)
	if err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(raw)))
	if err != nil {
		return nil, fmt.Errorf("aesCBCDecrypt: base64 解码失败: %w", err)
	}
	key = normalizeAESKey(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	bs := block.BlockSize()
	if len(data) < 2*bs {
		return nil, fmt.Errorf("aesCBCDecrypt: 密文过短")
	}
	iv, ct := data[:bs], data[bs:]
	if len(ct)%bs != 0 {
		return nil, fmt.Errorf("aesCBCDecrypt: 密文长度不是块大小整数倍")
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	out, err = pkcs7Unpad(out, bs)
	if err != nil {
		return nil, err
	}
	return string(out), nil
}

// shiroKey 生成 Shiro rememberMe 的 cookie 值。
//
// 参数：shiroKey(key) 或 shiroKey(key, mode)，mode ∈ {"cbc","gcm"}，默认 cbc。
//
// 固定明文是 Shiro 用来判活的 SimplePrincipalCollection 序列化对象——
// 服务端能反序列化说明 key 对，回 deleteMe 说明 key 错。这是判定
// "Shiro 默认 key" 的唯一可靠方法，也是这条原语存在的全部理由。
func shiroKey(args []any) (any, error) {
	if len(args) < 1 {
		return nil, fmt.Errorf("shiroKey 需要参数 (key[, mode])")
	}
	raw, err := argBytes(args, 0)
	if err != nil {
		return nil, err
	}
	mode := "cbc"
	if len(args) >= 2 {
		if m, err := argString(args, 1); err == nil && m != "" {
			mode = m
		}
	}
	key, err := decodeB64Key(raw)
	if err != nil {
		return nil, err
	}
	switch mode {
	case "gcm":
		return aesGCMEncrypt([]any{key, shiroProbePlain})
	default:
		return aesCBCEncrypt([]any{key, shiroProbePlain})
	}
}

// shiroProbePlain Shiro 判活用的序列化载荷。
//
// 这是 org.apache.shiro.subject.SimplePrincipalCollection 的空实例，
// 所有公开的 Shiro key 检测工具（shiro_attack / shiro-exploit / fscan）用的都是它。
var shiroProbePlain = mustB64Decode("rO0ABXNyADJvcmcuYXBhY2hlLnNoaXJvLnN1YmplY3QuU2ltcGxlUHJpbmNpcGFsQ29sbGVjdGlvbqh/WCXGowhKAwABTAAPcmVhbG1QcmluY2lwYWxzdAAPTGphdmEvdXRpbC9NYXA7eHBwdwEAeA==")

// mustB64Decode 解码内置常量，失败直接 panic（常量写错属于编译期问题）
func mustB64Decode(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic("expr: 内置 base64 常量非法: " + err.Error())
	}
	return b
}

// decodeB64Key 把 base64 的 key 解成原始字节
func decodeB64Key(raw []byte) ([]byte, error) {
	s := string(bytes.TrimSpace(raw))
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		// 也接受 URL-safe 与无 padding 的写法
		if b2, err2 := base64.RawStdEncoding.DecodeString(s); err2 == nil {
			return b2, nil
		}
		return nil, fmt.Errorf("shiroKey: key 不是合法 base64: %q", s)
	}
	return b, nil
}

// normalizeAESKey 把 key 规整到合法的 AES 长度（16/24/32）。
//
// **优先按 base64 解**：PoC 里出现的 AES key 绝大多数是 base64 形态
// （Shiro 的 key 全是，Weblogic 的也是），而恰好合法的"24 字节 ASCII 原文"
// 极少见。反过来先按 raw 用的话，`kPH+bIxk5D2deZiIxcaaaA==` 这串 24 字符
// 会被直接当成 24 字节 key（AES-192），和真正的 key 差了十万八千里，
// 而且不会报错——只是"所有 key 都判定失败"，最难查的那类 bug。
//
// base64 解码后长度不是 16/24/32 时才回落到 raw。
func normalizeAESKey(key []byte) []byte {
	trimmed := bytes.TrimSpace(key)
	if b, err := base64.StdEncoding.DecodeString(string(trimmed)); err == nil {
		switch len(b) {
		case 16, 24, 32:
			return b
		}
	}
	switch len(key) {
	case 16, 24, 32:
		return key
	}
	return key
}

// pkcs7Pad PKCS#7 填充
func pkcs7Pad(data []byte, blockSize int) []byte {
	pad := blockSize - len(data)%blockSize
	return append(data, bytes.Repeat([]byte{byte(pad)}, pad)...)
}

// pkcs7Unpad 去掉 PKCS#7 填充（校验严格，填充非法即报错——
// 这本身也是"key 对不对"的一个信号）
func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, fmt.Errorf("pkcs7: 数据长度非法")
	}
	pad := int(data[len(data)-1])
	if pad == 0 || pad > blockSize || pad > len(data) {
		return nil, fmt.Errorf("pkcs7: 填充值非法")
	}
	for _, b := range data[len(data)-pad:] {
		if int(b) != pad {
			return nil, fmt.Errorf("pkcs7: 填充字节不一致")
		}
	}
	return data[:len(data)-pad], nil
}
