package mmh3

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

// MurmurHash3 x86_32 的公开测试向量。
//
// 这些值不是从本实现"抄"出来的，而是用独立的参考实现（Python 版 murmur3）
// 算出来的：偏移量一致，说明跨工具（shodan / favicon-hash / Lscan）能对上，
// 指纹库才有复用价值。
func TestHash32Vectors(t *testing.T) {
	cases := []struct {
		in   string
		seed uint32
		want uint32
	}{
		{"", 0, 0x00000000},
		{"", 0x9747b28c, 0xebb6c228},
		{"a", 0x9747b28c, 0x7fa09ea6},
		{"aa", 0x9747b28c, 0x5d211726},
		{"aaa", 0x9747b28c, 0x283e0130},
		{"aaaa", 0x9747b28c, 0x5a97808a},
		{"abc", 0x9747b28c, 0xc84a62dd},
		{"abcd", 0x9747b28c, 0xf0478627},
		{"test", 0, 0xba6bd213},
		{"Hello, world!", 0x9747b28c, 0x24884cba},
		{"The quick brown fox jumps over the lazy dog", 0x9747b28c, 0x2fa826cd},
	}
	for _, c := range cases {
		if got := Hash32([]byte(c.in), c.seed); got != c.want {
			t.Errorf("Hash32(%q, %#x) = %#x, want %#x", c.in, c.seed, got, c.want)
		}
	}
}

// 长度 0/1/2/3（tail 分支）与 4 的倍数（无 tail）都要走到，别只测一种。
func TestHash32CoversTailAndBlocks(t *testing.T) {
	seen := map[uint32]bool{}
	for n := 0; n <= 17; n++ {
		h := Hash32(bytes.Repeat([]byte{'x'}, n), 0)
		if seen[h] {
			t.Fatalf("长度 %d 与更短输入的哈希相同，tail 分支可能没吃到数据", n)
		}
		seen[h] = true
	}
}

// shodan 的 favicon 算法：base64 每 76 字符换行、末尾补一个换行。
func TestFaviconBase64Wrapping(t *testing.T) {
	data := bytes.Repeat([]byte{0x00, 0x01, 0x02, 0x03}, 100) // 400 字节 → base64 536 字符
	got := string(faviconBase64(data))

	if !strings.HasSuffix(got, "\n") {
		t.Fatal("末尾缺少换行")
	}
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if len(lines) != 8 { // 536 / 76 = 7 行满 + 1 行余 4
		t.Fatalf("折行后 %d 行, want 8（536 个 base64 字符按 76 折行）", len(lines))
	}
	for i, l := range lines {
		if i == len(lines)-1 {
			if len(l) != 536%76 {
				t.Fatalf("最后一行 %d 字符, want %d", len(l), 536%76)
			}
			continue
		}
		if len(l) != 76 {
			t.Fatalf("第 %d 行 %d 字符, want 76", i+1, len(l))
		}
	}
	// 去掉换行后必须能还原成原始 base64
	if joined := strings.ReplaceAll(got, "\n", ""); joined != base64.StdEncoding.EncodeToString(data) {
		t.Fatal("折行破坏了 base64 内容")
	}
}

// FaviconHash 必须是 int32 语义：高位置 1 时要变成负数，
// 否则和 shodan 的 http.favicon.hash 对不上（那边是有符号的）。
func TestFaviconHashIsSignedInt32(t *testing.T) {
	found := false
	for i := 0; i < 512; i++ {
		data := bytes.Repeat([]byte{byte(i), byte(i / 2), byte(i / 3)}, 40)
		h := FaviconHash(data)
		if h < -(1<<31) || h > (1<<31)-1 {
			t.Fatalf("FaviconHash 超出 int32 范围: %d", h)
		}
		if h < 0 {
			found = true
		}
	}
	if !found {
		t.Fatal("512 组输入里没出现负数：可能被当成 uint32 输出了")
	}
}

// 空 favicon 不能 panic，而且取值要和 shodan 同源：空内容的 base64 是空串，
// 按算法补上一个 '\n' 之后哈希，得到的是 Hash32("\n", 0) 而不是 0。
// 这个值同样由独立参考实现算出，改动算法会立刻打破跨工具对齐。
func TestFaviconHashEmpty(t *testing.T) {
	const want int64 = -1840324437 // mmh3("\n", 0) 的 int32 解释
	if got := FaviconHash(nil); got != want {
		t.Fatalf("空输入的 favicon hash = %d, want %d", got, want)
	}
	if got, want2 := FaviconHash(nil), int64(int32(Hash32([]byte("\n"), 0))); got != want2 {
		t.Fatalf("与 Hash32(换行) 不一致: %d vs %d", got, want2)
	}
}
