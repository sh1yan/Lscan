// Package mmh3 实现 MurmurHash3 x86 32-bit，用于 favicon 哈希指纹。
//
// 与公开工具（shodan / favicon-hash）保持一致：
//
//	data = base64.StdEncoding.Encode(favicon)
//	每 76 字符插入一个 '\n'，末尾再补一个 '\n'
//	hash = mmh3_x86_32(data) 按 int32 解释成有符号十进制
//
// 这个算法是「跨工具对齐」的关键：同一个 favicon 在 shodan、Lscan 里
// 必须得到同一个数字，否则指纹库无法复用。
package mmh3

import "encoding/base64"

const (
	c1 uint32 = 0xcc9e2d51
	c2 uint32 = 0x1b873593
)

// Hash32 计算 MurmurHash3 x86 32-bit。
func Hash32(data []byte, seed uint32) uint32 {
	h := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k := uint32(data[i*4]) | uint32(data[i*4+1])<<8 | uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2

		h ^= k
		h = (h << 13) | (h >> 19)
		h = h*5 + 0xe6546b64
	}

	var k uint32
	tail := data[nblocks*4:]
	switch len(tail) {
	case 3:
		k ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k ^= uint32(tail[0])
		k *= c1
		k = (k << 15) | (k >> 17)
		k *= c2
		h ^= k
	}

	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	h ^= h >> 16
	return h
}

// FaviconHash 返回 favicon 的有符号 mmh3 哈希（与 shodan 的 http.favicon.hash 对齐）。
func FaviconHash(data []byte) int64 {
	return int64(int32(Hash32(faviconBase64(data), 0)))
}

// faviconBase64 按 shodan 的方式对 favicon 做 base64：每 76 字符换行 + 末尾换行。
func faviconBase64(data []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(data)
	out := make([]byte, 0, len(enc)+len(enc)/76+2)
	for i, c := range []byte(enc) {
		if i > 0 && i%76 == 0 {
			out = append(out, '\n')
		}
		out = append(out, c)
	}
	out = append(out, '\n')
	return out
}
