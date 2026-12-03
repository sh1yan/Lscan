package pocengine

import (
	"fmt"
	"testing"
)

// 回归：programCache 的 key 是渲染后的表达式（含目标变量），无上限时
func TestProgramCacheBounded(t *testing.T) {
	for i := 0; i < maxProgramCache*2; i++ {
		src := fmt.Sprintf("response.status == %d", i%500+200)
		if _, err := getProgram(src); err != nil {
			t.Fatalf("编译 %q 失败: %v", src, err)
		}
		// 混入不同 key，确保真的增长到上限
		if _, err := getProgram(fmt.Sprintf("response.body.bcontains(b'x%d')", i)); err != nil {
			t.Fatalf("编译失败: %v", err)
		}
	}
	if n := programCache.len(); n > maxProgramCache {
		t.Fatalf("缓存 %d 条，超过上限 %d", n, maxProgramCache)
	}
}
