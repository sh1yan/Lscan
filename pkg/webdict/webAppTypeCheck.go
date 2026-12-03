package webdict

import (
	"crypto/md5"
	"fmt"
)

// CheckDatas 检查数据类型
type CheckDatas struct {
	Body    []byte
	Headers string
}

// WebAppTypeCheck 判断http数据响应包中的内容，来检测该web应用框架名为哪个
func WebAppTypeCheck(CheckData []CheckDatas) []string {
	var matched bool      // 匹配结果
	var infoname []string // 存放匹配出来的信息名
	//遍历checkdata和rule
	for _, data := range CheckData { // 遍历需要输入检查的数据
		// 只做一次 []byte -> string 转换：老版本在每条规则里都转一次，
		// 300+ 条规则 × 每次响应 = 300+ 次 body 拷贝
		body := string(data.Body)
		for _, rule := range RuleDatas { // 遍历web类型规则字典中的数据
			if rule.Type == "headers" {
				matched = compiled(rule.Rule).MatchString(data.Headers)
			} else {
				matched = compiled(rule.Rule).MatchString(body)
			}
			if matched { // 如果匹配到了则进行复制对应的匹配到的应用名称
				infoname = append(infoname, rule.Name)
			}
		}
		flag, name := calcMd5(data.Body) // 使用md5关键词进行匹配
		if flag {
			infoname = append(infoname, name)
		}
	}

	infoname = dedupe(infoname) // 结果去重

	if len(infoname) > 0 {
		return infoname
	}
	return nil
}

// dedupe 保序去重
func dedupe(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := in[:0]
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// calcMd5 计算md5
func calcMd5(Body []byte) (bool, string) {
	has := md5.Sum(Body)
	md5str := fmt.Sprintf("%x", has)
	for _, md5data := range Md5Datas {
		if md5str == md5data.Md5Str {
			return true, md5data.Name
		}
	}
	return false, ""
}
