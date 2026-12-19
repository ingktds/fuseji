package fuseji

// ログに埋め込まれたエスケープ列を、単語の区切りとして扱う。

import (
	"regexp"
	"strings"
)

// escapeSequence は、JSONの \n などと、URLエンコードの %2F など。
var escapeSequence = regexp.MustCompile(`\\[nrt]|%[0-9A-Fa-f]{2}`)

// shadow は、エスケープ列を同じ長さの fill に置き換える。バイト位置は変わらないので、
// 区切りを調べるために使い、値は元の行から取り出す。
func shadow(line string, fill string) string {
	if !strings.ContainsAny(line, `\%`) {
		return line
	}
	return escapeSequence.ReplaceAllStringFunc(line, func(s string) string { return strings.Repeat(fill, len(s)) })
}
