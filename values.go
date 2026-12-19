package fuseji

// 「項目名: 値」の値の範囲を調べる。

import (
	"regexp"
	"strings"
)

// keySuffix は項目名の後ろの区切り。ログに埋め込まれたJSONの \"キー\": も扱う。
const keySuffix = `(?:\\*["'])?[ \t　]*[=:：][ \t　]*`

// replaceValues は prefix に続く値を置き換える。
// value は、項目名の位置と値の位置から、値の長さと置き換え後の文字列を返す。
func replaceValues(line string, prefix *regexp.Regexp, value func(key, start int) (int, string)) string {
	var builder strings.Builder
	done := 0
	for _, match := range prefix.FindAllStringIndex(shadow(line, "~"), -1) {
		start := match[1]
		if start < done || start == len(line) {
			continue
		}
		end, replacement := value(match[0], start)
		if end == 0 {
			continue
		}
		builder.WriteString(line[done:start])
		builder.WriteString(replacement)
		done = start + end
	}
	builder.WriteString(line[done:])
	return builder.String()
}

var replacedValue = regexp.MustCompile(`^(?:\[REDACTED(?: CONFIDENTIAL)?\]|<(?:EMAIL|NAME|PHONE|ADDRESS|CARD_NUMBER|ACCOUNT_NUMBER|MYNUMBER|ID_NUMBER|SENSITIVE|BIRTHDATE)>)$`)

// isReplaced は、value 全体が置き換え後の表記かを判定する。
func isReplaced(value string) bool {
	return replacedValue.MatchString(value)
}

// openingQuote は、rest の先頭の引用符（手前のバックスラッシュを含む）を返す。
func openingQuote(rest string) string {
	i := 0
	for i < len(rest) && rest[i] == '\\' {
		i++
	}
	if i < len(rest) && (rest[i] == '"' || rest[i] == '\'') {
		return rest[:i+1]
	}
	return ""
}

// quotedValue は、開きと同じ深さでエスケープされた引用符までを値とする。閉じがなければ行末まで。
func quotedValue(rest, quote, label string) (int, string) {
	depth := len(quote) - 1
	mark := quote[depth]
	backslashes := 0
	for i := len(quote); i < len(rest); i++ {
		switch rest[i] {
		case '\\':
			backslashes++
			continue
		case mark:
			if backslashes%(2*(depth+1)) == depth {
				return i + 1, quote + label + quote
			}
		}
		backslashes = 0
	}
	return len(rest), quote + label
}

// bracketLength は、配列やオブジェクトの閉じ括弧までの長さを返す。閉じがなければ行末まで。
func bracketLength(rest string) int {
	depth := 0
	inString := false
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case c == '\\':
			i++
		case c == '"':
			inString = !inString
		case inString:
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return len(rest)
}
