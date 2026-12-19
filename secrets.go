package fuseji

import (
	"regexp"
	"strings"
)

const secretKeys = `(?:password|passwd|pwd|token|api[_-]?key|secret|account[_-]?key|access[_-]?key|shared[_-]?access[_-]?(?:key|signature)|private[_-]?key|credential|session[_-]?key|パスワード|APIキー|アクセスキー|シークレット|トークン|秘密鍵)(?:[_-]?(?:access[_-]?key|key|value))?`

var (
	headerPattern = regexp.MustCompile(`(?i)((?:authorization|set-cookie|cookie)["']?\s*[:=]\s*)[^\r\n]+`)
	// 接続文字列は区切り記号を含むので、引用符がなければ行末まで削除する。
	connectionPattern = regexp.MustCompile(`(?i)((?:connection[_-]?string|接続文字列)["']?\s*[=:：]\s*)("(?:\\.|[^"\\])*"[^\s,}\]]*|'[^']*'[^\s,}\]]*|[^\r\n]+)`)
	secretPrefix      = regexp.MustCompile(`(?i)` + secretKeys + keySuffix)
	// XMLの要素と、コマンドの --password 値 の形。
	secretElement = regexp.MustCompile(`(?i)(<[A-Za-z0-9_.:\-]*` + secretKeys + `[A-Za-z0-9_.\-]*(?:\s[^<>]*)?>)[^<]+`)
	secretOption  = regexp.MustCompile(`(?i)((?:^|\s)--?[a-z0-9\-]*(?:password|passwd|pwd|token|secret|api-?key|access-?key|account-?key)(?:-key)?[ \t]+)("[^"]*"?[^\s]*|'[^']*'?[^\s]*|[^\s\-"'][^\s]*)`)
	secretColumn  = regexp.MustCompile(`(?i)^[\p{Han}\p{Katakana}ーa-z0-9_.\- ]*(?:` + secretKeys + `|connection[_ \-]?string|接続文字列|cookie|authorization)[\p{Han}\p{Katakana}ーa-z0-9_.\- ]*$`)
	// 引用符のない値は、次の「項目名=」の手前まで。
	followingField = regexp.MustCompile(`(?:[&;,][ \t]*|[ \t]+)(?:\\*")?[\p{L}_][\p{L}\p{N}_.\-]*(?:\\*")?(?:=|:[ \t"\\]|：)|[ \t]+--[A-Za-z]`)
	// sig は SAS URL の署名。
	signaturePattern = regexp.MustCompile(`(?i)([?&]sig=)[^\s&"']+`)
	bearerPattern    = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]{8,}=*`)
	urlUserinfo      = regexp.MustCompile(`(?i)(\b[a-z][a-z0-9+.\-]*://)[^\s/"']+@`)
	tokenShapes      = []*regexp.Regexp{
		regexp.MustCompile(`(^|[^A-Za-z0-9])(?:(?:AKIA|ASIA)[0-9A-Z]{16})`),
		regexp.MustCompile(`(^|[^A-Za-z0-9])(?:(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{20,})`),
		regexp.MustCompile(`(^|[^A-Za-z0-9])(?:xox[baprs]-[A-Za-z0-9-]{10,})`),
		regexp.MustCompile(`(^|[^A-Za-z0-9])(?:eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*)`),
		regexp.MustCompile(`(^|[^A-Za-z0-9])(?:sk-[A-Za-z0-9_-]{20,})`),
	}
	pemBeginPattern = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	pemEndPattern   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
)

// removeSecrets は認証情報を削除する。行数は変えない。
func (m *Masker) removeSecrets(lines []string, columns [][]cell, irregular []bool) {
	insideKeyBlock := false
	for i, line := range lines {
		if len(m.key) >= minimumKeyToHide {
			line = strings.ReplaceAll(line, string(m.key), redacted)
		}
		if insideKeyBlock {
			end := pemEndPattern.FindStringIndex(line)
			if end == nil {
				lines[i] = redacted
				continue
			}
			insideKeyBlock = false
			line = redacted + line[end[1]:]
		}
		if begin := pemBeginPattern.FindStringIndex(line); begin != nil {
			rest := ""
			if end := pemEndPattern.FindStringIndex(line[begin[1]:]); end != nil {
				rest = line[begin[1]+end[1]:]
			} else {
				insideKeyBlock = true
			}
			line = line[:begin[0]] + redacted + rest
		}
		lines[i] = removeRowSecrets(line, columns[i])
		if columns[i] != nil && len(splitFields(lines[i])) != len(columns[i]) {
			irregular[i] = true
		}
	}
}

func removeRowSecrets(line string, columns []cell) string {
	fields := splitFields(line)
	if columns == nil || len(fields) != len(columns) {
		return removeLineSecrets(line)
	}
	for i, column := range columns {
		if column.label != redacted {
			fields[i] = removeCellSecrets(fields[i])
		} else if strings.TrimSpace(fields[i]) != "" {
			fields[i] = redacted
		}
	}
	return strings.Join(fields, ",")
}

// removeCellSecrets は、削除によって列の区切りが変わらないように、セルの引用符を保つ。
func removeCellSecrets(field string) string {
	value := strings.TrimSpace(field)
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		inner := value[1 : len(value)-1]
		if removed := removeLineSecrets(inner); removed != inner {
			field = strings.Replace(field, value, `"`+removed+`"`, 1)
		}
	} else {
		field = removeLineSecrets(field)
	}
	if strings.Count(field, `"`)%2 == 1 {
		return redacted
	}
	return field
}

func removeLineSecrets(line string) string {
	line = headerPattern.ReplaceAllString(line, "${1}"+redacted)
	line = urlUserinfo.ReplaceAllString(line, "${1}"+redacted+"@")
	line = connectionPattern.ReplaceAllStringFunc(line, func(match string) string {
		groups := connectionPattern.FindStringSubmatch(match)
		return groups[1] + quoted(groups[2], redacted)
	})
	line = secretElement.ReplaceAllString(line, "${1}"+redacted)
	line = secretOption.ReplaceAllString(line, "${1}"+redacted)
	line = replaceValues(line, secretPrefix, secretValues(line))
	line = signaturePattern.ReplaceAllString(line, "${1}"+redacted)
	line = bearerPattern.ReplaceAllString(line, "${1} "+redacted)
	for _, pattern := range tokenShapes {
		line = pattern.ReplaceAllString(line, "${1}"+redacted)
	}
	return line
}

// secretValues は、line の中の認証情報の範囲を調べる関数を返す。
func secretValues(line string) func(key, start int) (int, string) {
	// 値より前の引用符の数。長い行で何度も数え直さないように、続きから数える。
	counted, doubles, singles := 0, 0, 0
	return func(key, start int) (int, string) {
		for ; counted < start; counted++ {
			switch {
			case line[counted] == '"':
				doubles++
			case line[counted] == '\'' && !isApostrophe(line, counted):
				singles++
			}
		}
		// URLのクエリの値は空白を含まない。
		i := strings.LastIndexAny(line[:key], "?& \t")
		value := secretContext{query: i >= 0 && (line[i] == '?' || line[i] == '&'), inDouble: doubles%2 == 1, inSingle: singles%2 == 1}
		return value.measure(line[start:])
	}
}

// isApostrophe は、引用符が単語の中のアポストロフィかを判定する。
func isApostrophe(line string, i int) bool {
	return i > 0 && i+1 < len(line) && isAlphanumeric(line[i-1]) && isAlphanumeric(line[i+1])
}

// secretContext は、認証情報の値の終わり方を決める周りの状況。
type secretContext struct {
	query              bool
	inDouble, inSingle bool // 値全体が引用符の中にある。
}

// measure は rest の先頭にある認証情報の長さと、置き換え後の文字列を返す。
func (c secretContext) measure(rest string) (int, string) {
	quote := openingQuote(rest)
	switch {
	// 値を囲む引用符がここで閉じるなら、値はない。
	case quote != "" && c.closes(rest, len(quote)-1):
		return 0, ""
	case quote != "":
		end, replacement := quotedValue(rest, quote, redacted)
		// 閉じ引用符の直後に文字が続けば、そこも値の一部。
		if end < len(rest) && !strings.ContainsRune(" \t,;&}])<\\", rune(rest[end])) {
			return end + c.unquoted(rest[end:]), redacted
		}
		return end, replacement
	case (rest[0] == '[' || rest[0] == '{') && !strings.HasPrefix(rest, redacted):
		end := bracketLength(rest)
		if end < len(rest) && !strings.ContainsRune(",;&}]", rune(rest[end])) {
			end += c.unquoted(rest[end:])
		}
		return end, redacted
	}
	return c.unquoted(rest), redacted
}

// closes は、rest[i] の引用符が、値を囲む引用符を閉じているかを判定する。
func (c secretContext) closes(rest string, i int) bool {
	enclosing := rest[i] == '"' && c.inDouble || rest[i] == '\'' && c.inSingle
	return enclosing && (i+1 == len(rest) || strings.IndexByte(" \t,}]&", rest[i+1]) >= 0)
}

func (c secretContext) unquoted(rest string) int {
	end := len(rest)
	if c.query {
		if i := strings.IndexAny(rest, " \t&"); i >= 0 {
			end = i
		}
	} else if next := followingField.FindStringIndex(rest); next != nil {
		end = next[0]
	}
	for i := 0; i < end; i++ {
		if (rest[i] == '"' || rest[i] == '\'') && c.closes(rest, i) {
			return len(strings.TrimRight(rest[:i], `\`))
		}
	}
	return len(strings.TrimRight(rest[:end], " \t"))
}

// quoted は、value が引用符で囲まれていれば replacement も同じ引用符で囲む。
func quoted(value, replacement string) string {
	if value != "" && (value[0] == '"' || value[0] == '\'') {
		return value[:1] + replacement + value[:1]
	}
	return replacement
}
