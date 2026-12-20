package fuseji

import (
	"regexp"
	"strings"
)

const secretKeys = `(?:password|passwd|pwd|token|api[_-]?key|secret|account[_-]?key|access[_-]?key|shared[_-]?access[_-]?(?:key|signature)|private[_-]?key|credential|session[_-]?key|パスワード|APIキー|アクセスキー|シークレット|トークン|秘密鍵)(?:[_-]?(?:access[_-]?key|key|value))?`

var (
	headerPattern = regexp.MustCompile(`(?i)((?:authorization|set-cookie|cookie)["']?\s*[:=]\s*)[^\r\n]+`)
	// Connection strings contain delimiters, so delete to the end of the line if unquoted.
	connectionPattern = regexp.MustCompile(`(?i)((?:connection[_-]?string|接続文字列)["']?\s*[=:：]\s*)("(?:\\.|[^"\\])*"[^\s,}\]]*|'[^']*'[^\s,}\]]*|[^\r\n]+)`)
	secretPrefix      = regexp.MustCompile(`(?i)` + secretKeys + keySuffix)
	// XML elements, and the "--password value" form of commands.
	secretElement = regexp.MustCompile(`(?i)(<[A-Za-z0-9_.:\-]*` + secretKeys + `[A-Za-z0-9_.\-]*(?:\s[^<>]*)?>)[^<]+`)
	secretOption  = regexp.MustCompile(`(?i)((?:^|\s)--?[a-z0-9\-]*(?:password|passwd|pwd|token|secret|api-?key|access-?key|account-?key)(?:-key)?[ \t]+)("[^"]*"?[^\s]*|'[^']*'?[^\s]*|[^\s\-"'][^\s]*)`)
	secretColumn  = regexp.MustCompile(`(?i)^[\p{Han}\p{Katakana}ーa-z0-9_.\- ]*(?:` + secretKeys + `|connection[_ \-]?string|接続文字列|cookie|authorization)[\p{Han}\p{Katakana}ーa-z0-9_.\- ]*$`)
	// An unquoted value ends before the next "key=".
	followingField = regexp.MustCompile(`(?:[&;,][ \t]*|[ \t]+)(?:\\*")?[\p{L}_][\p{L}\p{N}_.\-]*(?:\\*")?(?:=|:[ \t"\\]|：)|[ \t]+--[A-Za-z]`)
	// sig is the signature in a SAS URL.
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

// removeSecrets deletes credentials. The number of lines does not change.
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

// removeCellSecrets keeps the quotes of the cell so that deletion does not change the column boundaries.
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

// secretValues returns a function that finds the extent of credentials in line.
func secretValues(line string) func(key, start int) (int, string) {
	// Number of quotes before the value. Counting resumes where it left off, to avoid recounting long lines.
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
		// Values in a URL query contain no spaces.
		i := strings.LastIndexAny(line[:key], "?& \t")
		value := secretContext{query: i >= 0 && (line[i] == '?' || line[i] == '&'), inDouble: doubles%2 == 1, inSingle: singles%2 == 1}
		return value.measure(line[start:])
	}
}

// isApostrophe reports whether the quote is an apostrophe inside a word.
func isApostrophe(line string, i int) bool {
	return i > 0 && i+1 < len(line) && isAlphanumeric(line[i-1]) && isAlphanumeric(line[i+1])
}

// secretContext is the surrounding context that determines where a credential value ends.
type secretContext struct {
	query              bool
	inDouble, inSingle bool // The whole value is inside quotes.
}

// measure returns the length of the credential at the start of rest, and its replacement.
func (c secretContext) measure(rest string) (int, string) {
	quote := openingQuote(rest)
	switch {
	// If the enclosing quote closes here, there is no value.
	case quote != "" && c.closes(rest, len(quote)-1):
		return 0, ""
	case quote != "":
		end, replacement := quotedValue(rest, quote, redacted)
		// Characters right after the closing quote are also part of the value.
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

// closes reports whether the quote at rest[i] closes the quotes enclosing the value.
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

// quoted wraps replacement in the same quotes as value, if value is quoted.
func quoted(value, replacement string) string {
	if value != "" && (value[0] == '"' || value[0] == '\'') {
		return value[:1] + replacement + value[:1]
	}
	return replacement
}
