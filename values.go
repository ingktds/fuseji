package fuseji

// Finds the extent of the value in "key: value".

import (
	"regexp"
	"strings"
)

// keySuffix matches the separator after a key. It also handles \"key\": from JSON embedded in logs.
const keySuffix = `(?:\\*["'])?[ \t　]*[=:：][ \t　]*`

// replaceValues replaces the values that follow prefix.
// Given the positions of the key and the value, value returns the value's length and its replacement.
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

// isReplaced reports whether the whole of value is already a replacement.
func isReplaced(value string) bool {
	return replacedValue.MatchString(value)
}

// openingQuote returns the quote at the start of rest, including any backslashes before it.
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

// quotedValue takes the value up to a quote escaped to the same depth as the opening one, or to the
// end of the line if it is not closed.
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

// bracketLength returns the length up to the closing bracket of an array or object, or to the end of
// the line if it is not closed.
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
