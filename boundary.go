package fuseji

// Treats escape sequences embedded in logs as word boundaries.

import (
	"regexp"
	"strings"
)

// escapeSequence matches JSON escapes such as \n and URL encoding such as %2F.
var escapeSequence = regexp.MustCompile(`\\[nrt]|%[0-9A-Fa-f]{2}`)

// shadow replaces each escape sequence with fill repeated to the same length. Byte offsets
// do not change, so use the result to find boundaries and take values from the original line.
func shadow(line string, fill string) string {
	if !strings.ContainsAny(line, `\%`) {
		return line
	}
	return escapeSequence.ReplaceAllStringFunc(line, func(s string) string { return strings.Repeat(fill, len(s)) })
}
