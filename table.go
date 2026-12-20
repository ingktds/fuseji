package fuseji

import (
	"regexp"
	"strings"
)

// cell says how to treat a CSV column: replace with label if set, or pseudonymize if kind is set.
type cell struct {
	label string
	kind  string
}

var columnCells = newColumnCells()

func newColumnCells() map[string]cell {
	cells := map[string]cell{}
	for _, rule := range fieldRules {
		for _, key := range append(append([]string{}, rule.asciiKeys...), rule.japaneseKeys...) {
			cells[key] = cell{label: rule.label}
		}
	}
	for kind, keys := range map[string][]string{
		kindHost:          hostKeys,
		kindAzureResource: azureResourceKeys,
		kindAzureID:       azureIDKeys,
	} {
		for _, key := range keys {
			cells[strings.ToLower(key)] = cell{kind: kind}
		}
	}
	return cells
}

// tableColumns finds CSV tables with a header row and returns how to treat the columns of each data row.
// A table ends at an empty line or a line without a comma. Rows whose column count differs from the
// header, and rows with an unclosed quote, are marked irregular because it is impossible to tell which
// column a value belongs to. So are the following lines until the quote closes.
func tableColumns(lines []string) (columns [][]cell, irregular []bool) {
	columns = make([][]cell, len(lines))
	irregular = make([]bool, len(lines))
	var header []cell
	open := false
	for i, line := range lines {
		unbalanced := strings.Count(line, `"`)%2 == 1
		fields := splitFields(line)
		switch {
		case open:
			irregular[i] = true
			open = !unbalanced
		case header == nil:
			header = headerCells(fields)
		case unbalanced:
			irregular[i] = true
			open = true
		case !strings.Contains(line, ","):
			header = nil
		case len(fields) != len(header):
			irregular[i] = true
		default:
			columns[i] = header
		}
	}
	return columns, irregular
}

func headerCells(fields []string) []cell {
	if len(fields) < 2 {
		return nil
	}
	cells := make([]cell, len(fields))
	known := false
	for i, field := range fields {
		name := strings.ToLower(strings.Trim(field, " \t\"\ufeff"))
		column, ok := lookupColumn(name)
		cells[i] = column
		known = known || ok
	}
	if !known {
		return nil
	}
	return cells
}

// japaneseColumn matches column names that may have a Japanese prefix. It excludes hiragana so that
// sentences are not taken for headers.
var japaneseColumn = regexp.MustCompile(`^[\p{Han}\p{Katakana}ーa-z0-9_.\- ]*$`)

// lookupColumn returns how to treat a column, given its name. It also handles Japanese column names
// with a prefix, such as "顧客氏名" (customer name).
func lookupColumn(name string) (cell, bool) {
	if column, ok := columnCells[name]; ok {
		return column, true
	}
	if secretColumn.MatchString(name) {
		return cell{label: redacted}, true
	}
	if !japaneseColumn.MatchString(name) {
		return cell{}, false
	}
	// Use the longest matching key.
	best := ""
	for key := range columnCells {
		if key[0] >= 0x80 && len(key) > len(best) && strings.HasSuffix(name, key) {
			best = key
		}
	}
	if best == "" || best == "障害" && isSystemFailure(strings.TrimSuffix(name, best)) {
		return cell{}, false
	}
	return columnCells[best], true
}

// splitFields splits a line at commas outside quotes. Joining the fields gives back the original line.
func splitFields(line string) []string {
	var fields []string
	start := 0
	inQuotes := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			inQuotes = !inQuotes
		case ',':
			if !inQuotes {
				fields = append(fields, line[start:i])
				start = i + 1
			}
		}
	}
	return append(fields, line[start:])
}

func (m *Masker) maskColumns(line string, columns []cell) string {
	if columns == nil {
		return line
	}
	fields := splitFields(line)
	if len(fields) != len(columns) {
		return line
	}
	for i, column := range columns {
		value := strings.Trim(fields[i], " \t\"")
		if value == "" || isReplaced(value) {
			continue
		}
		replacement := column.label
		// Host and resource names are pseudonymized later, when collected names are replaced.
		if column.label == "<ADDRESS>" && isIPAddress(value) {
			continue
		}
		if column.kind != "" && genericNames[strings.ToLower(value)] {
			replacement = m.pseudonym(column.kind, value)
		}
		if column.kind == kindAzureID && !strings.ContainsAny(value, "/ ") && !strings.HasPrefix(value, kindAzureID+"_") {
			replacement = m.pseudonym(kindAzureID, value)
		}
		if replacement != "" {
			fields[i] = strings.Replace(fields[i], value, replacement, 1)
		}
	}
	return strings.Join(fields, ",")
}
