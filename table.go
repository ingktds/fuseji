package fuseji

import (
	"regexp"
	"strings"
)

// cell は、CSVの列の扱いを表す。label があればラベルに、kind があれば仮名にする。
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

// tableColumns は見出し行のあるCSVを見つけ、データ行ごとの列の扱いを返す。
// 表は、空行かカンマのない行で終わる。見出しと列数が違う行と、引用符が閉じていない行は、
// どの列の値か決められないので irregular にする。引用符が閉じるまでの行も同じ。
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

// japaneseColumn は、日本語の接頭語が付いてもよい列名の形。文章を見出しとみなさないように、ひらがなは含めない。
var japaneseColumn = regexp.MustCompile(`^[\p{Han}\p{Katakana}ーa-z0-9_.\- ]*$`)

// lookupColumn は、列名から列の扱いを返す。「顧客氏名」のような接頭語のある日本語の列名も扱う。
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
	// 一番長く一致する項目名を使う。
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

// splitFields は、引用符の中のカンマを区切りにせず行を分ける。結合すると元の行になる。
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
		// ホスト名とリソース名は、収集した名前の置き換えで仮名にする。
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
