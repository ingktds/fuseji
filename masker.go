// Package fuseji は、インシデント分析用データから顧客情報・機密情報を取り除く。
//
// 認証情報は完全に削除し、個人情報・個人識別符号・要配慮個人情報は固定ラベルに置換し、
// IPアドレス、社内のホスト名（ドメイン名）、AzureのリソースとIDは相関分析のため
// 鍵付きHMACによる仮名にする。
package fuseji

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	redacted             = "[REDACTED]"
	redactedConfidential = "[REDACTED CONFIDENTIAL]"

	pseudonymLength  = 8
	minimumKeyToHide = 4
)

// 仮名の種類。仮名の接頭辞になる。
const (
	kindIP            = "ip"
	kindHost          = "host"
	kindAzureResource = "azres"
	kindAzureID       = "azid"
)

// 既知の値の一覧で指定できる種類。
const (
	knownName          = "name"
	knownHost          = "host"
	knownAzureResource = "azres"
)

var pseudonymEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// MappingEntry は元の値と仮名の対応を表す。対応表は機密として扱うこと。
type MappingEntry struct {
	Original string
	Token    string
}

// Masker はテキストをマスクし、仮名化した値の対応を記録する。
type Masker struct {
	key             []byte
	pseudonyms      map[string]string // 元の値 → 仮名
	owners          map[string]string // 仮名 → 正規化した値（衝突の検出用）
	internalDomains []string
	knownNames      []string
	known           names
	collision       bool
}

// NewMasker は仮名化用の鍵を指定してMaskerを作る。鍵が空ならエラーにする。
func NewMasker(key []byte) (*Masker, error) {
	if len(key) == 0 {
		return nil, errors.New("仮名化用の鍵が空です。環境変数 MASK_KEY に十分長い秘密の値を設定してください")
	}
	return &Masker{key: key, pseudonyms: map[string]string{}, owners: map[string]string{}, known: names{}}, nil
}

// SetInternalDomains は社内ドメインを指定する。指定したドメインとサブドメインを仮名にする。
func (m *Masker) SetInternalDomains(domains []string) {
	m.internalDomains = domains
}

// AddKnownValue は、手がかりがなくても検出したい値を追加する。
func (m *Masker) AddKnownValue(kind, value string) error {
	if value == "" {
		return errors.New("値が空です")
	}
	switch kind {
	case knownName:
		m.knownNames = append(m.knownNames, value)
		sort.SliceStable(m.knownNames, func(i, j int) bool { return len(m.knownNames[i]) > len(m.knownNames[j]) })
	case knownHost:
		m.known[value] = kindHost
	case knownAzureResource:
		m.known[value] = kindAzureResource
	default:
		return fmt.Errorf("種類は %s、%s、%s のいずれかにしてください", knownName, knownHost, knownAzureResource)
	}
	return nil
}

// MaskText はテキスト全体をマスクする。改行位置は保つ。
// 処理できない行は、行全体を伏せる。失敗を知る必要があるときは Mask を使う。
func (m *Masker) MaskText(text string) string {
	masked, _ := m.Mask(text)
	return masked
}

// Mask は MaskText と同じ処理をし、処理できない行があれば行番号を含むエラーも返す。
// エラーに行の内容は含めない。
func (m *Masker) Mask(text string) (string, error) {
	lines := strings.Split(text, "\n")
	endings := make([]string, len(lines))
	for i, line := range lines {
		if strings.HasSuffix(line, "\r") {
			lines[i], endings[i] = line[:len(line)-1], "\r"
		}
	}

	// 認証情報を先に削除し、名前の収集や対応表に秘密の値が入らないようにする。
	columns, irregular := tableColumns(lines)
	m.removeSecrets(lines, columns, irregular)

	found := names{}
	for value, kind := range m.known {
		found[value] = kind
	}
	for i, line := range lines {
		m.collectNames(found, line, columns[i])
	}
	replacers := found.replacers()

	var failure error
	for i, line := range lines {
		if confidentialMarkerPattern.MatchString(line) {
			lines[i] = redactedConfidential
		} else if irregular[i] {
			lines[i] = redacted
			if failure == nil {
				failure = fmt.Errorf("%d行目: CSVの列数が見出しと違います。列数をそろえるか、表の後に空行を入れてください", i+1)
			}
		} else {
			m.collision = false
			lines[i] = m.maskLine(line, columns[i], replacers)
			if m.collision {
				lines[i] = redacted
				if failure == nil {
					failure = fmt.Errorf("%d行目: 異なる値に同じ仮名がつきました。別の鍵で実行し直してください", i+1)
				}
			}
		}
		lines[i] += endings[i]
	}
	return strings.Join(lines, "\n"), failure
}

// Mapping は仮名化した値の対応を、仮名順で返す。
func (m *Masker) Mapping() []MappingEntry {
	entries := make([]MappingEntry, 0, len(m.pseudonyms))
	for original, token := range m.pseudonyms {
		entries = append(entries, MappingEntry{Original: original, Token: token})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Token != entries[j].Token {
			return entries[i].Token < entries[j].Token
		}
		return entries[i].Original < entries[j].Original
	})
	return entries
}

func (m *Masker) maskLine(line string, columns []cell, replacers []replacer) string {
	// IDは数字の並びがカード番号などに見えるため、形による検出より先に仮名にする。
	line = m.maskAzureIDs(line)
	line = emailPattern.ReplaceAllString(line, "<EMAIL>")
	line = m.maskColumns(line, columns)
	for _, rule := range contextRules {
		line = rule.apply(line)
	}
	line = maskShapes(line)
	line = m.maskGenericNames(line)
	for _, name := range m.knownNames {
		line = strings.ReplaceAll(line, name, "<NAME>")
	}
	line = m.maskInternalDomains(line)
	for _, r := range replacers {
		line = r.apply(line, m)
	}
	return m.maskIPs(line)
}

// pseudonym は value の仮名を返す。大文字と小文字の違いは同じ値として扱う。
func (m *Masker) pseudonym(kind, value string) string {
	if token, ok := m.pseudonyms[value]; ok {
		return token
	}
	canonical := kind + ":" + strings.ToLower(value)
	mac := hmac.New(sha256.New, m.key)
	mac.Write([]byte(canonical))
	token := kind + "_" + pseudonymEncoding.EncodeToString(mac.Sum(nil))[:pseudonymLength]
	if owner, ok := m.owners[token]; ok && owner != canonical {
		m.collision = true
		return redacted
	}
	m.owners[token] = canonical
	m.pseudonyms[value] = token
	return token
}
