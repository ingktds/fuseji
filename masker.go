// Package fuseji removes customer and confidential information from incident-analysis data.
//
// Credentials are deleted completely. Personal information, individual identification codes, and
// special care-required personal information are replaced with fixed labels. IP addresses, internal
// host names (domain names), and Azure resources and IDs are replaced with keyed HMAC pseudonyms
// so that they can still be correlated.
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

// Pseudonym kinds, used as the pseudonym prefix.
const (
	kindIP            = "ip"
	kindHost          = "host"
	kindAzureResource = "azres"
	kindAzureID       = "azid"
)

// Kinds accepted in the known-values list.
const (
	knownName          = "name"
	knownHost          = "host"
	knownAzureResource = "azres"
)

var pseudonymEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// MappingEntry pairs an original value with its pseudonym. Treat the mapping as confidential.
type MappingEntry struct {
	Original string
	Token    string
}

// Masker masks text and records the mapping of pseudonymized values.
type Masker struct {
	key             []byte
	pseudonyms      map[string]string // original value → pseudonym
	owners          map[string]string // pseudonym → canonical value (for detecting collisions)
	internalDomains []string
	knownNames      []string
	known           names
	listed          nameSet // The host and resource names in known, for judging joined names.
	collision       bool
}

// NewMasker creates a Masker with the given pseudonymization key. An empty key is an error.
func NewMasker(key []byte) (*Masker, error) {
	if len(key) == 0 {
		return nil, errors.New("the pseudonymization key is empty; set the MASK_KEY environment variable to a sufficiently long secret value")
	}
	return &Masker{key: key, pseudonyms: map[string]string{}, owners: map[string]string{}, known: names{}, listed: nameSet{}}, nil
}

// SetInternalDomains sets the internal domains. These domains and their subdomains are pseudonymized.
func (m *Masker) SetInternalDomains(domains []string) {
	m.internalDomains = domains
}

// AddKnownValue adds a value to detect even where there is no clue.
func (m *Masker) AddKnownValue(kind, value string) error {
	if value == "" {
		return errors.New("the value is empty")
	}
	switch kind {
	case knownName:
		m.knownNames = append(m.knownNames, value)
		sort.SliceStable(m.knownNames, func(i, j int) bool { return len(m.knownNames[i]) > len(m.knownNames[j]) })
	case knownHost:
		m.known[value] = kindHost
		m.listed.add(value)
	case knownAzureResource:
		m.known[value] = kindAzureResource
		m.listed.add(value)
	default:
		return fmt.Errorf("the kind must be one of %s, %s, or %s", knownName, knownHost, knownAzureResource)
	}
	return nil
}

// MaskText masks the whole text, keeping line breaks in place.
// Lines that cannot be processed are redacted entirely. Use Mask if you need to know about failures.
func (m *Masker) MaskText(text string) string {
	masked, _ := m.Mask(text)
	return masked
}

// Mask does the same as MaskText, and also returns an error with the line number if a line cannot
// be processed. The error never includes the contents of the line.
func (m *Masker) Mask(text string) (string, error) {
	lines := strings.Split(text, "\n")
	endings := make([]string, len(lines))
	for i, line := range lines {
		if strings.HasSuffix(line, "\r") {
			lines[i], endings[i] = line[:len(line)-1], "\r"
		}
	}

	// Remove credentials first so that secrets never reach name collection or the mapping.
	columns, irregular := tableColumns(lines)
	m.removeSecrets(lines, columns, irregular)

	found := names{}
	for value, kind := range m.known {
		found[value] = kind
	}
	clues := &clues{values: nameSet{}}
	for i, line := range lines {
		m.collectNames(clues, line, columns[i])
	}
	joined := clues.resolve(found, m.listed)
	replacers := found.replacers()

	var failure error
	for i, line := range lines {
		if confidentialMarkerPattern.MatchString(line) {
			lines[i] = redactedConfidential
		} else if irregular[i] {
			lines[i] = redacted
			if failure == nil {
				failure = fmt.Errorf("line %d: the number of CSV columns differs from the header; make them match, or put an empty line after the table", i+1)
			}
		} else {
			m.collision = false
			lines[i] = m.maskLine(line, columns[i], replacers, joined)
			if m.collision {
				lines[i] = redacted
				if failure == nil {
					failure = fmt.Errorf("line %d: different values got the same pseudonym; run again with a different key", i+1)
				}
			}
		}
		lines[i] += endings[i]
	}
	return strings.Join(lines, "\n"), failure
}

// Mapping returns the mapping of pseudonymized values, sorted by pseudonym.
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

func (m *Masker) maskLine(line string, columns []cell, replacers []replacer, joined joinedNames) string {
	// Digit runs in IDs can look like card numbers, so pseudonymize IDs before detecting by shape.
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
	parts := m.maskInternalDomains(line, joined)
	for i := range parts {
		for _, r := range replacers {
			parts[i] = r.apply(parts[i], m)
		}
	}
	return m.maskIPs(strings.Join(parts, ""))
}

// pseudonym returns the pseudonym for value. Values differing only in case are the same value.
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
