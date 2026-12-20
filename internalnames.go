package fuseji

// Pseudonymizes internal host names (domain names), Azure resources and IDs, and IP addresses.

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

var (
	hostKeys          = []string{"host", "hostname", "host_name", "server", "server_name", "src", "src_host", "dest", "dest_host", "dst", "computer", "computerName", "machine", "device", "node", "ホスト", "ホスト名", "サーバー名", "サーバ名", "端末名"}
	azureResourceKeys = []string{"resourceGroup", "resourceGroupName", "resource_group", "storageAccount", "storageAccountName", "storage_account", "accountName", "vaultName", "keyVault", "clusterName", "vmName", "webAppName", "resourceName", "リソースグループ", "リソースグループ名", "ストレージアカウント", "ストレージアカウント名", "リソース名"}
	azureIDKeys       = []string{"subscriptionId", "subscription_id", "tenantId", "tenant_id", "resourceGroupId", "resourceId", "clientId", "client_id", "appId", "app_id", "applicationId", "objectId", "object_id", "principalId", "principal_id", "サブスクリプションID", "テナントID", "リソースグループID", "リソースID", "クライアントID", "アプリケーションID", "オブジェクトID", "プリンシパルID"}

	hostCluePattern          = keyValuePattern(hostKeys, `[A-Za-z0-9][A-Za-z0-9_.\-]*`)
	azureResourceCluePattern = keyValuePattern(azureResourceKeys, `[A-Za-z0-9][A-Za-z0-9_.\-()]*`)
	azureIDCluePattern       = keyValuePattern(azureIDKeys, `[A-Za-z0-9][A-Za-z0-9_\-]{5,}`)

	guidPattern         = regexp.MustCompile(`\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b`)
	azureSegmentPattern = regexp.MustCompile(`(?i)(/(?:subscriptions|tenants)/)([A-Za-z0-9_\-]+)`)
	resourceGroupPath   = regexp.MustCompile(`(?i)/resourceGroups/([^/\s"'?#,<>]+)`)
	providerPath        = regexp.MustCompile(`(?i)/providers/Microsoft\.[A-Za-z]+((?:/[^/\s"'?#,<>]+)+)`)

	ipv6Candidate = regexp.MustCompile(`[0-9A-Za-z.]*(?::[0-9A-Za-z.]*){2,}`)
	ipv4Pattern   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
)

// notNames holds values that are not names.
var notNames = map[string]bool{"default": true, "localhost": true, "current": true, "latest": true, "null": true, "none": true, "unknown": true}

// genericNames holds generic words. They are pseudonymized only where there is a clue, and not
// spread to other places.
var genericNames = map[string]bool{"api": true, "app": true, "web": true, "db": true, "www": true, "mail": true, "nginx": true, "apache": true, "proxy": true, "server": true, "gateway": true, "admin": true, "host": true, "name": true, "ip": true}

func keyValuePattern(keys []string, value string) *regexp.Regexp {
	alternatives := make([]string, len(keys))
	for i, key := range keys {
		alternatives[i] = key
		if key[0] < 0x80 {
			alternatives[i] = `\b` + key
		}
	}
	return regexp.MustCompile(`(?i)(?:` + strings.Join(alternatives, "|") + `)["']?[ \t　]*[=:：][ \t　]*["']?(` + value + `)`)
}

// names holds the host names and Azure resource names found so far (value → pseudonym kind).
type names map[string]string

func (n names) add(kind, value string) {
	value = strings.TrimRight(value, ".")
	if lower := strings.ToLower(value); len(value) < 2 || notNames[lower] || genericNames[lower] {
		return
	}
	if _, ok := n[value]; !ok {
		n[value] = kind
	}
}

// clues holds the names found in the input, in order of appearance.
type clues struct {
	found  []clue
	values nameSet // Values of the clues other than the internal domains.
}

// clue is a name found through a clue. If domain is set, the clue is its internal domain, and the
// name is decided after all lines are read.
type clue struct {
	kind, value string
	domain      *domainName
}

func (c *clues) add(kind, value string) {
	c.values.add(value)
	c.found = append(c.found, clue{kind: kind, value: value})
}

// resolve adds the names to found, and returns what is needed to judge joined names.
func (c *clues) resolve(found names, listed nameSet) joinedNames {
	var appeared []domainName
	for _, clue := range c.found {
		if clue.domain != nil {
			appeared = append(appeared, *clue.domain)
		}
	}
	joined := newJoinedNames(listed, c.values, appeared)
	for _, clue := range c.found {
		switch {
		case clue.domain != nil:
			if start, domain := joined.start(*clue.domain), clue.domain.domains[0]; start < domain {
				name, _, _ := strings.Cut(clue.domain.text[start:domain], ".")
				found.add(kindHost, name)
			}
		case clue.kind == kindHost:
			addHost(found, clue.value)
		default:
			found.add(clue.kind, clue.value)
		}
	}
	return joined
}

// collectNames adds names that have a clue to found.
func (m *Masker) collectNames(found *clues, line string, columns []cell) {
	line = shadow(line, " ")
	// Keep parts of addresses, such as fe80 in src:fe80::1, from becoming host names.
	line = replaceIPv6(line, func(string) string { return "<IP>" })
	for _, match := range resourceGroupPath.FindAllStringSubmatch(line, -1) {
		found.add(kindAzureResource, match[1])
	}
	for _, match := range providerPath.FindAllStringSubmatch(line, -1) {
		// Repeated "type/name" pairs.
		segments := strings.Split(strings.TrimPrefix(match[1], "/"), "/")
		for i := 1; i < len(segments); i += 2 {
			found.add(kindAzureResource, segments[i])
		}
	}
	for _, match := range azureResourceCluePattern.FindAllStringSubmatch(line, -1) {
		found.add(kindAzureResource, match[1])
	}
	for _, match := range hostCluePattern.FindAllStringSubmatch(line, -1) {
		found.add(kindHost, match[1])
	}
	for _, span := range m.domainSpans(line) {
		name := span.name(line)
		found.found = append(found.found, clue{domain: &name})
	}
	if columns == nil {
		return
	}
	fields := splitFields(line)
	if len(fields) != len(columns) {
		return
	}
	for i, column := range columns {
		for _, value := range cellNames(fields[i]) {
			if column.kind == kindHost || column.kind == kindAzureResource {
				found.add(column.kind, value)
			}
		}
	}
}

var (
	cellSeparator = regexp.MustCompile(`[/;|、]`)
	nameToken     = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9_.\-]*`)
)

// cellNames extracts names from a cell such as "web01 (primary)".
// In each separated part, the first word and any word containing a digit count as names.
func cellNames(field string) []string {
	var values []string
	for _, part := range cellSeparator.Split(field, -1) {
		for n, token := range nameToken.FindAllString(part, -1) {
			if n == 0 || strings.ContainsAny(token, "0123456789") {
				values = append(values, token)
			}
		}
	}
	return values
}

// maskGenericNames pseudonymizes generic-word names where there is a clue.
func (m *Masker) maskGenericNames(line string) string {
	for _, clue := range []struct {
		pattern *regexp.Regexp
		kind    string
	}{{hostCluePattern, kindHost}, {azureResourceCluePattern, kindAzureResource}, {resourceGroupPath, kindAzureResource}} {
		var spans [][]int
		for _, match := range clue.pattern.FindAllStringSubmatchIndex(shadow(line, "~"), -1) {
			spans = append(spans, match[2:4])
		}
		line = replaceSpans(line, spans, func(start, end int) (string, bool) {
			value := line[start:end]
			if !genericNames[strings.ToLower(value)] || end < len(line) && line[end] == '_' {
				return "", false
			}
			return m.pseudonym(clue.kind, value), true
		})
	}
	return line
}

// addHost adds only short names without dots. Domain names are judged by the internal domains setting.
func addHost(found names, value string) {
	value = strings.TrimRight(value, ".")
	if strings.Contains(value, ".") || strings.Trim(value, "0123456789") == "" {
		return
	}
	if _, err := netip.ParseAddr(value); err == nil {
		return
	}
	found.add(kindHost, value)
}

type replacer struct {
	pattern *regexp.Regexp
	kind    string
}

// replacers builds the replacement rules, longest name first.
func (n names) replacers() []replacer {
	values := make([]string, 0, len(n))
	for value := range n {
		values = append(values, value)
	}
	sort.Slice(values, func(i, j int) bool {
		if len(values[i]) != len(values[j]) {
			return len(values[i]) > len(values[j])
		}
		return values[i] < values[j]
	})
	list := make([]replacer, len(values))
	for i, value := range values {
		list[i] = replacer{regexp.MustCompile(`(?i)` + regexp.QuoteMeta(value)), n[value]}
	}
	return list
}

// domainSuffix matches labels that end a domain name. Names ending in anything else are treated as
// file names and the like.
var domainSuffix = regexp.MustCompile(`(?i)\.(?:com|net|org|edu|gov|info|biz|io|co|jp|cn|kr|tw|hk|sg|th|vn|id|ph|my|in|au|nz|uk|us|ca|mx|br|ar|cl|de|fr|it|es|pt|nl|be|ch|at|se|no|dk|fi|ie|pl|cz|ro|hu|gr|ru|ua|tr|il|za|dev|app|cloud|ai|xyz|top|online|site|tech|me|tv|cc|local|internal|lan|corp|test|example|invalid|onion)$`)

func (r replacer) apply(line string, m *Masker) string {
	bounds := shadow(line, "~")
	return replaceSpans(line, r.pattern.FindAllStringIndex(line, -1), func(start, end int) (string, bool) {
		// "_" and "-" count as boundaries.
		if start > 0 && isAlphanumeric(bounds[start-1]) || end < len(line) && isAlphanumeric(bounds[end]) {
			return "", false
		}
		// Do not replace a host name that is part of another domain name.
		// Resource names are replaced even inside the domain names of public services.
		if r.kind == kindHost && partOfDomain(bounds, start, end) {
			return "", false
		}
		return m.pseudonym(r.kind, line[start:end]), true
	})
}

// partOfDomain reports whether the word containing the span is a domain name.
func partOfDomain(line string, start, end int) bool {
	if strings.Contains(line[start:end], ".") {
		return false
	}
	for start > 0 && (isNameByte(line[start-1]) || line[start-1] == '.') {
		start--
	}
	for end < len(line) && (isNameByte(line[end]) || line[end] == '.') {
		end++
	}
	word := strings.Trim(line[start:end], ".")
	return domainSuffix.MatchString(word)
}

func isAlphanumeric(b byte) bool {
	return isNameByte(b) && b != '_' && b != '-'
}

func isNameByte(b byte) bool {
	return b == '_' || b == '-' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// replaceSpans replaces the spans for which replace returns true.
func replaceSpans(line string, spans [][]int, replace func(start, end int) (string, bool)) string {
	var builder strings.Builder
	done := 0
	for _, span := range spans {
		if replacement, ok := replace(span[0], span[1]); ok {
			builder.WriteString(line[done:span[0]])
			builder.WriteString(replacement)
			done = span[1]
		}
	}
	builder.WriteString(line[done:])
	return builder.String()
}

// domainSpans returns the positions of internal domains and their subdomains in line, in order and
// without overlaps.
func (m *Masker) domainSpans(line string) []domainSpan {
	bounds := shadow(line, "~")
	lower := asciiLower(line)
	var matches [][]int
	for _, domain := range m.internalDomains {
		matches = append(matches, domainMatches(lower, bounds, asciiLower(domain))...)
	}
	// Where one internal domain is a subdomain of another, both match with the same end. Put the
	// shorter one first.
	sort.Slice(matches, func(i, j int) bool {
		if matches[i][1] != matches[j][1] {
			return matches[i][1] < matches[j][1]
		}
		return matches[i][0] > matches[j][0]
	})

	var spans []domainSpan
	done := 0 // End of the previous name.
	for len(matches) > 0 {
		span := domainSpan{end: matches[0][1]}
		for len(matches) > 0 && matches[0][1] == span.end {
			span.domains = append(span.domains, max(matches[0][0], done))
			matches = matches[1:]
		}
		// "_" and "." can be part of a name, so stop at the previous name when names are joined by them.
		start := span.hostEnd()
		for start > done && (isNameByte(bounds[start-1]) || bounds[start-1] == '.') {
			start--
		}
		joined := done > 0 && start == done
		for start < span.hostEnd() && (bounds[start] == '.' || joined && bounds[start] == '_') {
			start++
		}
		span.start = start
		span.skipPublicDomains(line, m.listed)
		spans = append(spans, span)
		done = span.end
	}
	return spans
}

// domainMatches returns the positions where domain itself appears as the end of a domain name.
// lower is the line in lowercase, and bounds is its shadow.
func domainMatches(lower, bounds, domain string) [][]int {
	var matches [][]int
	for from := 0; ; {
		i := strings.Index(lower[from:], domain)
		if i < 0 {
			return matches
		}
		start, end := from+i, from+i+len(domain)
		from = end
		if start > 0 && (isAlphanumeric(bounds[start-1]) || bounds[start-1] == '-') {
			continue
		}
		if end < len(bounds) && (isAlphanumeric(bounds[end]) || bounds[end] == '-' || bounds[end] == '.' && end+1 < len(bounds) && isNameByte(bounds[end+1])) {
			continue
		}
		matches = append(matches, []int{start, end})
	}
}

// asciiLower lowercases ASCII letters without changing byte offsets.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// maskInternalDomains pseudonymizes internal domain names. It returns the line cut after each public
// domain name joined before one, so that the public name is still recognized as a domain name.
func (m *Masker) maskInternalDomains(line string, joined joinedNames) []string {
	var parts []string
	var builder strings.Builder
	done := 0
	for _, span := range m.domainSpans(line) {
		if span.publicEnd > 0 {
			builder.WriteString(line[done:span.publicEnd])
			parts = append(parts, builder.String())
			builder.Reset()
			done = span.publicEnd
		}
		start := span.start + joined.start(span.name(line))
		builder.WriteString(line[done:start])
		builder.WriteString(m.pseudonym(kindHost, line[start:span.end]))
		done = span.end
	}
	builder.WriteString(line[done:])
	return append(parts, builder.String())
}

func (m *Masker) maskAzureIDs(line string) string {
	line = replaceShape(line, guidPattern, func(id string) string { return m.pseudonym(kindAzureID, id) })
	for _, pattern := range []*regexp.Regexp{azureSegmentPattern, azureIDCluePattern} {
		var spans [][]int
		for _, match := range pattern.FindAllStringSubmatchIndex(shadow(line, "~"), -1) {
			spans = append(spans, match[len(match)-2:])
		}
		line = replaceSpans(line, spans, func(start, end int) (string, bool) {
			value := line[start:end]
			// Skip values that are already pseudonyms.
			if strings.HasPrefix(value, kindAzureID+"_") {
				return "", false
			}
			return m.pseudonym(kindAzureID, value), true
		})
	}
	return line
}

// replaceIPv6 replaces IPv6 addresses in line with the result of replace.
func replaceIPv6(line string, replace func(string) string) string {
	spans := ipv6Candidate.FindAllStringIndex(shadow(line, "~"), -1)
	return replaceSpans(line, spans, func(from, to int) (string, bool) {
		word := line[from:to]
		// Also try from after each ":", in case a key name is attached, as in "IP:2001:db8::5".
		for i := 0; i < len(word); i++ {
			if i > 0 && (word[i-1] != ':' || word[i] == ':' || i > 1 && word[i-2] == ':') {
				continue
			}
			value := strings.TrimRight(word[i:], ".")
			if strings.HasSuffix(value, ":") && !strings.HasSuffix(value, "::") {
				value = value[:len(value)-1]
			}
			if address, err := netip.ParseAddr(value); err == nil && address.Is6() && !address.IsUnspecified() {
				return word[:i] + replace(value) + word[i+len(value):], true
			}
		}
		return "", false
	})
}

func (m *Masker) maskIPs(line string) string {
	line = replaceIPv6(line, func(value string) string { return m.pseudonym(kindIP, value) })
	return replaceShape(line, ipv4Pattern, func(value string) string {
		if _, err := netip.ParseAddr(value); err != nil {
			return value
		}
		return m.pseudonym(kindIP, value)
	})
}
