package fuseji

// 社内のホスト名（ドメイン名）、AzureのリソースとID、IPアドレスの仮名化。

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

// notNames は、名前ではない値。
var notNames = map[string]bool{"default": true, "localhost": true, "current": true, "latest": true, "null": true, "none": true, "unknown": true}

// genericNames は一般語。手がかりの箇所だけ仮名にし、ほかの箇所には広げない。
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

// names は、見つけたホスト名とAzureのリソース名（値 → 仮名の種類）。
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

// collectNames は、手がかりのある名前を found に集める。
func (m *Masker) collectNames(found names, line string, columns []cell) {
	line = shadow(line, " ")
	// src:fe80::1 の fe80 などを、ホスト名にしない。
	line = replaceIPv6(line, func(string) string { return "<IP>" })
	for _, match := range resourceGroupPath.FindAllStringSubmatch(line, -1) {
		found.add(kindAzureResource, match[1])
	}
	for _, match := range providerPath.FindAllStringSubmatch(line, -1) {
		// 「種類/名前」の繰り返し。
		segments := strings.Split(strings.TrimPrefix(match[1], "/"), "/")
		for i := 1; i < len(segments); i += 2 {
			found.add(kindAzureResource, segments[i])
		}
	}
	for _, match := range azureResourceCluePattern.FindAllStringSubmatch(line, -1) {
		found.add(kindAzureResource, match[1])
	}
	for _, match := range hostCluePattern.FindAllStringSubmatch(line, -1) {
		addHost(found, match[1])
	}
	for _, domain := range m.internalDomains {
		for _, span := range domainSpans(line, domain) {
			fqdn := line[span[0]:span[1]]
			if len(fqdn) > len(domain) {
				found.add(kindHost, fqdn[:strings.IndexByte(fqdn, '.')])
			}
		}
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
			switch column.kind {
			case kindHost:
				addHost(found, value)
			case kindAzureResource:
				found.add(kindAzureResource, value)
			}
		}
	}
}

var (
	cellSeparator = regexp.MustCompile(`[/;|、]`)
	nameToken     = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9_.\-]*`)
)

// cellNames は、"web01 (primary)" のようなセルから名前を取り出す。
// 区切られた部分ごとの先頭の語と、数字を含む語を名前とする。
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

// maskGenericNames は、手がかりの箇所にある一般語の名前を仮名にする。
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

// addHost はドットのない短い名前だけを追加する。ドメイン名は、社内ドメインの指定で判定する。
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

// replacers は、長い名前から順に置き換える規則を作る。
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

// domainSuffix は、ドメイン名の末尾に使われるラベル。これ以外で終わる名前は、ファイル名などとみなす。
var domainSuffix = regexp.MustCompile(`(?i)\.(?:com|net|org|edu|gov|info|biz|io|co|jp|cn|kr|tw|hk|sg|th|vn|id|ph|my|in|au|nz|uk|us|ca|mx|br|ar|cl|de|fr|it|es|pt|nl|be|ch|at|se|no|dk|fi|ie|pl|cz|ro|hu|gr|ru|ua|tr|il|za|dev|app|cloud|ai|xyz|top|online|site|tech|me|tv|cc|local|internal|lan|corp|test|example|invalid|onion)$`)

func (r replacer) apply(line string, m *Masker) string {
	bounds := shadow(line, "~")
	return replaceSpans(line, r.pattern.FindAllStringIndex(line, -1), func(start, end int) (string, bool) {
		// "_" と "-" は区切りとして扱う。
		if start > 0 && isAlphanumeric(bounds[start-1]) || end < len(line) && isAlphanumeric(bounds[end]) {
			return "", false
		}
		// ホスト名は、別のドメイン名の一部なら置き換えない。
		// リソース名は公開サービスのドメイン名の中でも置き換える。
		if r.kind == kindHost && partOfDomain(bounds, start, end) {
			return "", false
		}
		return m.pseudonym(r.kind, line[start:end]), true
	})
}

// partOfDomain は、範囲を含む語がドメイン名かを判定する。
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

// replaceSpans は、spans の範囲のうち replace が true を返したものを置き換える。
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

// domainSpans は、line の中の domain とそのサブドメインの位置を返す。
func domainSpans(line, domain string) [][]int {
	var spans [][]int
	bounds := shadow(line, "~")
	lower := asciiLower(line)
	domain = asciiLower(domain)
	for from := 0; ; {
		i := strings.Index(lower[from:], domain)
		if i < 0 {
			return spans
		}
		start, end := from+i, from+i+len(domain)
		from = end
		if start > 0 && (isAlphanumeric(bounds[start-1]) || bounds[start-1] == '-') {
			continue
		}
		if end < len(line) && (isAlphanumeric(bounds[end]) || bounds[end] == '-' || bounds[end] == '.' && end+1 < len(line) && isNameByte(bounds[end+1])) {
			continue
		}
		for start > 0 && (isNameByte(bounds[start-1]) || bounds[start-1] == '.') {
			start--
		}
		for bounds[start] == '.' {
			start++
		}
		spans = append(spans, []int{start, end})
	}
}

// asciiLower はバイト位置を変えずに英字を小文字にする。
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func (m *Masker) maskInternalDomains(line string) string {
	for _, domain := range m.internalDomains {
		line = replaceSpans(line, domainSpans(line, domain), func(start, end int) (string, bool) {
			return m.pseudonym(kindHost, line[start:end]), true
		})
	}
	return line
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
			// 置き換え済みの仮名は除く。
			if strings.HasPrefix(value, kindAzureID+"_") {
				return "", false
			}
			return m.pseudonym(kindAzureID, value), true
		})
	}
	return line
}

// replaceIPv6 は line の中のIPv6アドレスを replace の結果に置き換える。
func replaceIPv6(line string, replace func(string) string) string {
	spans := ipv6Candidate.FindAllStringIndex(shadow(line, "~"), -1)
	return replaceSpans(line, spans, func(from, to int) (string, bool) {
		word := line[from:to]
		// "IP:2001:db8::5" のように項目名が続く場合に備え、":" の後ろからも調べる。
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
