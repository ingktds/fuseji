package fuseji

// Decides where an internal domain name starts when something is joined before it by "_".

import (
	"sort"
	"strings"
)

// nameSet is a set of names that ignores case, grouped by length. Looking up every remainder of a
// long name is fast because only those with the length of a name in the set are compared.
type nameSet map[int]map[string]bool

func (s nameSet) add(name string) {
	name = strings.ToLower(strings.TrimRight(name, "."))
	if name == "" {
		return
	}
	if s[len(name)] == nil {
		s[len(name)] = map[string]bool{}
	}
	s[len(name)][name] = true
}

func (s nameSet) has(name string) bool {
	group := s[len(name)]
	return group != nil && group[strings.ToLower(name)]
}

// hasHost reports whether the set has name, with or without one of the internal domains that start
// at domains in it.
func (s nameSet) hasHost(name string, domains []int) bool {
	if s.has(name) {
		return true
	}
	for _, domain := range domains {
		if s.has(strings.TrimRight(name[:domain], ".")) {
			return true
		}
	}
	return false
}

// domainSpan is the position of an internal domain name in a line.
type domainSpan struct {
	start, end int
	domains    []int // Where each matching internal domain starts, shortest domain first.
	publicEnd  int   // End of the public domain name joined before this name, or 0 if there is none.
}

func (s domainSpan) name(line string) domainName {
	domains := make([]int, len(s.domains))
	for i, domain := range s.domains {
		domains[i] = domain - s.start
	}
	return domainName{line[s.start:s.end], domains}
}

// hostEnd returns where the longest matching internal domain starts. A "_" after it belongs to the
// domain.
func (s domainSpan) hostEnd() int {
	return s.domains[len(s.domains)-1]
}

// skipPublicDomains moves the start past the public domain names joined before the name, unless the
// joined name is in the known-values list.
func (s *domainSpan) skipPublicDomains(line string, listed nameSet) {
	from := s.start
	for i := s.start; i < s.hostEnd(); i++ {
		if line[i] != '_' || !endsWithDomain(line[from:i]) {
			continue
		}
		if name := s.name(line); listed.hasHost(name.text, name.domains) {
			return
		}
		s.publicEnd = i
		for i < s.hostEnd() && (line[i] == '_' || line[i] == '.') {
			i++
		}
		s.start, from = i, i
		i--
	}
}

// endsWithDomain reports whether s ends with two or more labels, the last being two or more letters.
func endsWithDomain(s string) bool {
	i := len(s)
	for i > 0 && isAlphanumeric(s[i-1]) && (s[i-1] < '0' || s[i-1] > '9') {
		i--
	}
	return len(s)-i >= 2 && i >= 2 && s[i-1] == '.' && s[i-2] != '_' && isNameByte(s[i-2])
}

// domainName is an internal domain name, with the positions where the internal domains start in it.
type domainName struct {
	text    string
	domains []int
}

// joinedNames holds what is needed to judge a "_" in the host part of an internal domain name.
type joinedNames struct {
	listed nameSet // Names in the known-values list.
	clued  nameSet // Names found through a clue other than the internal domain.
	own    nameSet // Internal domain names that appear on their own.
}

// newJoinedNames takes the internal domain names that appear in the input.
func newJoinedNames(listed, clued nameSet, appeared []domainName) joinedNames {
	j := joinedNames{listed, clued, nameSet{}}
	// Judge shorter names first: a name that is itself split does not count as appearing on its own.
	sorted := append([]domainName(nil), appeared...)
	sort.SliceStable(sorted, func(a, b int) bool { return len(sorted[a].text) < len(sorted[b].text) })
	for _, name := range sorted {
		if !j.own.has(name.text) && j.start(name) == 0 {
			j.own.add(name.text)
		}
	}
	return j
}

// start returns where the host name starts in name. What comes before it is not part of the name.
func (j joinedNames) start(name domainName) int {
	host := name.text[:name.domains[len(name.domains)-1]]
	if !strings.Contains(host, "_") || j.listed.hasHost(name.text, name.domains) || j.clued.hasHost(name.text, name.domains) {
		return 0
	}
	for i := range len(host) {
		if host[i] != '_' {
			continue
		}
		if remainder := name.text[i+1:]; j.listed.has(remainder) || j.own.has(remainder) {
			return i + 1
		}
	}
	// The form does not show whether the part before "_" belongs to the name, so mask all of it.
	return 0
}
