package license

import (
	"regexp"
	"strings"
)

// Category groups licenses by the obligations they put on software that
// uses them.
type Category int

const (
	CategoryNone Category = iota
	// CategoryWeakCopyleft licenses require changes to the licensed files
	// themselves to be shared (MPL, EPL, CDDL).
	CategoryWeakCopyleft
	// CategoryCopyleft licenses require a combined or derived work to be
	// released under the same license (GPL, LGPL, EUPL).
	CategoryCopyleft
	// CategoryForbidden licenses reach further: network use triggers
	// copyleft (AGPL, SSPL), or commercial use is restricted (non-commercial
	// Creative Commons, source-available licenses).
	CategoryForbidden
)

func (c Category) String() string {
	switch c {
	case CategoryWeakCopyleft:
		return "weak-copyleft"
	case CategoryCopyleft:
		return "copyleft"
	case CategoryForbidden:
		return "forbidden"
	}
	return ""
}

var categoryPrefixes = []struct {
	prefix string
	cat    Category
}{
	{"AGPL-", CategoryForbidden},
	{"SSPL-", CategoryForbidden},
	{"BUSL-", CategoryForbidden},
	{"Elastic-", CategoryForbidden},
	{"Commons-Clause", CategoryForbidden},
	{"CC-BY-NC", CategoryForbidden},
	{"GPL-", CategoryCopyleft},
	{"LGPL-", CategoryCopyleft},
	{"GFDL-", CategoryCopyleft},
	{"EUPL-", CategoryCopyleft},
	{"OSL-", CategoryCopyleft},
	{"CC-BY-SA-", CategoryCopyleft},
	{"CC-BY-ND-", CategoryCopyleft},
	{"Sleepycat", CategoryCopyleft},
	{"QPL-", CategoryCopyleft},
	{"RPL-", CategoryCopyleft},
	{"CPAL-", CategoryCopyleft},
	{"MPL-", CategoryWeakCopyleft},
	{"EPL-", CategoryWeakCopyleft},
	{"CDDL-", CategoryWeakCopyleft},
	{"CPL-", CategoryWeakCopyleft},
	{"MS-RL", CategoryWeakCopyleft},
	{"APSL-", CategoryWeakCopyleft},
	{"IPL-", CategoryWeakCopyleft},
}

// Exceptions that let software use a GPL library without the copyleft
// reaching it.
var linkingExceptions = map[string]Category{
	"Classpath-exception-2.0": CategoryWeakCopyleft,
	"GCC-exception-2.0":       CategoryNone,
	"GCC-exception-3.1":       CategoryNone,
	"Autoconf-exception-3.0":  CategoryNone,
	"Bison-exception-2.2":     CategoryNone,
	"Libtool-exception":       CategoryNone,
	"Font-exception-2.0":      CategoryNone,
	"Linux-syscall-note":      CategoryNone,
}

func leafCategory(l leaf) Category {
	id := Canonical(l.id)
	cat := CategoryNone
	for _, p := range categoryPrefixes {
		if strings.HasPrefix(id, p.prefix) {
			cat = p.cat
			break
		}
	}
	if c, ok := linkingExceptions[l.exception]; ok && c < cat {
		cat = c
	}
	return cat
}

// category is the strictest obligation an expression imposes, taking the
// most permissive choice of each OR.
func (e expr) category() Category {
	switch e.op {
	case "AND":
		c := CategoryNone
		for _, ch := range e.children {
			c = max(c, ch.category())
		}
		return c
	case "OR":
		c := CategoryForbidden
		for _, ch := range e.children {
			c = min(c, ch.category())
		}
		return c
	}
	return leafCategory(e.leaf)
}

// Classify returns the category of a license string: an SPDX identifier or
// expression, or a common free-form name.
func Classify(license string) Category {
	return parse(license).category()
}

var (
	spdxByLower = func() map[string]string {
		m := make(map[string]string, len(spdxIDs))
		for id := range spdxIDs {
			m[strings.ToLower(id)] = id
		}
		return m
	}()
	parenRe     = regexp.MustCompile(`\([^)]*\)`)
	separatorRe = regexp.MustCompile(`[\s_,/-]+`)
	gnuRe       = regexp.MustCompile(`^(a|l)?gpl ?v?(\d(?:\.\d)?)?(\+| ?\+| or later| or any later| or newer)?( only)?$`)
)

// gnuLongNames rewrites the spelled-out GNU license names to their short form.
var gnuLongNames = strings.NewReplacer(
	"gnu affero general public", "agpl",
	"gnu lesser general public", "lgpl",
	"gnu library general public", "lgpl",
	"gnu library or lesser general public", "lgpl",
	"gnu general public", "gpl",
	"affero general public", "agpl",
	"lesser general public", "lgpl",
	"general public", "gpl",
	"agplv", "agpl v",
	"lgplv", "lgpl v",
	"gplv", "gpl v",
)

var freeFormNames = map[string]string{
	"mit": "MIT", "expat": "MIT", "mit x11": "MIT", "x11": "X11", "mit 0": "MIT-0",
	"apache": "Apache-2.0", "apache 2": "Apache-2.0", "apache 2.0": "Apache-2.0", "apache2": "Apache-2.0",
	"asl 2.0": "Apache-2.0", "apache software": "Apache-2.0",
	"apache software 2.0": "Apache-2.0", "apache 1.1": "Apache-1.1",
	"isc":          "ISC",
	"bsd 3 clause": "BSD-3-Clause", "bsd 3": "BSD-3-Clause", "3 clause bsd": "BSD-3-Clause", "new bsd": "BSD-3-Clause",
	"modified bsd": "BSD-3-Clause", "revised bsd": "BSD-3-Clause", "bsd new": "BSD-3-Clause",
	"bsd 2 clause": "BSD-2-Clause", "bsd 2": "BSD-2-Clause", "2 clause bsd": "BSD-2-Clause", "simplified bsd": "BSD-2-Clause",
	"freebsd": "BSD-2-Clause", "bsd simplified": "BSD-2-Clause", "0bsd": "0BSD",
	"mpl 2.0": "MPL-2.0", "mpl2": "MPL-2.0", "mpl 2": "MPL-2.0", "mozilla public 2.0": "MPL-2.0", "mozilla 2.0": "MPL-2.0",
	"mpl 1.1": "MPL-1.1", "mozilla public 1.1": "MPL-1.1",
	"epl 2.0": "EPL-2.0", "eclipse public 2.0": "EPL-2.0", "epl 1.0": "EPL-1.0", "eclipse public 1.0": "EPL-1.0",
	"cddl 1.0": "CDDL-1.0", "cddl": "CDDL-1.0", "common development and distribution 1.0": "CDDL-1.0",
	"cddl 1.1": "CDDL-1.1", "common development and distribution 1.1": "CDDL-1.1",
	"unlicense": "Unlicense", "cc0": "CC0-1.0", "cc0 1.0": "CC0-1.0", "cc0 1.0 universal": "CC0-1.0",
	"creative commons zero":      "CC0-1.0",
	"python software foundation": "PSF-2.0", "psf": "PSF-2.0", "psf 2.0": "PSF-2.0", "psfl": "PSF-2.0",
	"zlib": "Zlib", "zlib libpng": "Zlib", "boost software 1.0": "BSL-1.0", "boost": "BSL-1.0", "bsl 1.0": "BSL-1.0",
	"wtfpl": "WTFPL", "artistic 2.0": "Artistic-2.0", "eupl 1.2": "EUPL-1.2", "eupl 1.1": "EUPL-1.1",
	"sspl": "SSPL-1.0", "sspl 1": "SSPL-1.0", "server side public": "SSPL-1.0", "server side public 1": "SSPL-1.0",
	"busl 1.1": "BUSL-1.1", "business source 1.1": "BUSL-1.1", "elastic 2.0": "Elastic-2.0", "elastic 2": "Elastic-2.0",
	"postgresql": "PostgreSQL", "cc by 4.0": "CC-BY-4.0", "cc by sa 4.0": "CC-BY-SA-4.0", "cc by nc 4.0": "CC-BY-NC-4.0",
	"cc by nc sa 4.0": "CC-BY-NC-SA-4.0", "cc by nd 4.0": "CC-BY-ND-4.0", "upl 1.0": "UPL-1.0", "universal permissive 1.0": "UPL-1.0",
}

// Canonical returns the SPDX identifier for a license written in a common
// non-SPDX form ("Apache License, Version 2.0", "GPLv2+", "License :: OSI
// Approved :: MIT License", Debian's "GPL-2+"), or s unchanged.
func Canonical(s string) string {
	s = strings.TrimSpace(s)
	if spdxIDs[s] {
		return normalize(s)
	}
	if id, ok := spdxByLower[strings.ToLower(s)]; ok {
		return normalize(id)
	}
	k := strings.ToLower(s)
	if i := strings.LastIndex(k, "::"); i >= 0 {
		k = k[i+2:] // a PyPI classifier
	}
	k = parenRe.ReplaceAllString(k, " ")
	k = separatorRe.ReplaceAllString(k, " ")
	var words []string
	for _, w := range strings.Fields(k) {
		switch w {
		case "the", "license", "licence", "licensed", "version", "ver", "osi", "approved", "v":
			continue
		}
		if len(w) > 1 && w[0] == 'v' && w[1] >= '0' && w[1] <= '9' {
			w = w[1:]
		}
		words = append(words, w)
	}
	k = gnuLongNames.Replace(strings.Join(words, " "))
	if id, ok := freeFormNames[k]; ok {
		return id
	}
	if m := gnuRe.FindStringSubmatch(k); m != nil && m[2] != "" {
		ver := m[2]
		if !strings.Contains(ver, ".") {
			ver += ".0"
		}
		id := strings.ToUpper(m[1]) + "GPL-" + ver
		if m[3] != "" {
			return id + "-or-later"
		}
		if spdxIDs[id+"-only"] {
			return id + "-only"
		}
	}
	return s
}

// parse parses a license string as an SPDX expression, accepting the
// lowercase "and"/"or"/"with" that RPM and Debian metadata use, and
// canonicalizing each license in it.
func parse(s string) expr {
	if c := Canonical(s); c != strings.TrimSpace(s) {
		return expr{leaf: leaf{id: c}}
	}
	e := parseExpression(s)
	if e.op == "" && e.leaf.id == s && strings.ContainsAny(s, " ") {
		tokens := strings.Fields(strings.NewReplacer("(", " ( ", ")", " ) ").Replace(s))
		for i, t := range tokens {
			switch strings.ToLower(t) {
			case "and", "or", "with":
				tokens[i] = strings.ToUpper(t)
			}
		}
		if alt := parseExpression(strings.Join(tokens, " ")); alt.op != "" || alt.leaf.exception != "" {
			e = alt
		}
	}
	return e.canonical()
}

func (e expr) canonical() expr {
	if e.op == "" {
		e.leaf.id = Canonical(e.leaf.id)
		return e
	}
	children := make([]expr, len(e.children))
	for i, c := range e.children {
		children[i] = c.canonical()
	}
	e.children = children
	return e
}

// SPDX returns license as a canonical SPDX identifier or expression, and
// whether every license in it is a recognized SPDX identifier.
func SPDX(license string) (string, bool) {
	e := parse(license)
	return e.String(), e.allSPDX()
}

func (e expr) allSPDX() bool {
	if e.op == "" {
		return spdxIDs[e.leaf.id] && (e.leaf.exception == "" || spdxExceptions[e.leaf.exception])
	}
	for _, c := range e.children {
		if !c.allSPDX() {
			return false
		}
	}
	return true
}
