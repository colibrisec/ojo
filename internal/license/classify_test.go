package license

import (
	"strings"
	"testing"

	"github.com/colibrisec/ojo/internal/model"
)

func TestCanonical(t *testing.T) {
	cases := map[string]string{
		"MIT":                                    "MIT",
		"mit":                                    "MIT",
		"The MIT License (MIT)":                  "MIT",
		"Expat":                                  "MIT",
		"Apache 2.0":                             "Apache-2.0",
		"Apache License, Version 2.0":            "Apache-2.0",
		"License :: OSI Approved :: MIT License": "MIT",
		"License :: OSI Approved :: Apache Software License": "Apache-2.0",
		"BSD 3-Clause License":                               "BSD-3-Clause",
		"new BSD":                                            "BSD-3-Clause",
		"bsd-3-clause":                                       "BSD-3-Clause",
		"GPL-2.0":                                            "GPL-2.0-only",
		"GPL-2.0+":                                           "GPL-2.0-or-later",
		"GPLv2+":                                             "GPL-2.0-or-later",
		"GPL v3":                                             "GPL-3.0-only",
		"GPL-2+":                                             "GPL-2.0-or-later",
		"LGPL-2.1+":                                          "LGPL-2.1-or-later",
		"LGPLv3":                                             "LGPL-3.0-only",
		"GNU General Public License v2 or later (GPLv2+)": "GPL-2.0-or-later",
		"GNU Lesser General Public License v2.1":          "LGPL-2.1-only",
		"GNU Affero General Public License v3":            "AGPL-3.0-only",
		"Mozilla Public License 2.0 (MPL 2.0)":            "MPL-2.0",
		"Eclipse Public License - v 2.0":                  "EPL-2.0",
		"Server Side Public License":                      "SSPL-1.0",
		"Python Software Foundation License":              "PSF-2.0",
		"Some Custom License":                             "Some Custom License",
		"GPL":                                             "GPL",
	}
	for in, want := range cases {
		if got := Canonical(in); got != want {
			t.Errorf("Canonical(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]Category{
		"MIT":                        CategoryNone,
		"Apache-2.0 OR GPL-3.0-only": CategoryNone,
		"MIT AND GPL-3.0-only":       CategoryCopyleft,
		"GPLv2+ and LGPLv2+":         CategoryCopyleft,
		"MIT or GPLv2+":              CategoryNone,
		"LGPL-2.1-or-later":          CategoryCopyleft,
		"MPL-2.0":                    CategoryWeakCopyleft,
		"EPL-2.0 OR GPL-2.0-only WITH Classpath-exception-2.0": CategoryWeakCopyleft,
		"GPL-2.0-only WITH Classpath-exception-2.0":            CategoryWeakCopyleft,
		"GPL-3.0-or-later WITH GCC-exception-3.1":              CategoryNone,
		"AGPL-3.0-or-later":                                    CategoryForbidden,
		"CC-BY-NC-4.0":                                         CategoryForbidden,
		"BUSL-1.1":                                             CategoryForbidden,
		"Some Custom License":                                  CategoryNone,
	}
	for in, want := range cases {
		if got := Classify(in); got != want {
			t.Errorf("Classify(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestPolicyCategoryEntries(t *testing.T) {
	p := Policy{Deny: []string{"forbidden", "copyleft"}}
	issues, _ := p.Check([]model.Package{
		pkg("gpl", "GPLv3"),
		pkg("agpl", "AGPL-3.0-only"),
		pkg("mpl", "MPL-2.0"),
		pkg("mit", "MIT License"),
	})
	got := rules(issues)
	if len(got) != 2 || got["gpl@1.0.0"] != "license-denied" || got["agpl@1.0.0"] != "license-denied" {
		t.Errorf("got %v", got)
	}
}

func TestDefaultPolicy(t *testing.T) {
	issues, _ := Policy{}.Check([]model.Package{
		pkg("gpl", "GPL-2.0+"),
		pkg("agpl", "AGPL-3.0-only"),
		pkg("mpl", "MPL-2.0"),
		pkg("mit", "MIT"),
		pkg("dual", "MIT OR AGPL-3.0-only"),
		pkg("debian", "GPL-2+ AND BSD-3-clause AND (MIT OR GPL-3+) AND GPL-2"),
	})
	sev := map[string]string{}
	for _, i := range issues {
		sev[i.Match] = i.RuleID + " " + i.Severity
	}
	want := map[string]string{
		"gpl@1.0.0":    "license-copyleft HIGH",
		"agpl@1.0.0":   "license-forbidden CRITICAL",
		"mpl@1.0.0":    "license-weak-copyleft MEDIUM",
		"debian@1.0.0": "license-copyleft HIGH",
	}
	if len(sev) != len(want) {
		t.Errorf("got %v, want %v", sev, want)
	}
	for k, v := range want {
		if sev[k] != v {
			t.Errorf("%s: got %q, want %q", k, sev[k], v)
		}
	}
	for _, i := range issues {
		if i.Match == "debian@1.0.0" && !strings.HasPrefix(i.Message, "debian@1.0.0 is licensed GPL-2.0-or-later, GPL-2.0-only, a copyleft") {
			t.Errorf("message should name only the copyleft licenses that apply: %q", i.Message)
		}
		if i.Match == "gpl@1.0.0" && i.Message != "gpl@1.0.0 is licensed GPL-2.0-or-later, a copyleft license: software that includes or links it may have to be released under the same license" {
			t.Errorf("message: %q", i.Message)
		}
	}
}
