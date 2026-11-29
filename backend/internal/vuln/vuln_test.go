package vuln

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestPURLEcosystem(t *testing.T) {
	cases := []struct {
		purl, eco, pkg, version string
		ok                      bool
	}{
		{"pkg:npm/%40remix-run/router@1.21.0", "npm", "@remix-run/router", "1.21.0", true},
		{"pkg:npm/lodash@4.17.20", "npm", "lodash", "4.17.20", true},
		{"pkg:composer/symfony/http-kernel@v6.4.3", "Packagist", "symfony/http-kernel", "v6.4.3", true},
		{"pkg:golang/github.com/coreos/go-oidc/v3@v3.21.0", "Go", "github.com/coreos/go-oidc/v3", "v3.21.0", true},
		{"pkg:golang/stdlib@go1.26.0", "Go", "stdlib", "1.26.0", true},
		{"pkg:pypi/Django_REST.framework@3.14.0", "PyPI", "django-rest-framework", "3.14.0", true},
		{"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar", "Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", true},
		{"pkg:github/actions/checkout@v4", "GitHub Actions", "actions/checkout", "v4", true},
		{"pkg:deb/debian/libc6@2.36-9%2Bdeb12u4?arch=amd64&upstream=glibc&distro=debian-12", "Debian:12", "glibc", "2.36-9+deb12u4", true},
		{"pkg:deb/debian/bash@5.1-2%2Bdeb11u1?arch=amd64&distro=debian-11.7", "Debian:11", "bash", "5.1-2+deb11u1", true},
		{"pkg:deb/debian/cpio?arch=source&distro=bookworm", "Debian:12", "cpio", "", true},
		{"pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10?distro=ubuntu-22.04", "Ubuntu:22.04:LTS", "openssl", "3.0.2-0ubuntu1.10", true},
		{"pkg:apk/alpine/libssl3@3.1.4-r0?arch=x86_64&upstream=openssl&distro=alpine-3.18.4", "Alpine:v3.18", "openssl", "3.1.4-r0", true},
		{"pkg:rpm/redhat/openssl@3.0.7", "", "", "", false},
		{"pkg:generic/foo@1", "", "", "", false},
	}
	for _, c := range cases {
		p, ok := ParsePURL(c.purl)
		if !ok {
			t.Errorf("ParsePURL(%q) failed", c.purl)
			continue
		}
		eco, pkg, version, ok := p.Ecosystem()
		if eco != c.eco || pkg != c.pkg || version != c.version || ok != c.ok {
			t.Errorf("%s: got (%q, %q, %q, %v), want (%q, %q, %q, %v)", c.purl, eco, pkg, version, ok, c.eco, c.pkg, c.version, c.ok)
		}
	}
	for _, bad := range []string{"", "npm/lodash", "pkg:npm", "pkg:/x"} {
		if _, ok := ParsePURL(bad); ok {
			t.Errorf("ParsePURL(%q) succeeded", bad)
		}
	}
}

func affected(eco string, events []OSVEvent, versions ...string) AffectedPackage {
	return AffectedPackage{Ecosystem: eco, Ranges: []OSVRange{{Type: "ECOSYSTEM", Events: events}}, Versions: versions}
}

func TestAffectedCheck(t *testing.T) {
	simple := affected("npm", []OSVEvent{{Introduced: "0"}, {Fixed: "4.17.21"}})
	multi := affected("Maven", []OSVEvent{{Introduced: "2.0"}, {Fixed: "2.15.0"}, {Introduced: "2.16.0"}, {Fixed: "2.17.1"}})
	last := affected("PyPI", []OSVEvent{{Introduced: "1.0"}, {LastAffected: "1.4.2"}})
	all := affected("npm", []OSVEvent{{Introduced: "0"}})
	listed := AffectedPackage{Ecosystem: "Debian:12", Versions: []string{"1.2.5-7.2"}}
	cases := []struct {
		name    string
		ap      AffectedPackage
		version string
		want    bool
		fixed   string
	}{
		{"below fix", simple, "4.17.20", true, "4.17.21"},
		{"at fix", simple, "4.17.21", false, ""},
		{"above fix", simple, "5.0.0", false, ""},
		{"first interval", multi, "2.14.1", true, "2.15.0"},
		{"gap", multi, "2.15.5", false, ""},
		{"second interval", multi, "2.16.0", true, "2.17.1"},
		{"before introduced", multi, "1.9", false, ""},
		{"last affected", last, "1.4.2", true, ""},
		{"after last affected", last, "1.4.3", false, ""},
		{"all versions", all, "9.9.9", true, ""},
		{"all versions, unknown version", all, "", true, ""},
		{"unknown version", simple, "", false, ""},
		{"listed version", listed, "1.2.5-7.2", true, ""},
		{"other version", listed, "1.2.5-7.3", false, ""},
	}
	for _, c := range cases {
		m := c.ap.Check(c.version)
		fixed := ""
		if len(m.Fixed) > 0 {
			fixed = m.Fixed[0]
		}
		if m.Affected != c.want || fixed != c.fixed {
			t.Errorf("%s: got (%v, %q), want (%v, %q)", c.name, m.Affected, fixed, c.want, c.fixed)
		}
	}

	// Unordered events still evaluate correctly.
	shuffled := affected("npm", []OSVEvent{{Fixed: "1.5.0"}, {Introduced: "1.2.0"}})
	if !shuffled.Check("1.3.0").Affected || shuffled.Check("1.1.0").Affected {
		t.Error("unordered events")
	}
	// SEMVER ranges use semver even in other ecosystems.
	sem := AffectedPackage{Ecosystem: "PyPI", Ranges: []OSVRange{{Type: "SEMVER", Events: []OSVEvent{{Introduced: "0"}, {Fixed: "1.0.0-rc.2"}}}}}
	if !sem.Check("1.0.0-rc.1").Affected {
		t.Error("semver range")
	}
}

func TestConvertOSV(t *testing.T) {
	raw := `{"id":"GHSA-29mw-wpgm-hmr9","modified":"2024-01-01T00:00:00Z","aliases":["CVE-2020-28500"],
		"summary":"ReDoS in lodash","details":"details","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}],
		"affected":[{"package":{"ecosystem":"npm","name":"Lodash"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]},
		            {"package":{"ecosystem":"PyPI","name":"other"},"versions":["1"]}],
		"database_specific":{"severity":"MODERATE","cwe_ids":["CWE-400"]}}`
	var r OSVRecord
	if err := json.Unmarshal([]byte(raw), &r); err != nil {
		t.Fatal(err)
	}
	a := ConvertOSV(&r, "npm")
	if a.VulnID != "CVE-2020-28500" || a.Severity != "medium" || a.CVSSScore == nil || *a.CVSSScore != 5.3 {
		t.Fatalf("got %+v", a)
	}
	if len(a.Affected) != 1 || a.Affected[0].Package != "lodash" || !slices.Equal(a.CWEs, []string{"CWE-400"}) {
		t.Fatalf("affected %+v", a.Affected)
	}

	debian := `{"id":"DEBIAN-CVE-2023-1","modified":"2024-01-01T00:00:00Z","upstream":["CVE-2023-1"],
		"affected":[{"package":{"ecosystem":"Debian:9","name":"curl"},"versions":["1"]},
		            {"package":{"ecosystem":"Debian:12","name":"curl"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"7.88.1-10+deb12u5"}]}]}]}`
	r = OSVRecord{}
	json.Unmarshal([]byte(debian), &r)
	a = ConvertOSV(&r, "Debian")
	if a.VulnID != "CVE-2023-1" || len(a.Affected) != 1 || a.Affected[0].Ecosystem != "Debian:12" || a.Severity != "" {
		t.Fatalf("debian %+v", a)
	}

	mal := OSVRecord{ID: "MAL-2024-1", Details: strings.Repeat("x", 5000)}
	a = ConvertOSV(&mal, "npm")
	if !a.Malicious || a.Severity != "critical" || len(a.Details) > maxMalDetails+3 {
		t.Fatalf("malicious %+v", a.Severity)
	}
	if !SkipRecord("DTSA-1-1") || SkipRecord("DSA-1003-1") || SkipRecord("DEBIAN-CVE-2005-2240") {
		t.Error("SkipRecord")
	}
	// DSA/DLA records only count for Debian releases the per-CVE records do not cover.
	dla := `{"id":"DLA-3000-1","modified":"2024-01-01T00:00:00Z","upstream":["CVE-2023-2"],
		"affected":[{"package":{"ecosystem":"Debian:11","name":"curl"},"versions":["1"]},{"package":{"ecosystem":"Debian:12","name":"curl"},"versions":["1"]}]}`
	r = OSVRecord{}
	json.Unmarshal([]byte(dla), &r)
	if a = ConvertOSV(&r, "Debian"); len(a.Affected) != 1 || a.Affected[0].Ecosystem != "Debian:11" || a.VulnID != "CVE-2023-2" {
		t.Fatalf("DLA %+v", a)
	}
	if CanonicalID("GHSA-x", []string{"CVE-1", "CVE-2"}) != "GHSA-x" || CanonicalID("PYSEC-1", []string{"GHSA-y"}) != "PYSEC-1" {
		t.Error("CanonicalID")
	}
}

func TestCVSS3(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L": 5.3,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 2.0,
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:C/C:N/I:N/A:N": 0,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9,
	}
	for v, want := range cases {
		got, ok := CVSS3Score(v)
		if !ok || got != want {
			t.Errorf("%s = %v (%v), want %v", v, got, ok, want)
		}
	}
	for _, bad := range []string{"CVSS:4.0/AV:N", "CVSS:3.1/AV:X/AC:L", "AV:N/AC:L/Au:N/C:P/I:P/A:P"} {
		if _, ok := CVSS3Score(bad); ok {
			t.Errorf("%s accepted", bad)
		}
	}
	if SeverityFromScore(9.8) != "critical" || SeverityFromScore(7) != "high" || SeverityFromScore(4) != "medium" || SeverityFromScore(0.1) != "low" {
		t.Error("SeverityFromScore")
	}
}

func TestNormalizeLicense(t *testing.T) {
	cases := map[string]string{
		"MIT":                         "MIT",
		"mit":                         "MIT",
		"MIT License":                 "MIT",
		"Apache License, Version 2.0": "Apache-2.0",
		"Apache 2.0":                  "Apache-2.0",
		"http://www.apache.org/licenses/LICENSE-2.0.txt": "Apache-2.0",
		"https://opensource.org/licenses/MIT":            "MIT",
		"https://spdx.org/licenses/BSD-3-Clause.html":    "BSD-3-Clause",
		"GPL-2.0":                 "GPL-2.0-only",
		"GPL-2.0+":                "GPL-2.0-or-later",
		"LGPLv3":                  "LGPL-3.0-only",
		"BSD Zero Clause License": "0BSD",
		"NOASSERTION":             "",
		"":                        "",
		"sha256:3e67668ed552fe3a0684e77282325d07fa8847f2575ea1e1906000de571b5c1e": "",
		"UNLICENSED":          "LicenseRef-proprietary",
		"public-domain":       "LicenseRef-public-domain",
		"Some Custom License": "LicenseRef-Some-Custom-License",
	}
	for in, want := range cases {
		if got := NormalizeLicense(in); got != want {
			t.Errorf("NormalizeLicense(%q) = %q, want %q", in, got, want)
		}
	}
	for id, cat := range map[string]string{
		"MIT": CatPermissive, "Apache-2.0": CatPermissive, "LGPL-2.1-only": CatWeakCopyleft, "MPL-2.0": CatWeakCopyleft,
		"GPL-3.0-or-later": CatCopyleft, "AGPL-3.0-only": CatNetworkCopyleft, "SSPL-1.0": CatRestricted, "BUSL-1.1": CatRestricted,
		"CC0-1.0": CatPublicDomain, "LicenseRef-proprietary": CatProprietary, "LicenseRef-foo": CatUnknown, "OFL-1.1": CatPermissive,
	} {
		if got := LookupLicense(id).Category; got != cat {
			t.Errorf("category of %s = %s, want %s", id, got, cat)
		}
	}
}

func TestLicenseExpressions(t *testing.T) {
	cases := map[string]string{
		"MIT OR Apache-2.0":                             "MIT OR Apache-2.0",
		"(mit OR apache-2.0) AND BSD-3-Clause":          "(MIT OR Apache-2.0) AND BSD-3-Clause",
		"GPL-2.0-or-later WITH Classpath-exception-2.0": "GPL-2.0-or-later",
		"Apache License 2.0":                            "Apache-2.0",
		"MIT AND (":                                     "LicenseRef-MIT-AND",
	}
	for in, want := range cases {
		if got := ParseLicenseExpr(in).String(); got != want {
			t.Errorf("ParseLicenseExpr(%q) = %q, want %q", in, got, want)
		}
	}
	if got := CombineLicenses([]string{"Apache-2.0", "LGPL-2.1-only", "Apache-2.0"}); got != "Apache-2.0 AND LGPL-2.1-only" {
		t.Errorf("CombineLicenses = %q", got)
	}
	if got := CombineLicenses([]string{"NOASSERTION"}); got != "" {
		t.Errorf("CombineLicenses(NOASSERTION) = %q", got)
	}

	p := LicensePolicy{"category:copyleft": ActionDeny, "LGPL-2.1-only": ActionWarn, "unknown": ActionWarn}
	eval := []struct {
		expr, action string
		lic          []string
	}{
		{"MIT", ActionAllow, nil},
		{"GPL-3.0-only", ActionDeny, []string{"GPL-3.0-only"}},
		{"GPL-3.0-only OR MIT", ActionAllow, nil},
		{"GPL-3.0-only AND MIT", ActionDeny, []string{"GPL-3.0-only"}},
		{"Apache-2.0 AND LGPL-2.1-only", ActionWarn, []string{"LGPL-2.1-only"}},
		{"lgpl-2.1-only", ActionWarn, []string{"LGPL-2.1-only"}},
		{"", ActionWarn, nil},
		{"LicenseRef-Some-Custom", ActionWarn, []string{"LicenseRef-Some-Custom"}},
	}
	for _, c := range eval {
		a, lic := p.Evaluate(c.expr)
		if a != c.action || !slices.Equal(lic, c.lic) {
			t.Errorf("Evaluate(%q) = %s %v, want %s %v", c.expr, a, lic, c.action, c.lic)
		}
	}
	if a, _ := (LicensePolicy{}).Evaluate(""); a != ActionAllow {
		t.Error("empty policy must allow unknown licenses")
	}
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseSBOMFixtures(t *testing.T) {
	for _, name := range []string{"syft.cdx.json", "syft.cdx.xml", "syft.spdx.json"} {
		t.Run(name, func(t *testing.T) {
			s, err := ParseSBOM(readFixture(t, name))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(s.Tool, "syft") {
				t.Errorf("tool %q", s.Tool)
			}
			byPURL := map[string]Component{}
			for _, c := range s.Components {
				if c.Type == "file" {
					t.Errorf("file component %s", c.Name)
				}
				byPURL[c.PURL] = c
			}
			if len(s.Components) < 20 {
				t.Fatalf("only %d components", len(s.Components))
			}
			c, ok := byPURL["pkg:npm/%40remix-run/router@1.21.0"]
			if !ok || c.Ecosystem != "npm" || c.Package != "@remix-run/router" || c.Version != "1.21.0" || c.Licenses != "MIT" {
				t.Errorf("router component %+v", c)
			}
			if c, ok := byPURL["pkg:golang/github.com/jackc/pgx/v5@v5.11.0"]; !ok || c.Ecosystem != "Go" {
				t.Errorf("pgx component %+v", c)
			}
		})
	}
}

func TestParseSBOMGraph(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6",
		"metadata":{"tools":{"components":[{"name":"cdxgen","version":"11"}]},"component":{"bom-ref":"app","name":"shop","version":"2.1"}},
		"components":[
			{"bom-ref":"a","name":"express","version":"4.17.1","purl":"pkg:npm/express@4.17.1","licenses":[{"expression":"MIT"}]},
			{"bom-ref":"b","name":"qs","version":"6.7.0","purl":"pkg:npm/qs@6.7.0","licenses":[{"license":{"name":"BSD-3-Clause"}}]},
			{"bom-ref":"b2","name":"qs","version":"6.7.0","purl":"pkg:npm/qs@6.7.0"},
			{"bom-ref":"c","type":"file","name":"/etc/passwd"},
			{"bom-ref":"d","name":"internal","version":"1","components":[{"bom-ref":"e","name":"nested","version":"2","purl":"pkg:composer/acme/nested@2"}]}],
		"dependencies":[{"ref":"app","dependsOn":["a","d"]},{"ref":"a","dependsOn":["b","b2"]},{"ref":"d","dependsOn":["e"]}]}`
	s, err := ParseSBOM([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if s.Format != "CycloneDX 1.6" || s.Tool != "cdxgen 11" || s.Subject != "shop 2.1" || !s.HasGraph {
		t.Fatalf("meta %+v", s)
	}
	names := []string{}
	for _, c := range s.Components {
		names = append(names, c.Name)
	}
	if !slices.Equal(names, []string{"express", "qs", "internal", "nested"}) {
		t.Fatalf("components %v", names)
	}
	express, qs := s.Components[0], s.Components[1]
	if !express.Direct || qs.Direct || !slices.Equal(express.Children, []int{1}) || qs.Licenses != "BSD-3-Clause" {
		t.Fatalf("graph %+v %+v", express, qs)
	}
	if s.Components[3].Ecosystem != "Packagist" || !slices.Equal(s.Components[2].Children, []int{3}) {
		t.Fatalf("nested %+v", s.Components[2:])
	}

	for _, bad := range []string{"", "{}", "not json", `{"bomFormat":"Other"}`, "<html/>", "SPDXVersion: SPDX-2.3"} {
		if _, err := ParseSBOM([]byte(bad)); err == nil {
			t.Errorf("ParseSBOM(%q) succeeded", bad)
		}
	}
}

func TestParseSPDXRelationships(t *testing.T) {
	doc := `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","creationInfo":{"creators":["Tool: trivy-0.50"]},
		"packages":[
			{"SPDXID":"SPDXRef-app","name":"app","versionInfo":"1.0"},
			{"SPDXID":"SPDXRef-a","name":"requests","versionInfo":"2.31.0","licenseConcluded":"NOASSERTION","licenseDeclared":"Apache-2.0",
			 "externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:pypi/requests@2.31.0"}]},
			{"SPDXID":"SPDXRef-b","name":"urllib3","versionInfo":"1.26.0","licenseConcluded":"MIT",
			 "externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/urllib3@1.26.0"}]}],
		"relationships":[
			{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-app"},
			{"spdxElementId":"SPDXRef-app","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-a"},
			{"spdxElementId":"SPDXRef-b","relationshipType":"DEPENDENCY_OF","relatedSpdxElement":"SPDXRef-a"}]}`
	s, err := ParseSBOM([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if s.Format != "SPDX 2.3" || s.Subject != "app 1.0" || s.Tool != "trivy-0.50" || len(s.Components) != 2 {
		t.Fatalf("%+v", s)
	}
	a, b := s.Components[0], s.Components[1]
	if !a.Direct || b.Direct || !slices.Equal(a.Children, []int{1}) || a.Licenses != "Apache-2.0" || a.Ecosystem != "PyPI" {
		t.Fatalf("%+v %+v", a, b)
	}
}
