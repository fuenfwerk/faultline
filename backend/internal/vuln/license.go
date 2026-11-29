package vuln

import (
	"regexp"
	"strings"
	"sync"
)

// License categories, from least to most restrictive for distribution.
const (
	CatPublicDomain    = "public-domain"
	CatPermissive      = "permissive"
	CatWeakCopyleft    = "weak-copyleft"
	CatCopyleft        = "copyleft"
	CatNetworkCopyleft = "network-copyleft"
	CatRestricted      = "restricted" // source-available / non-commercial
	CatProprietary     = "proprietary"
	CatOther           = "other" // a valid SPDX license we do not classify
	CatUnknown         = "unknown"
)

// LicenseCategories lists the categories in display order.
var LicenseCategories = []struct{ ID, Label, Description string }{
	{CatPublicDomain, "Public domain", "No conditions (CC0, Unlicense, WTFPL)."},
	{CatPermissive, "Permissive", "Attribution only (MIT, BSD, Apache-2.0, ISC)."},
	{CatWeakCopyleft, "Weak copyleft", "Changes to the library itself must be shared (LGPL, MPL, EPL)."},
	{CatCopyleft, "Copyleft", "Distributed derivative works must use the same license (GPL)."},
	{CatNetworkCopyleft, "Network copyleft", "Copyleft that also applies to software offered over a network (AGPL)."},
	{CatRestricted, "Source available", "Usage restrictions, e.g. non-commercial or no competing services (BUSL, Elastic, SSPL, CC-BY-NC)."},
	{CatProprietary, "Proprietary", "Commercial or unlicensed packages."},
	{CatOther, "Other", "Other SPDX licenses."},
	{CatUnknown, "Unknown", "No or unrecognized license information."},
}

type LicenseInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Category   string `json:"category"`
	OSI        bool   `json:"osi"`
	Deprecated bool   `json:"deprecated"`
}

var (
	spdxOnce   sync.Once
	spdxByLow  map[string]LicenseInfo // lowercased id -> info
	spdxByName map[string]string      // normalized name -> id
)

func loadSPDX() {
	spdxByLow = map[string]LicenseInfo{}
	spdxByName = map[string]string{}
	for _, line := range strings.Split(spdxList, "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 3 {
			continue
		}
		li := LicenseInfo{ID: f[0], Name: f[1], OSI: strings.Contains(f[2], "o"), Deprecated: strings.Contains(f[2], "d")}
		li.Category = categorize(li.ID)
		spdxByLow[strings.ToLower(li.ID)] = li
		spdxByName[nameKey(li.Name)] = li.ID
	}
	for alias, id := range licenseAliases {
		spdxByName[nameKey(alias)] = id
	}
}

// LookupLicense returns details of an SPDX id or LicenseRef.
func LookupLicense(id string) LicenseInfo {
	spdxOnce.Do(loadSPDX)
	if li, ok := spdxByLow[strings.ToLower(id)]; ok {
		return li
	}
	if ref, ok := strings.CutPrefix(id, "LicenseRef-"); ok {
		cat := CatUnknown
		switch strings.ToLower(ref) {
		case "proprietary", "commercial", "unlicensed":
			cat = CatProprietary
		case "public-domain":
			cat = CatPublicDomain
		}
		return LicenseInfo{ID: id, Name: ref, Category: cat}
	}
	return LicenseInfo{ID: id, Name: id, Category: CatUnknown}
}

var nonAlnum = regexp.MustCompile(`[^a-z0-9.+]+`)

func nameKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "the ")
	return nonAlnum.ReplaceAllString(s, "")
}

// licenseAliases maps common non-SPDX spellings to SPDX ids.
var licenseAliases = map[string]string{
	"MIT License": "MIT", "MIT/X11": "MIT", "Expat": "MIT", "MIT-style": "MIT",
	"Apache 2.0": "Apache-2.0", "Apache 2": "Apache-2.0", "Apache-2": "Apache-2.0", "Apache License 2.0": "Apache-2.0",
	"Apache License, Version 2.0": "Apache-2.0", "Apache Software License": "Apache-2.0", "ASL 2.0": "Apache-2.0", "Apache": "Apache-2.0",
	"BSD": "BSD-3-Clause", "BSD License": "BSD-3-Clause", "New BSD": "BSD-3-Clause", "BSD-3": "BSD-3-Clause", "Modified BSD": "BSD-3-Clause",
	"Simplified BSD": "BSD-2-Clause", "BSD-2": "BSD-2-Clause", "FreeBSD": "BSD-2-Clause",
	"ISC License": "ISC", "Zlib/libpng": "Zlib",
	"GPLv2": "GPL-2.0-only", "GPL v2": "GPL-2.0-only", "GPL-2": "GPL-2.0-only", "GPLv2+": "GPL-2.0-or-later",
	"GPLv3": "GPL-3.0-only", "GPL v3": "GPL-3.0-only", "GPL-3": "GPL-3.0-only", "GPLv3+": "GPL-3.0-or-later", "GPL": "GPL-2.0-or-later",
	"GNU General Public License v2.0": "GPL-2.0-only", "GNU General Public License v3.0": "GPL-3.0-only",
	"LGPLv2.1": "LGPL-2.1-only", "LGPL-2.1": "LGPL-2.1-only", "LGPLv2.1+": "LGPL-2.1-or-later", "LGPLv3": "LGPL-3.0-only", "LGPL-3": "LGPL-3.0-only",
	"LGPLv3+": "LGPL-3.0-or-later", "LGPL": "LGPL-2.1-or-later", "GNU Lesser General Public License": "LGPL-2.1-or-later",
	"AGPLv3": "AGPL-3.0-only", "AGPL-3": "AGPL-3.0-only", "AGPL": "AGPL-3.0-only",
	"MPL 2.0": "MPL-2.0", "MPL-2": "MPL-2.0", "Mozilla Public License 2.0": "MPL-2.0",
	"EPL 1.0": "EPL-1.0", "EPL 2.0": "EPL-2.0", "Eclipse Public License - v 1.0": "EPL-1.0", "Eclipse Public License - v 2.0": "EPL-2.0",
	"Eclipse Distribution License - v 1.0": "BSD-3-Clause", "EDL 1.0": "BSD-3-Clause",
	"CDDL": "CDDL-1.0", "CDDL+GPL": "CDDL-1.1", "CC0": "CC0-1.0", "Public Domain": "LicenseRef-public-domain", "Unlicense": "Unlicense",
	"PSF": "PSF-2.0", "Python Software Foundation License": "PSF-2.0", "PSFL": "PSF-2.0",
	"Artistic": "Artistic-2.0", "Ruby": "Ruby", "BSL": "BSL-1.0", "Boost": "BSL-1.0", "OFL": "OFL-1.1", "SIL OFL 1.1": "OFL-1.1",
	"UNLICENSED": "LicenseRef-proprietary", "Proprietary": "LicenseRef-proprietary", "Commercial": "LicenseRef-proprietary",
	"Elastic License 2.0": "Elastic-2.0", "Business Source License 1.1": "BUSL-1.1", "Server Side Public License": "SSPL-1.0",
}

var deprecatedGNU = regexp.MustCompile(`^(A?GPL|LGPL|GFDL)-(\d\.\d)(\+?)$`)

var licenseURLs = []struct {
	re *regexp.Regexp
	id string
}{
	{regexp.MustCompile(`apache\.org/licenses/license-2\.0`), "Apache-2.0"},
	{regexp.MustCompile(`gnu\.org/licenses/(old-licenses/)?gpl-2\.0`), "GPL-2.0-only"},
	{regexp.MustCompile(`gnu\.org/licenses/gpl(-3\.0)?(\.|/|$)`), "GPL-3.0-only"},
	{regexp.MustCompile(`gnu\.org/licenses/(old-licenses/)?lgpl-2\.1`), "LGPL-2.1-only"},
	{regexp.MustCompile(`gnu\.org/licenses/lgpl(-3\.0)?(\.|/|$)`), "LGPL-3.0-only"},
	{regexp.MustCompile(`gnu\.org/licenses/agpl`), "AGPL-3.0-only"},
	{regexp.MustCompile(`mozilla\.org/(en-us/)?mpl/2\.0`), "MPL-2.0"},
	{regexp.MustCompile(`eclipse\.org/legal/epl-v20`), "EPL-2.0"},
	{regexp.MustCompile(`eclipse\.org/legal/epl-v10`), "EPL-1.0"},
	{regexp.MustCompile(`opensource\.org/licenses/mit`), "MIT"},
	{regexp.MustCompile(`opensource\.org/licenses/bsd-3`), "BSD-3-Clause"},
	{regexp.MustCompile(`opensource\.org/licenses/bsd-2`), "BSD-2-Clause"},
	{regexp.MustCompile(`opensource\.org/licenses/isc`), "ISC"},
	{regexp.MustCompile(`spdx\.org/licenses/([a-z0-9.+-]+?)(\.html|\.json)?$`), ""},
}

var refSanitize = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

// NormalizeLicense maps a license id, name or URL to an SPDX id or a
// LicenseRef-… for unknown names. It returns "" for no information.
func NormalizeLicense(s string) string {
	spdxOnce.Do(loadSPDX)
	s = strings.TrimSpace(s)
	switch strings.ToUpper(s) {
	case "", "NOASSERTION", "NONE", "UNKNOWN", "SEE LICENSE IN LICENSE", "OTHER":
		return ""
	}
	if strings.HasPrefix(s, "sha256:") || strings.HasPrefix(strings.ToLower(s), "see license in") {
		return "" // syft reports unidentified license files by hash
	}
	if strings.HasPrefix(s, "LicenseRef-") {
		return s
	}
	if m := deprecatedGNU.FindStringSubmatch(s); m != nil {
		if m[3] == "+" {
			return m[1] + "-" + m[2] + "-or-later"
		}
		return m[1] + "-" + m[2] + "-only"
	}
	if li, ok := spdxByLow[strings.ToLower(s)]; ok {
		return li.ID
	}
	if strings.Contains(s, "://") {
		low := strings.ToLower(s)
		for _, u := range licenseURLs {
			if m := u.re.FindStringSubmatch(low); m != nil {
				if u.id != "" {
					return u.id
				}
				if li, ok := spdxByLow[m[1]]; ok {
					return li.ID
				}
			}
		}
	}
	if id, ok := spdxByName[nameKey(s)]; ok {
		return id
	}
	if id, ok := spdxByName[nameKey(strings.TrimSuffix(strings.TrimSuffix(s, " license"), " License"))]; ok {
		return id
	}
	ref := strings.Trim(refSanitize.ReplaceAllString(s, "-"), "-")
	if ref == "" || len(ref) > 64 {
		return ""
	}
	return "LicenseRef-" + ref
}

func categorize(id string) string {
	u := strings.ToUpper(id)
	switch {
	case strings.HasPrefix(u, "AGPL") || u == "RPL-1.5":
		return CatNetworkCopyleft
	case u == "SSPL-1.0" || u == "BUSL-1.1" || u == "ELASTIC-2.0" || strings.HasPrefix(u, "CC-BY-NC") || strings.HasPrefix(u, "POLYFORM") ||
		u == "COMMONS-CLAUSE" || u == "CONFLUENCE-COMMUNITY":
		return CatRestricted
	case strings.HasPrefix(u, "LGPL") || strings.HasPrefix(u, "MPL") || strings.HasPrefix(u, "EPL") || strings.HasPrefix(u, "CDDL") ||
		strings.HasPrefix(u, "CPL") || u == "MS-RL" || strings.HasPrefix(u, "CECILL-C"):
		return CatWeakCopyleft
	case strings.HasPrefix(u, "GPL") || strings.HasPrefix(u, "EUPL") || strings.HasPrefix(u, "OSL") || strings.HasPrefix(u, "CC-BY-SA") ||
		strings.HasPrefix(u, "CECILL") || u == "SLEEPYCAT" || strings.HasPrefix(u, "GFDL"):
		return CatCopyleft
	case u == "CC0-1.0" || u == "UNLICENSE" || u == "WTFPL" || u == "0BSD" || u == "PDDL-1.0" || u == "CC-PDDC":
		return CatPublicDomain
	case strings.HasPrefix(u, "MIT") || strings.HasPrefix(u, "BSD") || strings.HasPrefix(u, "APACHE") || u == "ISC" || u == "ZLIB" ||
		strings.HasPrefix(u, "BSL") || u == "PYTHON-2.0" || strings.HasPrefix(u, "PSF") || u == "X11" || strings.HasPrefix(u, "UNICODE") ||
		strings.HasPrefix(u, "BLUEOAK") || strings.HasPrefix(u, "ARTISTIC") || u == "POSTGRESQL" || u == "OPENSSL" || u == "CURL" ||
		u == "NCSA" || strings.HasPrefix(u, "W3C") || u == "RUBY" || strings.HasPrefix(u, "PHP") || strings.HasPrefix(u, "AFL") ||
		strings.HasPrefix(u, "OFL") || strings.HasPrefix(u, "CC-BY-") || u == "ZPL-2.1" || u == "MS-PL" || u == "UPL-1.0" ||
		u == "HPND" || u == "LIBPNG" || u == "IJG" || u == "BEERWARE" || u == "VIM" || u == "PSF-2.0" || u == "ECL-2.0":
		return CatPermissive
	}
	return CatOther
}

// ---------- expressions ----------

// LicenseExpr is a parsed SPDX license expression.
type LicenseExpr struct {
	Op      string // "", "AND", "OR"
	License string // leaf: SPDX id or LicenseRef
	Args    []*LicenseExpr
}

func tokenizeLicense(s string) []string {
	var toks []string
	cur := strings.Builder{}
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch r {
		case '(', ')':
			flush()
			toks = append(toks, string(r))
		case ' ', '\t', '\n':
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

// ParseLicenseExpr parses an SPDX expression; identifiers are normalized.
// Unparseable input is treated as a single license name.
func ParseLicenseExpr(s string) *LicenseExpr {
	toks := tokenizeLicense(s)
	if len(toks) == 0 {
		return nil
	}
	if len(toks) == 1 && NormalizeLicense(toks[0]) == "" {
		return nil // NOASSERTION, NONE, …
	}
	p := &licParser{toks: toks}
	e := p.parseOr()
	if e == nil || p.pos != len(toks) {
		if id := NormalizeLicense(s); id != "" {
			return &LicenseExpr{License: id}
		}
		return nil
	}
	return e
}

type licParser struct {
	toks []string
	pos  int
}

func (p *licParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *licParser) parseOr() *LicenseExpr {
	left := p.parseAnd()
	for left != nil && strings.EqualFold(p.peek(), "OR") {
		p.pos++
		right := p.parseAnd()
		if right == nil {
			return nil
		}
		left = join("OR", left, right)
	}
	return left
}

func (p *licParser) parseAnd() *LicenseExpr {
	left := p.parseAtom()
	for left != nil && strings.EqualFold(p.peek(), "AND") {
		p.pos++
		right := p.parseAtom()
		if right == nil {
			return nil
		}
		left = join("AND", left, right)
	}
	return left
}

func (p *licParser) parseAtom() *LicenseExpr {
	t := p.peek()
	switch {
	case t == "(":
		p.pos++
		e := p.parseOr()
		if p.peek() != ")" {
			return nil
		}
		p.pos++
		return e
	case t == "", t == ")", strings.EqualFold(t, "AND"), strings.EqualFold(t, "OR"), strings.EqualFold(t, "WITH"):
		return nil
	}
	p.pos++
	if strings.EqualFold(p.peek(), "WITH") {
		p.pos += 2 // exceptions only widen permissions; the license itself decides
	}
	id := NormalizeLicense(t)
	if id == "" {
		id = "LicenseRef-unknown"
	}
	return &LicenseExpr{License: id}
}

func join(op string, a, b *LicenseExpr) *LicenseExpr {
	if a.Op == op {
		a.Args = append(a.Args, b)
		return a
	}
	return &LicenseExpr{Op: op, Args: []*LicenseExpr{a, b}}
}

func (e *LicenseExpr) String() string {
	if e == nil {
		return ""
	}
	if e.Op == "" {
		return e.License
	}
	parts := make([]string, len(e.Args))
	for i, a := range e.Args {
		parts[i] = a.String()
		if a.Op != "" {
			parts[i] = "(" + parts[i] + ")"
		}
	}
	return strings.Join(parts, " "+e.Op+" ")
}

// Licenses returns the distinct license ids of the expression.
func (e *LicenseExpr) Licenses() []string {
	var out []string
	seen := map[string]bool{}
	var walk func(*LicenseExpr)
	walk = func(n *LicenseExpr) {
		if n == nil {
			return
		}
		if n.Op == "" && !seen[n.License] {
			seen[n.License] = true
			out = append(out, n.License)
		}
		for _, a := range n.Args {
			walk(a)
		}
	}
	walk(e)
	return out
}

// CombineLicenses builds one normalized expression from the license
// entries of a component (ids, names or expressions). Several entries
// must all be honored, so they are joined with AND.
func CombineLicenses(entries []string) string {
	var parts []*LicenseExpr
	seen := map[string]bool{}
	for _, s := range entries {
		e := ParseLicenseExpr(s)
		if e == nil {
			continue
		}
		if k := e.String(); !seen[k] {
			seen[k] = true
			parts = append(parts, e)
		}
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0].String()
	}
	return (&LicenseExpr{Op: "AND", Args: parts}).String()
}

// ---------- policy ----------

// Policy actions, ordered.
const (
	ActionAllow = "allow"
	ActionWarn  = "warn"
	ActionDeny  = "deny"
)

var actionRank = map[string]int{ActionAllow: 0, ActionWarn: 1, ActionDeny: 2}

// LicensePolicy maps rules to actions. Keys are SPDX ids (any case),
// "category:<id>" or "unknown" (components without license information).
// Licenses without a rule are allowed.
type LicensePolicy map[string]string

func (p LicensePolicy) license(id string) string {
	for k, a := range p {
		if strings.EqualFold(k, id) {
			return a
		}
	}
	li := LookupLicense(id)
	if a, ok := p["category:"+li.Category]; ok {
		return a
	}
	if a, ok := p["unknown"]; ok && li.Category == CatUnknown {
		return a // unrecognized names count as unknown
	}
	return ActionAllow
}

// Evaluate returns the action for a license expression and the licenses
// that cause it. OR picks the most permissive option, AND the strictest.
func (p LicensePolicy) Evaluate(expr string) (string, []string) {
	e := ParseLicenseExpr(expr)
	if e == nil {
		if a, ok := p["unknown"]; ok {
			return a, nil
		}
		return ActionAllow, nil
	}
	return p.eval(e)
}

func (p LicensePolicy) eval(e *LicenseExpr) (string, []string) {
	if e.Op == "" {
		a := p.license(e.License)
		if a == ActionAllow {
			return a, nil
		}
		return a, []string{e.License}
	}
	var best string
	var bestLic []string
	for i, arg := range e.Args {
		a, lic := p.eval(arg)
		switch {
		case i == 0:
			best, bestLic = a, lic
		case e.Op == "OR" && actionRank[a] < actionRank[best]:
			best, bestLic = a, lic
		case e.Op == "AND" && actionRank[a] > actionRank[best]:
			best, bestLic = a, lic
		case e.Op == "AND" && a == best && a != ActionAllow:
			bestLic = append(bestLic, lic...)
		}
	}
	return best, bestLic
}

// RecommendedPolicy suits companies that run and ship proprietary software.
func RecommendedPolicy() LicensePolicy {
	return LicensePolicy{
		"category:" + CatNetworkCopyleft: ActionDeny,
		"category:" + CatRestricted:      ActionDeny,
		"category:" + CatCopyleft:        ActionWarn,
		"category:" + CatProprietary:     ActionWarn,
		"unknown":                        ActionWarn,
	}
}
