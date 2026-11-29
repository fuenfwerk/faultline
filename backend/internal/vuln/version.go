// Package vuln holds the ecosystem independent logic of vulnerability and
// license tracking: version ordering, package URLs, OSV advisories, CVSS,
// SPDX licenses and SBOM parsing. It has no database or network access.
package vuln

import (
	"strings"
	"unicode"
)

// Compare orders two versions of a package in the given OSV ecosystem
// (e.g. "npm", "PyPI", "Debian:12"). It returns -1, 0 or +1.
func Compare(ecosystem, a, b string) int {
	switch baseEcosystem(ecosystem) {
	case "PyPI":
		return comparePEP440(a, b)
	case "Maven":
		return compareMaven(a, b)
	case "Packagist":
		return comparePHP(a, b)
	case "RubyGems":
		return compareGem(a, b)
	case "Debian", "Ubuntu":
		return compareDpkg(a, b)
	case "Alpine":
		return compareApk(a, b)
	case "npm", "crates.io", "Go", "Hex", "Pub", "NuGet", "SwiftURL", "GitHub Actions":
		return compareSemver(a, b)
	}
	return compareGeneric(a, b)
}

// baseEcosystem strips the release suffix: "Debian:12" -> "Debian".
func baseEcosystem(eco string) string {
	if i := strings.IndexByte(eco, ':'); i >= 0 {
		return eco[:i]
	}
	return eco
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

// cmpNum compares two digit strings of any length.
func cmpNum(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return sign(len(a) - len(b))
	}
	return strings.Compare(a, b)
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// splitRuns cuts s into alternating digit and non-digit runs, dropping
// separators (anything that is neither letter nor digit).
func splitRuns(s string) []string {
	var out []string
	start := -1
	digit := false
	for i, r := range s {
		isD := r >= '0' && r <= '9'
		isA := unicode.IsLetter(r)
		if !isD && !isA {
			if start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
			continue
		}
		if start >= 0 && isD != digit {
			out = append(out, s[start:i])
			start = -1
		}
		if start < 0 {
			start, digit = i, isD
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

// ---------- generic ----------

// compareGeneric compares numeric runs numerically and other runs
// lexically; it is the fallback for ecosystems without a known scheme.
func compareGeneric(a, b string) int {
	pa, pb := splitRuns(strings.ToLower(a)), splitRuns(strings.ToLower(b))
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		var c int
		switch {
		case isDigits(x) && isDigits(y):
			c = cmpNum(x, y)
		case x == "" && isDigits(y), y == "" && isDigits(x):
			c = cmpNum(x, y)
		case x == "":
			c = 1 // 1.0 > 1.0beta
		case y == "":
			c = -1
		case isDigits(x):
			c = 1
		case isDigits(y):
			c = -1
		default:
			c = strings.Compare(x, y)
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

// ---------- semver ----------

type semver struct {
	nums []string // major, minor, patch and any further numeric parts
	pre  []string
}

func parseSemver(v string) semver {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i] // build metadata (incl. Go's +incompatible) does not order
	}
	var s semver
	core := v
	if i := strings.IndexByte(v, '-'); i >= 0 {
		core = v[:i]
		s.pre = strings.Split(v[i+1:], ".")
	}
	for _, p := range strings.Split(core, ".") {
		// Lenient: "1.2.3a" keeps the leading digits, the rest becomes a pre-release tag.
		j := 0
		for j < len(p) && p[j] >= '0' && p[j] <= '9' {
			j++
		}
		s.nums = append(s.nums, p[:j])
		if j < len(p) && s.pre == nil {
			s.pre = []string{p[j:]}
		}
	}
	return s
}

func compareSemver(a, b string) int {
	x, y := parseSemver(a), parseSemver(b)
	for i := 0; i < len(x.nums) || i < len(y.nums); i++ {
		var p, q string
		if i < len(x.nums) {
			p = x.nums[i]
		}
		if i < len(y.nums) {
			q = y.nums[i]
		}
		if c := cmpNum(p, q); c != 0 {
			return c
		}
	}
	switch {
	case len(x.pre) == 0 && len(y.pre) == 0:
		return 0
	case len(x.pre) == 0:
		return 1
	case len(y.pre) == 0:
		return -1
	}
	for i := 0; i < len(x.pre) && i < len(y.pre); i++ {
		p, q := x.pre[i], y.pre[i]
		var c int
		switch {
		case isDigits(p) && isDigits(q):
			c = cmpNum(p, q)
		case isDigits(p):
			c = -1
		case isDigits(q):
			c = 1
		default:
			c = strings.Compare(strings.ToLower(p), strings.ToLower(q))
		}
		if c != 0 {
			return c
		}
	}
	return sign(len(x.pre) - len(y.pre))
}

// ---------- PEP 440 (PyPI) ----------

type pep440 struct {
	epoch   string
	release []string
	preRank int // 0 = no pre-release
	preNum  string
	post    string // "" = none
	hasPost bool
	dev     string
	hasDev  bool
	local   []string
}

var pepPre = map[string]int{"a": 1, "alpha": 1, "b": 2, "beta": 2, "c": 3, "rc": 3, "pre": 3, "preview": 3}

func parsePEP440(v string) pep440 {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	var p pep440
	if i := strings.IndexByte(v, '+'); i >= 0 {
		p.local = strings.FieldsFunc(v[i+1:], func(r rune) bool { return r == '.' || r == '-' || r == '_' })
		v = v[:i]
	}
	if i := strings.IndexByte(v, '!'); i >= 0 {
		p.epoch, v = v[:i], v[i+1:]
	}
	runs := splitRuns(v)
	i := 0
	for i < len(runs) && isDigits(runs[i]) {
		p.release = append(p.release, runs[i])
		i++
	}
	for i < len(runs) {
		tag := runs[i]
		num := ""
		if i+1 < len(runs) && isDigits(runs[i+1]) {
			num = runs[i+1]
			i++
		}
		i++
		switch {
		case pepPre[tag] > 0:
			p.preRank, p.preNum = pepPre[tag], num
		case tag == "post" || tag == "rev" || tag == "r":
			p.hasPost, p.post = true, num
		case tag == "dev":
			p.hasDev, p.dev = true, num
		}
	}
	// "1.0-1" is an implicit post release.
	if !p.hasPost && strings.Contains(v, "-") && len(runs) > len(p.release) && isDigits(runs[len(runs)-1]) && p.preRank == 0 && !p.hasDev {
		p.hasPost, p.post = true, runs[len(runs)-1]
	}
	return p
}

func comparePEP440(a, b string) int {
	x, y := parsePEP440(a), parsePEP440(b)
	if c := cmpNum(x.epoch, y.epoch); c != 0 {
		return c
	}
	for i := 0; i < len(x.release) || i < len(y.release); i++ {
		var p, q string
		if i < len(x.release) {
			p = x.release[i]
		}
		if i < len(y.release) {
			q = y.release[i]
		}
		if c := cmpNum(p, q); c != 0 {
			return c
		}
	}
	// Pre-release key: a dev release without pre/post sorts before any
	// pre-release; a final release after all of them.
	preKey := func(p pep440) int {
		switch {
		case p.preRank == 0 && !p.hasPost && p.hasDev:
			return -1
		case p.preRank == 0:
			return 10
		}
		return p.preRank
	}
	if c := sign(preKey(x) - preKey(y)); c != 0 {
		return c
	}
	if x.preRank != 0 {
		if c := cmpNum(x.preNum, y.preNum); c != 0 {
			return c
		}
	}
	if x.hasPost != y.hasPost {
		if x.hasPost {
			return 1
		}
		return -1
	}
	if c := cmpNum(x.post, y.post); c != 0 {
		return c
	}
	if x.hasDev != y.hasDev {
		if x.hasDev {
			return -1
		}
		return 1
	}
	if c := cmpNum(x.dev, y.dev); c != 0 {
		return c
	}
	switch {
	case len(x.local) == 0 && len(y.local) == 0:
		return 0
	case len(x.local) == 0:
		return -1 // a local version sorts after its public version
	case len(y.local) == 0:
		return 1
	}
	return compareGeneric(strings.Join(x.local, "."), strings.Join(y.local, "."))
}

// ---------- Maven ----------

// Qualifier order of Maven's ComparableVersion; unknown qualifiers sort
// after all known ones, lexically.
var mavenQualifiers = map[string]int{"alpha": 0, "a": 0, "beta": 1, "b": 1, "milestone": 2, "m": 2, "rc": 3, "cr": 3, "snapshot": 4, "": 5, "ga": 5, "final": 5, "release": 5, "sp": 6}

type mavenItem struct {
	num   string
	str   string
	isNum bool
}

func parseMaven(v string) []mavenItem {
	var items []mavenItem
	for _, r := range splitRuns(strings.ToLower(strings.TrimSpace(v))) {
		if isDigits(r) {
			items = append(items, mavenItem{num: strings.TrimLeft(r, "0"), isNum: true})
		} else {
			items = append(items, mavenItem{str: r})
		}
	}
	// Trailing "null" items (0, "", ga, final, release) do not count.
	for len(items) > 0 {
		last := items[len(items)-1]
		if (last.isNum && last.num == "") || (!last.isNum && mavenQualifiers[last.str] == 5 && hasKey(mavenQualifiers, last.str)) {
			items = items[:len(items)-1]
			continue
		}
		break
	}
	return items
}

func hasKey(m map[string]int, k string) bool { _, ok := m[k]; return ok }

func mavenQualRank(s string) (int, string) {
	if r, ok := mavenQualifiers[s]; ok {
		return r, ""
	}
	return 7, s
}

// compareMavenItem compares an item with another one; nil stands for the
// missing item of the shorter version.
func compareMavenItem(x, y *mavenItem) int {
	switch {
	case x == nil && y == nil:
		return 0
	case x == nil:
		return -compareMavenItem(y, nil)
	case y == nil:
		if x.isNum {
			if x.num == "" {
				return 0
			}
			return 1
		}
		r, _ := mavenQualRank(x.str)
		return sign(r - 5)
	case x.isNum && y.isNum:
		return cmpNum(x.num, y.num)
	case x.isNum:
		return 1
	case y.isNum:
		return -1
	}
	rx, sx := mavenQualRank(x.str)
	ry, sy := mavenQualRank(y.str)
	if rx != ry {
		return sign(rx - ry)
	}
	return strings.Compare(sx, sy)
}

func compareMaven(a, b string) int {
	x, y := parseMaven(a), parseMaven(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q *mavenItem
		if i < len(x) {
			p = &x[i]
		}
		if i < len(y) {
			q = &y[i]
		}
		if c := compareMavenItem(p, q); c != 0 {
			return c
		}
	}
	return 0
}

// ---------- PHP version_compare (Packagist) ----------

var phpSpecial = map[string]int{"dev": 0, "alpha": 1, "a": 1, "beta": 2, "b": 2, "rc": 3, "#": 4, "pl": 5, "p": 5, "patch": 5}

func phpCanon(v string) []string {
	v = strings.ToLower(strings.TrimSpace(v))
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	return splitRuns(v)
}

func phpRank(s string) int {
	if isDigits(s) {
		return phpSpecial["#"]
	}
	if r, ok := phpSpecial[s]; ok {
		return r
	}
	return -1 // unknown words sort before dev, as in PHP
}

// comparePHP mirrors PHP's version_compare as used by Composer.
func comparePHP(a, b string) int {
	if strings.HasPrefix(strings.ToLower(a), "dev-") || strings.HasPrefix(strings.ToLower(b), "dev-") {
		return strings.Compare(a, b) // branch names have no order
	}
	x, y := phpCanon(a), phpCanon(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		switch {
		case i >= len(x):
			// 1.0 vs 1.0.1 -> smaller; 1.0 vs 1.0-beta -> greater
			if isDigits(y[i]) {
				return -1
			}
			return sign(phpSpecial["#"] - phpRank(y[i]))
		case i >= len(y):
			if isDigits(x[i]) {
				return 1
			}
			return sign(phpRank(x[i]) - phpSpecial["#"])
		}
		p, q := x[i], y[i]
		var c int
		if isDigits(p) && isDigits(q) {
			c = cmpNum(p, q)
		} else {
			c = sign(phpRank(p) - phpRank(q))
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

// ---------- RubyGems ----------

func gemSegments(v string) []string {
	v = strings.TrimSpace(v)
	var segs []string
	for _, part := range strings.Split(strings.ReplaceAll(v, "-", ".pre."), ".") {
		segs = append(segs, splitRuns(part)...)
	}
	// Trailing zeros are insignificant; so are zeros right before a pre-release string.
	for len(segs) > 0 && segs[len(segs)-1] != "" && isDigits(segs[len(segs)-1]) && strings.Trim(segs[len(segs)-1], "0") == "" {
		segs = segs[:len(segs)-1]
	}
	return segs
}

func compareGem(a, b string) int {
	x, y := gemSegments(a), gemSegments(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		var p, q string
		switch {
		case i >= len(x):
			if isDigits(y[i]) {
				if strings.Trim(y[i], "0") == "" {
					continue
				}
				return -1
			}
			return 1 // 1.0 > 1.0.pre
		case i >= len(y):
			if isDigits(x[i]) {
				if strings.Trim(x[i], "0") == "" {
					continue
				}
				return 1
			}
			return -1
		}
		p, q = x[i], y[i]
		var c int
		switch {
		case isDigits(p) && isDigits(q):
			c = cmpNum(p, q)
		case isDigits(p):
			c = 1
		case isDigits(q):
			c = -1
		default:
			c = strings.Compare(p, q)
		}
		if c != 0 {
			return c
		}
	}
	return 0
}

// ---------- dpkg (Debian, Ubuntu) ----------

func splitDpkg(v string) (epoch, upstream, revision string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, ':'); i >= 0 && isDigits(v[:i]) {
		epoch, v = v[:i], v[i+1:]
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

// dpkgOrder gives the sort weight of a non-digit character: ~ before
// everything (even the end of the string), letters before other symbols.
func dpkgOrder(c byte) int {
	switch {
	case c == '~':
		return -1
	case c >= '0' && c <= '9':
		return 0
	case c == 0:
		return 0
	case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
		return int(c)
	}
	return int(c) + 256
}

// verrevcmp is dpkg's comparison of upstream versions and revisions.
func verrevcmp(a, b string) int {
	i, j := 0, 0
	at := func(s string, k int) byte {
		if k < len(s) {
			return s[k]
		}
		return 0
	}
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i < len(a) || j < len(b) {
		firstDiff := 0
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			ac, bc := dpkgOrder(at(a, i)), dpkgOrder(at(b, j))
			if ac != bc {
				return sign(ac - bc)
			}
			i++
			j++
		}
		for at(a, i) == '0' {
			i++
		}
		for at(b, j) == '0' {
			j++
		}
		for isDigit(at(a, i)) && isDigit(at(b, j)) {
			if firstDiff == 0 {
				firstDiff = int(a[i]) - int(b[j])
			}
			i++
			j++
		}
		if isDigit(at(a, i)) {
			return 1
		}
		if isDigit(at(b, j)) {
			return -1
		}
		if firstDiff != 0 {
			return sign(firstDiff)
		}
	}
	return 0
}

func compareDpkg(a, b string) int {
	ea, ua, ra := splitDpkg(a)
	eb, ub, rb := splitDpkg(b)
	if c := cmpNum(ea, eb); c != 0 {
		return c
	}
	if c := verrevcmp(ua, ub); c != 0 {
		return c
	}
	return verrevcmp(ra, rb)
}

// ---------- apk (Alpine) ----------

var apkSuffix = map[string]int{"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5}

type apkVersion struct {
	nums     []string
	letter   string
	suffixes [][2]string // name, number
	rev      string
}

func parseApk(v string) apkVersion {
	var p apkVersion
	v = strings.TrimSpace(v)
	if i := strings.LastIndex(v, "-r"); i >= 0 && isDigits(v[i+2:]) {
		p.rev, v = v[i+2:], v[:i]
	}
	parts := strings.Split(v, "_")
	main := parts[0]
	for _, n := range strings.Split(main, ".") {
		j := 0
		for j < len(n) && n[j] >= '0' && n[j] <= '9' {
			j++
		}
		p.nums = append(p.nums, n[:j])
		if j < len(n) {
			p.letter = n[j:]
		}
	}
	for _, s := range parts[1:] {
		j := len(s)
		for j > 0 && s[j-1] >= '0' && s[j-1] <= '9' {
			j--
		}
		p.suffixes = append(p.suffixes, [2]string{s[:j], s[j:]})
	}
	return p
}

func compareApk(a, b string) int {
	x, y := parseApk(a), parseApk(b)
	for i := 0; i < len(x.nums) || i < len(y.nums); i++ {
		var p, q string
		if i < len(x.nums) {
			p = x.nums[i]
		}
		if i < len(y.nums) {
			q = y.nums[i]
		}
		if c := cmpNum(p, q); c != 0 {
			return c
		}
	}
	if c := strings.Compare(x.letter, y.letter); c != 0 {
		return c
	}
	for i := 0; i < len(x.suffixes) || i < len(y.suffixes); i++ {
		var p, q [2]string
		if i < len(x.suffixes) {
			p = x.suffixes[i]
		}
		if i < len(y.suffixes) {
			q = y.suffixes[i]
		}
		if c := sign(apkSuffix[p[0]] - apkSuffix[q[0]]); c != 0 {
			return c
		}
		if c := cmpNum(p[1], q[1]); c != 0 {
			return c
		}
	}
	return cmpNum(x.rev, y.rev)
}
