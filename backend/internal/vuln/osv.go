package vuln

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"time"
)

// OSV schema (https://ossf.github.io/osv-schema/), reduced to what we use.

type OSVEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

type OSVRange struct {
	Type   string     `json:"type"`
	Events []OSVEvent `json:"events"`
}

type OSVAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		PURL      string `json:"purl,omitempty"`
	} `json:"package"`
	Ranges            []OSVRange      `json:"ranges"`
	Versions          []string        `json:"versions"`
	EcosystemSpecific json.RawMessage `json:"ecosystem_specific,omitempty"`
}

type OSVSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type OSVReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type OSVRecord struct {
	ID               string          `json:"id"`
	Modified         time.Time       `json:"modified"`
	Published        *time.Time      `json:"published"`
	Withdrawn        *time.Time      `json:"withdrawn"`
	Aliases          []string        `json:"aliases"`
	Upstream         []string        `json:"upstream"`
	Summary          string          `json:"summary"`
	Details          string          `json:"details"`
	Severity         []OSVSeverity   `json:"severity"`
	Affected         []OSVAffected   `json:"affected"`
	References       []OSVReference  `json:"references"`
	DatabaseSpecific json.RawMessage `json:"database_specific"`
}

// Advisory is an OSV record prepared for storage.
type Advisory struct {
	ID         string
	VulnID     string // canonical id shared by duplicates (the CVE if there is exactly one)
	Aliases    []string
	Summary    string
	Details    string
	Severity   string // critical | high | medium | low | ""
	CVSSScore  *float64
	CVSSVector string
	CWEs       []string
	References []OSVReference
	Published  *time.Time
	Modified   time.Time
	Withdrawn  *time.Time
	Malicious  bool
	Affected   []AffectedPackage
}

// AffectedPackage is one affected entry: ranges and explicit versions of a package.
type AffectedPackage struct {
	Ecosystem string
	Package   string // PackageKey
	Ranges    []OSVRange
	Versions  []string
}

const (
	maxDetails    = 8000
	maxMalDetails = 1500
	maxReferences = 25
)

// SkipRecord reports records we never import: Debian's DTSA advisories
// only cover releases older than minDebian.
func SkipRecord(id string) bool {
	return strings.HasPrefix(id, "DTSA-")
}

// minDebian is the oldest Debian release we keep affected entries for.
const minDebian = 10

// debianPerCVE is the first Debian release that the per-CVE DEBIAN-CVE-*
// records cover completely. For it and later releases the DSA/DLA records
// would only duplicate them; older (LTS) releases are covered by DSA/DLA only.
const debianPerCVE = 12

func debianRelease(eco string) (int, bool) {
	rel, ok := strings.CutPrefix(eco, "Debian:")
	if !ok {
		return 0, false
	}
	n := 0
	for _, c := range rel {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

// keepAffected drops affected entries of ancient distribution releases and
// those of Debian DSA/DLA records that the per-CVE records already cover.
func keepAffected(id, eco string) bool {
	n, ok := debianRelease(eco)
	if !ok {
		return true
	}
	if n < minDebian {
		return false
	}
	if strings.HasPrefix(id, "DSA-") || strings.HasPrefix(id, "DLA-") {
		return n < debianPerCVE
	}
	return true
}

// ConvertOSV turns an OSV record into an Advisory. dump is the ecosystem
// of the dump it came from (e.g. "Debian"); entries of other ecosystems
// are dropped.
func ConvertOSV(r *OSVRecord, dump string) *Advisory {
	a := &Advisory{
		ID: r.ID, Summary: strings.TrimSpace(r.Summary), Details: strings.TrimSpace(r.Details),
		Published: r.Published, Modified: r.Modified, Withdrawn: r.Withdrawn,
		Malicious: strings.HasPrefix(r.ID, "MAL-"),
	}
	limit := maxDetails
	if a.Malicious {
		limit = maxMalDetails
	}
	a.Details = truncate(a.Details, limit)
	a.Summary = truncate(a.Summary, 500)

	seen := map[string]bool{r.ID: true}
	for _, al := range append(slices.Clone(r.Aliases), r.Upstream...) {
		if !seen[al] {
			seen[al] = true
			a.Aliases = append(a.Aliases, al)
		}
	}
	a.VulnID = CanonicalID(r.ID, a.Aliases)

	for _, s := range r.Severity {
		if s.Type == "CVSS_V3" {
			if score, ok := CVSS3Score(s.Score); ok {
				a.CVSSScore, a.CVSSVector = &score, s.Score
				a.Severity = SeverityFromScore(score)
			}
		}
	}
	var db struct {
		Severity string   `json:"severity"`
		CWEs     []string `json:"cwe_ids"`
	}
	json.Unmarshal(r.DatabaseSpecific, &db)
	if a.Severity == "" {
		a.Severity = NormalizeSeverity(db.Severity)
	}
	if a.Severity == "" && a.Malicious {
		a.Severity = "critical"
	}
	if a.CVSSVector == "" {
		for _, s := range r.Severity {
			if s.Type == "CVSS_V4" {
				a.CVSSVector = s.Score
			}
		}
	}
	a.CWEs = db.CWEs

	for i, ref := range r.References {
		if i == maxReferences {
			break
		}
		a.References = append(a.References, ref)
	}
	for _, af := range r.Affected {
		if baseEcosystem(af.Package.Ecosystem) != dump || !keepAffected(r.ID, af.Package.Ecosystem) || af.Package.Name == "" {
			continue
		}
		var ranges []OSVRange
		for _, rg := range af.Ranges {
			if rg.Type == "SEMVER" || rg.Type == "ECOSYSTEM" {
				ranges = append(ranges, rg)
			}
		}
		if len(ranges) == 0 && len(af.Versions) == 0 {
			continue
		}
		a.Affected = append(a.Affected, AffectedPackage{
			Ecosystem: af.Package.Ecosystem, Package: PackageKey(af.Package.Ecosystem, af.Package.Name),
			Ranges: ranges, Versions: af.Versions,
		})
	}
	return a
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

// CanonicalID picks the id findings are grouped by, so that the GHSA, the
// distribution advisory and the CVE of the same flaw count once.
func CanonicalID(id string, aliases []string) string {
	if strings.HasPrefix(id, "CVE-") {
		return id
	}
	var cve string
	for _, a := range aliases {
		if strings.HasPrefix(a, "CVE-") {
			if cve != "" && cve != a {
				return id // several CVEs: keep the advisory itself
			}
			cve = a
		}
	}
	if cve != "" {
		return cve
	}
	return id
}

// NormalizeSeverity maps the labels used by GitHub, NVD and others.
func NormalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high", "important":
		return "high"
	case "moderate", "medium":
		return "medium"
	case "low", "negligible", "minor":
		return "low"
	}
	return ""
}

// SeverityFromScore uses the CVSS v3 rating scale.
func SeverityFromScore(s float64) string {
	switch {
	case s >= 9:
		return "critical"
	case s >= 7:
		return "high"
	case s >= 4:
		return "medium"
	case s > 0:
		return "low"
	}
	return ""
}

// Severities by rank, as stored in the database.
var severityNames = []string{"unknown", "low", "medium", "high", "critical"}

// SeverityName is the inverse of SeverityRank.
func SeverityName(rank int) string {
	if rank < 0 || rank >= len(severityNames) {
		return "unknown"
	}
	return severityNames[rank]
}

// SeverityRank orders severities for sorting (unknown = 0).
func SeverityRank(s string) int {
	switch s {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

// ---------- matching ----------

// Match is the result of checking a version against an affected entry.
type Match struct {
	Affected bool
	// Fixed lists the fixed versions above the checked version of the
	// ranges that matched, lowest first.
	Fixed []string
}

// Check tells whether version is affected. An empty version only matches
// entries that affect every version (e.g. malicious packages).
func (ap *AffectedPackage) Check(version string) Match {
	var m Match
	if version != "" {
		for _, v := range ap.Versions {
			if v == version || Compare(ap.Ecosystem, v, version) == 0 {
				m.Affected = true
				break
			}
		}
	}
	for _, r := range ap.Ranges {
		cmp := func(a, b string) int {
			if r.Type == "SEMVER" {
				return compareSemver(a, b)
			}
			return Compare(ap.Ecosystem, a, b)
		}
		if version == "" {
			if allVersions(r) {
				m.Affected = true
			}
			continue
		}
		if !inRange(r, version, cmp) {
			continue
		}
		m.Affected = true
		for _, e := range r.Events {
			if e.Fixed != "" && cmp(e.Fixed, version) > 0 {
				m.Fixed = append(m.Fixed, e.Fixed)
			}
		}
	}
	if len(m.Fixed) > 1 {
		cmp := func(a, b string) int { return Compare(ap.Ecosystem, a, b) }
		slices.SortFunc(m.Fixed, cmp)
		m.Fixed = slices.CompactFunc(m.Fixed, func(a, b string) bool { return cmp(a, b) == 0 })
		m.Fixed = m.Fixed[:1]
	}
	return m
}

func allVersions(r OSVRange) bool {
	intro := false
	for _, e := range r.Events {
		switch {
		case e.Introduced == "0":
			intro = true
		case e.Fixed != "", e.LastAffected != "", e.Limit != "":
			return false
		}
	}
	return intro
}

// inRange evaluates a range as specified by OSV: walk the events in
// version order; introduced opens, fixed/last_affected close the interval.
func inRange(r OSVRange, v string, cmp func(a, b string) int) bool {
	type ev struct {
		kind, ver string
	}
	var evs []ev
	for _, e := range r.Events {
		switch {
		case e.Introduced != "":
			evs = append(evs, ev{"introduced", e.Introduced})
		case e.Fixed != "":
			evs = append(evs, ev{"fixed", e.Fixed})
		case e.LastAffected != "":
			evs = append(evs, ev{"last_affected", e.LastAffected})
		case e.Limit != "":
			if e.Limit != "*" && cmp(v, e.Limit) >= 0 {
				return false
			}
		}
	}
	vcmp := func(a, b string) int {
		switch {
		case a == b:
			return 0
		case a == "0":
			return -1
		case b == "0":
			return 1
		}
		return cmp(a, b)
	}
	sort.SliceStable(evs, func(i, j int) bool { return vcmp(evs[i].ver, evs[j].ver) < 0 })
	affected := false
	for _, e := range evs {
		switch e.kind {
		case "introduced":
			if e.ver == "0" || cmp(v, e.ver) >= 0 {
				affected = true
			}
		case "fixed":
			if cmp(v, e.ver) >= 0 {
				affected = false
			}
		case "last_affected":
			if cmp(v, e.ver) > 0 {
				affected = false
			}
		}
	}
	return affected
}
