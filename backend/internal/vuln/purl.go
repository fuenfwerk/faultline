package vuln

import (
	"net/url"
	"regexp"
	"strings"
)

// PURL is a parsed package URL (https://github.com/package-url/purl-spec).
type PURL struct {
	Type       string
	Namespace  string
	Name       string
	Version    string
	Qualifiers map[string]string
}

// ParsePURL parses "pkg:type/namespace/name@version?qualifiers#subpath".
func ParsePURL(s string) (PURL, bool) {
	var p PURL
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(strings.ToLower(s), "pkg:") {
		return p, false
	}
	s = strings.TrimLeft(s[4:], "/")
	if i := strings.IndexByte(s, '#'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '?'); i >= 0 {
		p.Qualifiers = map[string]string{}
		for _, kv := range strings.Split(s[i+1:], "&") {
			k, v, _ := strings.Cut(kv, "=")
			if v, err := url.QueryUnescape(v); err == nil && k != "" {
				p.Qualifiers[strings.ToLower(k)] = v
			}
		}
		s = s[:i]
	}
	// The version follows the last @ (scoped npm names contain an encoded @).
	if i := strings.LastIndexByte(s, '@'); i >= 0 && strings.IndexByte(s[i:], '/') < 0 {
		p.Version, _ = url.PathUnescape(s[i+1:])
		s = s[:i]
	}
	segs := strings.Split(strings.Trim(s, "/"), "/")
	if len(segs) < 2 || segs[0] == "" {
		return p, false
	}
	p.Type = strings.ToLower(segs[0])
	for i := range segs {
		segs[i], _ = url.PathUnescape(segs[i])
	}
	p.Name = segs[len(segs)-1]
	p.Namespace = strings.Join(segs[1:len(segs)-1], "/")
	return p, p.Name != ""
}

// FullName joins namespace and name with the separator the ecosystem uses.
func (p PURL) FullName() string {
	if p.Namespace == "" {
		return p.Name
	}
	if p.Type == "maven" {
		return p.Namespace + ":" + p.Name
	}
	return p.Namespace + "/" + p.Name
}

var pypiNorm = regexp.MustCompile(`[-_.]+`)

// PackageKey normalizes a package name of an OSV ecosystem for matching.
func PackageKey(ecosystem, name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if baseEcosystem(ecosystem) == "PyPI" {
		name = pypiNorm.ReplaceAllString(name, "-")
	}
	return name
}

var purlEcosystems = map[string]string{
	"npm": "npm", "composer": "Packagist", "golang": "Go", "pypi": "PyPI", "maven": "Maven", "nuget": "NuGet",
	"gem": "RubyGems", "cargo": "crates.io", "hex": "Hex", "pub": "Pub", "swift": "SwiftURL", "github": "GitHub Actions",
	"cran": "CRAN", "hackage": "Hackage",
}

var debianCodenames = map[string]string{
	"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

// Ecosystem maps a package URL to the OSV ecosystem, package key and
// version used for matching. ok is false for packages no advisory database
// covers (e.g. rpm or generic packages).
func (p PURL) Ecosystem() (eco, pkg, version string, ok bool) {
	version = p.Version
	switch p.Type {
	case "deb":
		distro := strings.ToLower(p.Qualifiers["distro"])
		name := p.Name
		// Advisories are filed against source packages.
		if up := p.Qualifiers["upstream"]; up != "" {
			name, _, _ = strings.Cut(up, "@")
		}
		switch ns := strings.ToLower(p.Namespace); {
		case ns == "debian" || strings.HasPrefix(distro, "debian"):
			rel := strings.TrimPrefix(distro, "debian-")
			if n, ok := debianCodenames[rel]; ok {
				rel = n
			}
			rel, _, _ = strings.Cut(rel, ".")
			if !isDigits(rel) {
				return "", "", "", false
			}
			eco = "Debian:" + rel
		case ns == "ubuntu" || strings.HasPrefix(distro, "ubuntu"):
			rel := strings.TrimPrefix(distro, "ubuntu-")
			parts := strings.Split(rel, ".")
			if len(parts) < 2 || !isDigits(parts[0]) {
				return "", "", "", false
			}
			eco = "Ubuntu:" + parts[0] + "." + parts[1]
			if parts[1] == "04" && len(parts[0]) == 2 && (parts[0][1]-'0')%2 == 0 {
				eco += ":LTS"
			}
		default:
			return "", "", "", false
		}
		return eco, PackageKey(eco, name), version, true
	case "apk":
		distro := strings.ToLower(p.Qualifiers["distro"])
		if strings.ToLower(p.Namespace) != "alpine" && !strings.HasPrefix(distro, "alpine") {
			return "", "", "", false
		}
		parts := strings.Split(strings.TrimPrefix(distro, "alpine-"), ".")
		if len(parts) < 2 {
			return "", "", "", false
		}
		name := p.Name
		if up := p.Qualifiers["upstream"]; up != "" {
			name, _, _ = strings.Cut(up, "@")
		}
		eco = "Alpine:v" + parts[0] + "." + parts[1]
		return eco, PackageKey(eco, name), version, true
	case "golang":
		name := p.FullName()
		if name == "stdlib" || p.Name == "stdlib" {
			return "Go", "stdlib", strings.TrimPrefix(version, "go"), true
		}
		return "Go", PackageKey("Go", name), version, true
	}
	eco, ok = purlEcosystems[p.Type]
	if !ok {
		return "", "", "", false
	}
	return eco, PackageKey(eco, p.FullName()), version, true
}
