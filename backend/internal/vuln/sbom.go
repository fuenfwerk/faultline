package vuln

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
)

// Component is a package of an SBOM, ready for storage and matching.
type Component struct {
	Ref       string
	Type      string
	Group     string
	Name      string
	Version   string
	PURL      string
	Licenses  string // normalized SPDX expression, "" = unknown
	Ecosystem string // OSV ecosystem, "" = not covered by advisories
	Package   string // OSV package key
	Direct    bool   // direct dependency of the SBOM's subject
	Children  []int  // indexes into SBOM.Components
}

// SBOM is the normalized content of a CycloneDX or SPDX document.
type SBOM struct {
	Format  string // e.g. "CycloneDX 1.6", "SPDX 2.3"
	Tool    string
	Subject string // the described application (name and version)
	// SubjectVersion is the version of the described application, if any.
	SubjectVersion string
	Components     []Component
	// HasGraph is set when the document links its subject to its direct dependencies.
	HasGraph bool
}

var ErrUnknownFormat = errors.New("unsupported SBOM format: expected CycloneDX (JSON or XML) or SPDX JSON")

// ParseSBOM detects the format and parses an SBOM document.
func ParseSBOM(data []byte) (*SBOM, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("empty SBOM")
	}
	if trimmed[0] == '<' {
		return parseCycloneDXXML(trimmed)
	}
	var probe struct {
		BOMFormat   string `json:"bomFormat"`
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		if bytes.HasPrefix(trimmed, []byte("SPDXVersion:")) {
			return nil, errors.New("SPDX tag-value is not supported, upload SPDX JSON instead")
		}
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	switch {
	case strings.EqualFold(probe.BOMFormat, "CycloneDX"):
		return parseCycloneDXJSON(trimmed)
	case probe.SPDXVersion != "":
		return parseSPDXJSON(trimmed)
	}
	return nil, ErrUnknownFormat
}

// builder deduplicates components and resolves dependency references.
type builder struct {
	sbom  *SBOM
	index map[string]int // dedupe key -> index
	refs  map[string]int // bom-ref / SPDXID -> index
	edges [][2]string
}

func newBuilder(format string) *builder {
	return &builder{sbom: &SBOM{Format: format}, index: map[string]int{}, refs: map[string]int{}}
}

func (b *builder) add(c Component, licenseEntries []string) {
	if c.Type == "file" || c.Name == "" {
		return
	}
	if c.Type == "" {
		c.Type = "library"
	}
	c.Licenses = CombineLicenses(licenseEntries)
	if p, ok := ParsePURL(c.PURL); ok {
		c.Ecosystem, c.Package, _, _ = p.Ecosystem()
		if c.Version == "" {
			c.Version = p.Version
		}
		if c.Ecosystem == "" {
			c.Package = ""
		}
	}
	key := c.PURL
	if key == "" {
		key = c.Group + "/" + c.Name + "@" + c.Version
	}
	if i, ok := b.index[key]; ok {
		if c.Ref != "" {
			b.refs[c.Ref] = i
		}
		if b.sbom.Components[i].Licenses == "" {
			b.sbom.Components[i].Licenses = c.Licenses
		}
		return
	}
	b.index[key] = len(b.sbom.Components)
	if c.Ref != "" {
		b.refs[c.Ref] = len(b.sbom.Components)
	}
	b.sbom.Components = append(b.sbom.Components, c)
}

// finish links edges; root is the reference of the described subject.
func (b *builder) finish(root string) *SBOM {
	seen := map[[2]int]bool{}
	for _, e := range b.edges {
		child, ok := b.refs[e[1]]
		if !ok {
			continue
		}
		if e[0] == root {
			b.sbom.Components[child].Direct = true
			b.sbom.HasGraph = true
			continue
		}
		parent, ok := b.refs[e[0]]
		if !ok || parent == child || seen[[2]int{parent, child}] {
			continue
		}
		seen[[2]int{parent, child}] = true
		b.sbom.Components[parent].Children = append(b.sbom.Components[parent].Children, child)
	}
	return b.sbom
}

func subjectName(name, version string) string {
	if version != "" {
		return name + " " + version
	}
	return name
}

// ---------- CycloneDX JSON ----------

type cdxLicense struct {
	License *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"license"`
	Expression string `json:"expression"`
}

type cdxComponent struct {
	Type       string         `json:"type"`
	Ref        string         `json:"bom-ref"`
	Group      string         `json:"group"`
	Name       string         `json:"name"`
	Version    string         `json:"version"`
	PURL       string         `json:"purl"`
	Licenses   []cdxLicense   `json:"licenses"`
	Components []cdxComponent `json:"components"`
}

func cdxLicenseEntries(ls []cdxLicense) []string {
	var out []string
	for _, l := range ls {
		switch {
		case l.Expression != "":
			out = append(out, l.Expression)
		case l.License == nil:
		case l.License.ID != "":
			out = append(out, l.License.ID)
		case l.License.Name != "":
			out = append(out, l.License.Name)
		case l.License.URL != "":
			out = append(out, l.License.URL)
		}
	}
	return out
}

type cdxTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

func toolName(ts []cdxTool) string {
	var names []string
	for _, t := range ts {
		if t.Name != "" {
			names = append(names, strings.TrimSpace(t.Name+" "+t.Version))
		}
	}
	return strings.Join(names, ", ")
}

func parseCycloneDXJSON(data []byte) (*SBOM, error) {
	var doc struct {
		SpecVersion string `json:"specVersion"`
		Metadata    struct {
			Tools     json.RawMessage `json:"tools"`
			Component *cdxComponent   `json:"component"`
		} `json:"metadata"`
		Components   []cdxComponent `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid CycloneDX document: %w", err)
	}
	b := newBuilder("CycloneDX " + doc.SpecVersion)
	// Tools are a list up to 1.4 and an object with components since 1.5.
	var tools []cdxTool
	if json.Unmarshal(doc.Metadata.Tools, &tools) != nil {
		var obj struct {
			Components []cdxTool `json:"components"`
		}
		json.Unmarshal(doc.Metadata.Tools, &obj)
		tools = obj.Components
	}
	b.sbom.Tool = toolName(tools)
	root := ""
	if mc := doc.Metadata.Component; mc != nil {
		root = mc.Ref
		b.sbom.Subject, b.sbom.SubjectVersion = subjectName(mc.Name, mc.Version), mc.Version
		// Components nested in the subject belong to the inventory.
		var walkMeta func([]cdxComponent)
		walkMeta = func(cs []cdxComponent) {
			for _, c := range cs {
				b.add(Component{Ref: c.Ref, Type: c.Type, Group: c.Group, Name: c.Name, Version: c.Version, PURL: c.PURL}, cdxLicenseEntries(c.Licenses))
				walkMeta(c.Components)
			}
		}
		walkMeta(mc.Components)
	}
	var walk func([]cdxComponent)
	walk = func(cs []cdxComponent) {
		for _, c := range cs {
			if root != "" && c.Ref == root {
				continue
			}
			b.add(Component{Ref: c.Ref, Type: c.Type, Group: c.Group, Name: c.Name, Version: c.Version, PURL: c.PURL}, cdxLicenseEntries(c.Licenses))
			walk(c.Components)
		}
	}
	walk(doc.Components)
	for _, d := range doc.Dependencies {
		for _, child := range d.DependsOn {
			b.edges = append(b.edges, [2]string{d.Ref, child})
		}
	}
	return b.finish(root), nil
}

// ---------- CycloneDX XML ----------

type xmlComponent struct {
	Type     string `xml:"type,attr"`
	Ref      string `xml:"bom-ref,attr"`
	Group    string `xml:"group"`
	Name     string `xml:"name"`
	Version  string `xml:"version"`
	PURL     string `xml:"purl"`
	Licenses struct {
		License []struct {
			ID   string `xml:"id"`
			Name string `xml:"name"`
			URL  string `xml:"url"`
		} `xml:"license"`
		Expression []string `xml:"expression"`
	} `xml:"licenses"`
	Components []xmlComponent `xml:"components>component"`
}

type xmlDependency struct {
	Ref  string          `xml:"ref,attr"`
	Deps []xmlDependency `xml:"dependency"`
}

func (c xmlComponent) licenseEntries() []string {
	out := append([]string{}, c.Licenses.Expression...)
	for _, l := range c.Licenses.License {
		switch {
		case l.ID != "":
			out = append(out, l.ID)
		case l.Name != "":
			out = append(out, l.Name)
		case l.URL != "":
			out = append(out, l.URL)
		}
	}
	return out
}

func parseCycloneDXXML(data []byte) (*SBOM, error) {
	var doc struct {
		XMLName  xml.Name
		Metadata struct {
			Tools struct {
				Tool       []cdxTool      `xml:"tool"`
				Components []xmlComponent `xml:"components>component"`
			} `xml:"tools"`
			Component *xmlComponent `xml:"component"`
		} `xml:"metadata"`
		Components   []xmlComponent  `xml:"components>component"`
		Dependencies []xmlDependency `xml:"dependencies>dependency"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid XML: %w", err)
	}
	if doc.XMLName.Local != "bom" {
		return nil, ErrUnknownFormat
	}
	spec := doc.XMLName.Space
	if i := strings.LastIndexByte(spec, '/'); i >= 0 {
		spec = spec[i+1:]
	}
	b := newBuilder(strings.TrimSpace("CycloneDX " + spec))
	tools := doc.Metadata.Tools.Tool
	for _, c := range doc.Metadata.Tools.Components {
		tools = append(tools, cdxTool{Name: c.Name, Version: c.Version})
	}
	b.sbom.Tool = toolName(tools)
	root := ""
	if mc := doc.Metadata.Component; mc != nil {
		root = mc.Ref
		b.sbom.Subject, b.sbom.SubjectVersion = subjectName(mc.Name, mc.Version), mc.Version
	}
	var walk func([]xmlComponent)
	walk = func(cs []xmlComponent) {
		for _, c := range cs {
			if root != "" && c.Ref == root {
				continue
			}
			b.add(Component{Ref: c.Ref, Type: c.Type, Group: c.Group, Name: c.Name, Version: c.Version, PURL: strings.TrimSpace(c.PURL)}, c.licenseEntries())
			walk(c.Components)
		}
	}
	if doc.Metadata.Component != nil {
		walk(doc.Metadata.Component.Components)
	}
	walk(doc.Components)
	for _, d := range doc.Dependencies {
		for _, child := range d.Deps {
			b.edges = append(b.edges, [2]string{d.Ref, child.Ref})
		}
	}
	return b.finish(root), nil
}

// ---------- SPDX JSON ----------

func parseSPDXJSON(data []byte) (*SBOM, error) {
	var doc struct {
		SPDXVersion  string `json:"spdxVersion"`
		SPDXID       string `json:"SPDXID"`
		CreationInfo struct {
			Creators []string `json:"creators"`
		} `json:"creationInfo"`
		DocumentDescribes []string `json:"documentDescribes"`
		Packages          []struct {
			SPDXID           string `json:"SPDXID"`
			Name             string `json:"name"`
			VersionInfo      string `json:"versionInfo"`
			Supplier         string `json:"supplier"`
			LicenseConcluded string `json:"licenseConcluded"`
			LicenseDeclared  string `json:"licenseDeclared"`
			Purpose          string `json:"primaryPackagePurpose"`
			ExternalRefs     []struct {
				Type    string `json:"referenceType"`
				Locator string `json:"referenceLocator"`
			} `json:"externalRefs"`
		} `json:"packages"`
		Relationships []struct {
			Element string `json:"spdxElementId"`
			Type    string `json:"relationshipType"`
			Related string `json:"relatedSpdxElement"`
		} `json:"relationships"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("invalid SPDX document: %w", err)
	}
	b := newBuilder("SPDX " + strings.TrimPrefix(doc.SPDXVersion, "SPDX-"))
	var tools []string
	for _, c := range doc.CreationInfo.Creators {
		if t, ok := strings.CutPrefix(c, "Tool:"); ok {
			tools = append(tools, strings.TrimSpace(t))
		}
	}
	b.sbom.Tool = strings.Join(tools, ", ")

	described := map[string]bool{}
	for _, id := range doc.DocumentDescribes {
		described[id] = true
	}
	for _, r := range doc.Relationships {
		if r.Element == doc.SPDXID && r.Type == "DESCRIBES" {
			described[r.Related] = true
		}
	}
	root := ""
	for _, p := range doc.Packages {
		if described[p.SPDXID] {
			if root == "" {
				root = p.SPDXID
				b.sbom.Subject, b.sbom.SubjectVersion = subjectName(p.Name, p.VersionInfo), p.VersionInfo
			}
			continue
		}
		c := Component{Ref: p.SPDXID, Name: p.Name, Version: p.VersionInfo, Type: strings.ToLower(strings.ReplaceAll(p.Purpose, "_", "-"))}
		for _, ref := range p.ExternalRefs {
			if ref.Type == "purl" {
				c.PURL = ref.Locator
				break
			}
		}
		if c.Type == "" || c.Type == "install" || c.Type == "source" {
			c.Type = "library"
		}
		lic := p.LicenseConcluded
		if NormalizeLicense(lic) == "" && !strings.ContainsAny(lic, " ()") {
			lic = p.LicenseDeclared
		}
		b.add(c, []string{lic})
	}
	for _, r := range doc.Relationships {
		switch r.Type {
		case "DEPENDS_ON", "CONTAINS", "HAS_PREREQUISITE":
			b.edges = append(b.edges, [2]string{r.Element, r.Related})
		case "DEPENDENCY_OF", "CONTAINED_BY", "PREREQUISITE_FOR":
			b.edges = append(b.edges, [2]string{r.Related, r.Element})
		}
	}
	return b.finish(root), nil
}
