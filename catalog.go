package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

const maxCatalog = 8 << 20
const maxImages = 5000
const maxTargets = 20000

type Catalog struct {
	Schema int     `json:"schema"`
	Images []Image `json:"images"`
}
type Image struct {
	Slug             string           `json:"slug"`
	DistributionName DistributionName `json:"distribution_name,omitempty"`
	Source           string           `json:"source,omitempty"`
	LicenseSignal    string           `json:"license_signal"`
	State            string           `json:"state"`
	Reason           string           `json:"reason,omitempty"`
	Targets          []Target         `json:"targets,omitempty"`
}

// DistributionName is an explicit reviewed source-only alias. An omitted
// field differs from a null or empty explicitly supplied name.
type DistributionName string

func (n *DistributionName) UnmarshalJSON(raw []byte) error {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("decode distribution name: %w", err)
	}
	if !validSlug(s) || strings.HasPrefix(s, "hhf-image-") {
		return errors.New("invalid distribution name")
	}
	*n = DistributionName(s)
	return nil
}

func (i Image) distributionName() string {
	if i.DistributionName != "" {
		return string(i.DistributionName)
	}
	return i.Slug
}

type Collision struct {
	Repo      *bool `json:"repo"`
	GHCR      *bool `json:"ghcr"`
	DockerHub *bool `json:"dockerhub"`
}
type Target struct {
	Variant          string     `json:"variant"`
	State            string     `json:"state"`
	Reason           string     `json:"reason,omitempty"`
	Platforms        []string   `json:"platforms,omitempty"`
	Dependencies     []string   `json:"dependencies,omitempty"`
	SourceCommit     string     `json:"source_commit,omitempty"`
	SourceSHA256     string     `json:"source_sha256,omitempty"`
	RecipeCommit     string     `json:"recipe_commit,omitempty"`
	RecipeRepository string     `json:"recipe_repository,omitempty"`
	Version          string     `json:"version,omitempty"`
	Licenses         []string   `json:"licenses,omitempty"`
	LicenseReview    bool       `json:"license_review,omitempty"`
	Collisions       *Collision `json:"collisions,omitempty"`
}
type Node struct {
	ID     string
	Image  Image
	Target Target
}
type Graph struct {
	nodes      map[string]Node
	order      []string
	downstream map[string][]string
}
type PlanOutput struct {
	Schema  int          `json:"schema"`
	DryRun  bool         `json:"dry_run"`
	Changed []string     `json:"changed"`
	Targets []PlanTarget `json:"targets"`
}
type PlanTarget struct {
	ID               string   `json:"id"`
	Source           string   `json:"source"`
	SourceCommit     string   `json:"source_commit"`
	SourceSHA256     string   `json:"source_sha256"`
	RecipeRepository string   `json:"recipe_repository"`
	RecipeCommit     string   `json:"recipe_commit"`
	Version          string   `json:"version"`
	Platforms        []string `json:"platforms"`
	Dependencies     []string `json:"dependencies"`
	Licenses         []string `json:"licenses"`
}

var slugPattern = regexp.MustCompile("^[a-z0-9]+(?:-[a-z0-9]+)*$")
var sourcePath = regexp.MustCompile("^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
var commitPattern = regexp.MustCompile("^[0-9a-f]{40}$")
var digestPattern = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
var versionPattern = regexp.MustCompile("^[0-9]+(?:[.][0-9]+){1,4}(?:-[a-zA-Z0-9][a-zA-Z0-9.-]*)?$")
var licensePattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9.-]{0,119}$")

// Decode bounds input, rejects duplicate JSON keys and unknown fields,
// and ensures that precisely one manifest is present.
func Decode(r io.Reader) (Catalog, error) {
	var c Catalog
	raw, err := io.ReadAll(io.LimitReader(r, maxCatalog+1))
	if err != nil {
		return c, fmt.Errorf("read catalog: %w", err)
	}
	if len(raw) > maxCatalog {
		return c, errors.New("catalog exceeds 8 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := scanJSON(d, 0); err != nil {
		return c, fmt.Errorf("catalog JSON: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return c, errors.New("catalog contains trailing JSON")
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, fmt.Errorf("decode catalog: %w", err)
	}
	return c, nil
}

func scanJSON(d *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("JSON nesting exceeds limit")
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, err := d.Token()
			if err != nil {
				return err
			}
			key, ok := k.(string)
			if !ok {
				return errors.New("invalid object key")
			}
			// The standard decoder also accepts case-insensitive Go field names,
			// so aliases differing only in case must not bypass duplicate checking.
			lower := strings.ToLower(key)
			if key != lower {
				return fmt.Errorf("noncanonical key %q", key)
			}
			if seen[lower] {
				return fmt.Errorf("duplicate key %q", key)
			}
			seen[lower] = true
			if err := scanJSON(d, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := scanJSON(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected delimiter")
	}
	_, err = d.Token()
	return err
}

func validSlug(s string) bool  { return len(s) <= 63 && slugPattern.MatchString(s) }
func validState(s string) bool { return s == "pending" || s == "blocked" || s == "ready" }
func validText(s string) bool {
	return len(s) > 0 && len(s) <= 512 && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\n\r\t\x00")
}
func validSource(s string) bool {
	if len(s) > 256 {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || u.Opaque != "" || u.RawPath != "" || u.Port() != "" {
		return false
	}
	if u.Host != "github.com" && u.Host != "codeberg.org" {
		return false
	}
	if !sourcePath.MatchString(u.Path) || strings.HasSuffix(u.Path, ".git") {
		return false
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return u.String() == s
}

func uniqueStrings(values []string, valid func(string) bool) bool {
	seen := map[string]bool{}
	for _, v := range values {
		if !valid(v) || seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}
func validPlatform(s string) bool {
	return s == "linux/amd64" || s == "linux/arm64" || s == "linux/arm/v7" || s == "linux/386" || s == "linux/ppc64le" || s == "linux/s390x" || s == "linux/riscv64"
}
func validVersion(s string) bool { return len(s) <= 128 && versionPattern.MatchString(s) }
func validID(s string) bool {
	parts := strings.Split(s, "/")
	return len(parts) == 2 && validSlug(parts[0]) && validSlug(parts[1])
}
func clear(v *bool) bool { return v != nil && !*v }

func Validate(c Catalog) (*Graph, error) {
	if c.Schema != 1 {
		return nil, fmt.Errorf("unsupported catalog schema %d", c.Schema)
	}
	if len(c.Images) == 0 || len(c.Images) > maxImages {
		return nil, errors.New("catalog requires 1 to 5000 images")
	}
	g := &Graph{nodes: map[string]Node{}, downstream: map[string][]string{}}
	slugs := map[string]bool{}
	for _, image := range c.Images {
		if !validSlug(image.Slug) || slugs[image.Slug] {
			return nil, fmt.Errorf("invalid or duplicate image slug %q", image.Slug)
		}
		slugs[image.Slug] = true
	}
	destinations := map[string]bool{}
	for _, image := range c.Images {
		name := image.distributionName()
		if !validSlug(name) || destinations[name] || (image.DistributionName != "" && (slugs[name] || slugs["hhf-image-"+name] || strings.HasPrefix(name, "hhf-image-"))) {
			return nil, fmt.Errorf("%s: invalid or colliding distribution name %q", image.Slug, name)
		}
		destinations[name] = true
		if image.DistributionName != "" && image.State == "ready" {
			return nil, fmt.Errorf("%s: distribution aliases are source-only; release identity gate unavailable", image.Slug)
		}
		if (image.Source == "" && image.State == "ready") || (image.Source != "" && !validSource(image.Source)) {
			return nil, fmt.Errorf("%s: invalid canonical source URL", image.Slug)
		}
		if !validText(image.LicenseSignal) || !validState(image.State) || (image.State == "blocked" && !validText(image.Reason)) {
			return nil, fmt.Errorf("%s: invalid license signal, state or block reason", image.Slug)
		}
		if image.Reason != "" && !validText(image.Reason) {
			return nil, fmt.Errorf("%s: invalid reason", image.Slug)
		}
		ready := 0
		for _, target := range image.Targets {
			id := image.Slug + "/" + target.Variant
			if len(g.nodes) >= maxTargets {
				return nil, errors.New("catalog exceeds 20000 targets")
			}
			if !validSlug(target.Variant) {
				return nil, fmt.Errorf("%s: invalid target variant", image.Slug)
			}
			if _, ok := g.nodes[id]; ok {
				return nil, fmt.Errorf("%s: duplicate target", id)
			}
			if !validState(target.State) || (target.State == "blocked" && !validText(target.Reason)) || (target.Reason != "" && !validText(target.Reason)) {
				return nil, fmt.Errorf("%s: invalid state or block reason", id)
			}
			if !uniqueStrings(target.Dependencies, validID) {
				return nil, fmt.Errorf("%s: invalid or duplicate dependency", id)
			}
			if !uniqueStrings(target.Platforms, validPlatform) || !uniqueStrings(target.Licenses, licensePattern.MatchString) {
				return nil, fmt.Errorf("%s: invalid or duplicate platform or license identifier", id)
			}
			if target.SourceCommit != "" && !commitPattern.MatchString(target.SourceCommit) || target.RecipeCommit != "" && !commitPattern.MatchString(target.RecipeCommit) || target.SourceSHA256 != "" && !digestPattern.MatchString(target.SourceSHA256) || target.Version != "" && !validVersion(target.Version) || target.RecipeRepository != "" && target.RecipeRepository != "hhftechnology/hhf-image-"+name {
				return nil, fmt.Errorf("%s: invalid immutable pin, version or recipe repository", id)
			}
			if target.State == "ready" {
				if image.DistributionName != "" {
					return nil, fmt.Errorf("%s: distribution aliases are source-only", id)
				}
				ready++
				if image.State != "ready" || !target.LicenseReview || len(target.Licenses) == 0 || len(target.Platforms) == 0 || target.SourceCommit == "" || target.SourceSHA256 == "" || target.RecipeCommit == "" || target.Version == "" || target.RecipeRepository == "" {
					return nil, fmt.Errorf("%s: ready target requires approved image, reviewed license, immutable pins, version and platforms", id)
				}
				if target.Collisions == nil || !clear(target.Collisions.Repo) || !clear(target.Collisions.GHCR) || !clear(target.Collisions.DockerHub) {
					return nil, fmt.Errorf("%s: ready target has unverified namespace clearance or collision", id)
				}
			}
			g.nodes[id] = Node{ID: id, Image: image, Target: target}
		}
		if image.State == "ready" && ready == 0 {
			return nil, fmt.Errorf("%s: ready image requires a ready target", image.Slug)
		}
	}
	indegree := map[string]int{}
	ids := make([]string, 0, len(g.nodes))
	for id := range g.nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		n := g.nodes[id]
		indegree[id] = len(n.Target.Dependencies)
		for _, dep := range n.Target.Dependencies {
			if _, ok := g.nodes[dep]; !ok {
				return nil, fmt.Errorf("%s: unknown dependency %s", id, dep)
			}
			g.downstream[dep] = append(g.downstream[dep], id)
		}
	}
	// Stable Kahn passes, independent of JSON input ordering.
	for len(g.order) < len(ids) {
		advanced := false
		for _, id := range ids {
			if indegree[id] != 0 {
				continue
			}
			indegree[id] = -1
			g.order = append(g.order, id)
			for _, d := range g.downstream[id] {
				indegree[d]--
			}
			advanced = true
		}
		if !advanced {
			return nil, errors.New("catalog target dependency cycle")
		}
	}
	return g, nil
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

func Plan(g *Graph, changed []string) (PlanOutput, error) {
	var zero PlanOutput
	if g == nil || len(changed) == 0 || !uniqueStrings(changed, validID) {
		return zero, errors.New("require unique explicit changed target IDs")
	}
	affected := map[string]bool{}
	stack := sortedCopy(changed)
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if affected[id] {
			continue
		}
		if _, ok := g.nodes[id]; !ok {
			return zero, fmt.Errorf("unknown changed target %s", id)
		}
		affected[id] = true
		stack = append(stack, g.downstream[id]...)
	}
	// Also require readiness of all transitive prerequisites, even unchanged.
	required := map[string]bool{}
	stack = make([]string, 0, len(affected))
	for _, id := range g.order {
		if affected[id] {
			stack = append(stack, id)
		}
	}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if required[id] {
			continue
		}
		required[id] = true
		n := g.nodes[id]
		if n.Image.State != "ready" || n.Target.State != "ready" {
			return zero, fmt.Errorf("%s is not ready", id)
		}
		stack = append(stack, n.Target.Dependencies...)
	}
	p := PlanOutput{Schema: 1, DryRun: true, Changed: sortedCopy(changed), Targets: []PlanTarget{}}
	for _, id := range g.order {
		if !affected[id] {
			continue
		}
		n := g.nodes[id]
		t := n.Target
		p.Targets = append(p.Targets, PlanTarget{ID: id, Source: n.Image.Source, SourceCommit: t.SourceCommit, SourceSHA256: t.SourceSHA256, RecipeRepository: t.RecipeRepository, RecipeCommit: t.RecipeCommit, Version: t.Version, Platforms: sortedCopy(t.Platforms), Dependencies: sortedCopy(t.Dependencies), Licenses: sortedCopy(t.Licenses)})
	}
	return p, nil
}

// CandidatePlan is a prerequisite-only plan for an explicitly approved target.
// A pending downstream consumer cannot prevent a foundation candidate from
// being tested. It never bypasses the target or any prerequisite readiness.
func CandidatePlan(g *Graph, id string) (PlanOutput, error) {
	var zero PlanOutput
	if g == nil || !validID(id) {
		return zero, errors.New("require one explicit target ID")
	}
	required := map[string]bool{}
	stack := []string{id}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if required[n] {
			continue
		}
		node, ok := g.nodes[n]
		if !ok {
			return zero, fmt.Errorf("unknown candidate target %s", n)
		}
		if node.Image.State != "ready" || node.Target.State != "ready" {
			return zero, fmt.Errorf("%s is not ready", n)
		}
		required[n] = true
		stack = append(stack, node.Target.Dependencies...)
	}
	p := PlanOutput{Schema: 1, DryRun: true, Changed: []string{id}, Targets: []PlanTarget{}}
	for _, n := range g.order {
		if required[n] {
			node := g.nodes[n]
			t := node.Target
			p.Targets = append(p.Targets, PlanTarget{ID: n, Source: node.Image.Source, SourceCommit: t.SourceCommit, SourceSHA256: t.SourceSHA256, RecipeRepository: t.RecipeRepository, RecipeCommit: t.RecipeCommit, Version: t.Version, Platforms: sortedCopy(t.Platforms), Dependencies: sortedCopy(t.Dependencies), Licenses: sortedCopy(t.Licenses)})
		}
	}
	return p, nil
}
