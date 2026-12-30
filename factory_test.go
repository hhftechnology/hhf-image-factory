package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func fixture() Catalog {
	p := func(v string, deps ...string) Target {
		return Target{Variant: v, State: "ready", Platforms: []string{"linux/amd64", "linux/arm64"}, Dependencies: deps, SourceCommit: strings.Repeat("a", 40), SourceSHA256: "sha256:" + strings.Repeat("b", 64), RecipeCommit: strings.Repeat("c", 40), RecipeRepository: "hhftechnology/hhf-image-base", Version: "1.2.3", Licenses: []string{"MIT"}, LicenseReview: true, Collisions: &Collision{Repo: boolPtr(false), GHCR: boolPtr(false), DockerHub: boolPtr(false)}}
	}
	// Repo-level dependencies appear cyclic; target-level graph is acyclic.
	return Catalog{Schema: 1, Images: []Image{
		{Slug: "base", Source: "https://github.com/example/base", LicenseSignal: "MIT", State: "ready", Targets: []Target{p("one"), p("two", "app/one")}},
		{Slug: "app", Source: "https://github.com/example/app", LicenseSignal: "MIT", State: "ready", Targets: []Target{func() Target { t := p("one", "base/one"); t.RecipeRepository = "hhftechnology/hhf-image-app"; return t }()}},
		{Slug: "pending", Source: "https://github.com/example/pending", LicenseSignal: "unknown", State: "pending"},
	}}
}
func boolPtr(v bool) *bool { return &v }
func TestValidCatalogAndPlan(t *testing.T) {
	c := fixture()
	g, err := Validate(c)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Plan(g, []string{"base/one"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"base/one", "app/one", "base/two"}
	got := []string{}
	for _, item := range p.Targets {
		got = append(got, item.ID)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	p2, err := Plan(g, []string{"base/two", "base/one"})
	if err != nil {
		t.Fatal(err)
	}
	got = nil
	for _, item := range p2.Targets {
		got = append(got, item.ID)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}
func TestValidationRejectsUnsafeCatalog(t *testing.T) {
	cases := map[string]func(*Catalog){
		"schema":           func(c *Catalog) { c.Schema = 2 },
		"duplicate":        func(c *Catalog) { c.Images = append(c.Images, c.Images[0]) },
		"slug":             func(c *Catalog) { c.Images[0].Slug = "../base" },
		"source":           func(c *Catalog) { c.Images[0].Source = "https://foo:bar@github.com/example/base" },
		"insecure source":  func(c *Catalog) { c.Images[0].Source = "http://github.com/example/base" },
		"target duplicate": func(c *Catalog) { c.Images[0].Targets = append(c.Images[0].Targets, c.Images[0].Targets[0]) },
		"target variant":   func(c *Catalog) { c.Images[0].Targets[0].Variant = "../x" },
		"hash":             func(c *Catalog) { c.Images[0].Targets[0].SourceCommit = "main" },
		"digest":           func(c *Catalog) { c.Images[0].Targets[0].SourceSHA256 = "sha256:123" },
		"recipe":           func(c *Catalog) { c.Images[0].Targets[0].RecipeRepository = "hhftechnology/existing" },
		"recipe-ref":       func(c *Catalog) { c.Images[0].Targets[0].RecipeCommit = "latest" },
		"version":          func(c *Catalog) { c.Images[0].Targets[0].Version = "latest" },
		"platform":         func(c *Catalog) { c.Images[0].Targets[0].Platforms = []string{"linux/unknown"} },
		"license":          func(c *Catalog) { c.Images[0].Targets[0].LicenseReview = false },
		"license missing":  func(c *Catalog) { c.Images[0].Targets[0].Licenses = nil },
		"collision":        func(c *Catalog) { c.Images[0].Targets[0].Collisions.Repo = boolPtr(true) },
		"collision absent": func(c *Catalog) { c.Images[0].Targets[0].Collisions.GHCR = nil },
		"unknown dep":      func(c *Catalog) { c.Images[0].Targets[0].Dependencies = []string{"not/here"} },
		"cycle":            func(c *Catalog) { c.Images[0].Targets[0].Dependencies = []string{"base/two"} },
		"duplicate dep":    func(c *Catalog) { c.Images[0].Targets[1].Dependencies = []string{"app/one", "app/one"} },
		"pending image":    func(c *Catalog) { c.Images[0].State = "pending" },
		"invalid state":    func(c *Catalog) { c.Images[2].State = "enabled" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			c := fixture()
			change(&c)
			if _, err := Validate(c); err == nil {
				t.Fatal("unsafe catalog accepted")
			}
		})
	}
}
func TestPendingIsInventoryOnly(t *testing.T) {
	c := fixture()
	c.Images[2].Targets = []Target{{Variant: "one", State: "pending", Dependencies: []string{"base/one"}}}
	g, err := Validate(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, changed := range [][]string{{"pending/one"}, {"base/one"}, {"missing/one"}, {}, {"base/two", "base/two"}} {
		if _, err := Plan(g, changed); err == nil {
			t.Errorf("unsafe change accepted %v", changed)
		}
	}
}
func TestStrictDecode(t *testing.T) {
	for _, raw := range []string{
		"{\"schema\":1,\"schema\":1,\"images\":[]}",
		"{\"schema\":1,\"images\":[],\"hidden\":true}",
		"{\"schema\":1,\"images\":[]}{}",
		"{\"schema\":1,\"images\":[{\"slug\":\"a\",\"slug\":\"b\"}]}",
	} {
		if _, err := Decode(strings.NewReader(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	b, err := json.Marshal(fixture())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(bytes.NewReader(b)); err != nil {
		t.Fatal(err)
	}
}
