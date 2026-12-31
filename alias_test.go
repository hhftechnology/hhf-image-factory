package main

import (
	"strings"
	"testing"
)

func TestSourceOnlyDistributionAlias(t *testing.T) {
	c := fixture()
	c.Images[2].DistributionName = "neutral-package"
	c.Images[2].Targets = []Target{{Variant: "default", State: "pending", RecipeRepository: "hhftechnology/hhf-image-neutral-package"}}
	g, err := Validate(c)
	if err != nil {
		t.Fatal(err)
	}
	if g.nodes["pending/default"].Image.distributionName() != "neutral-package" {
		t.Fatal("canonical target lost")
	}
	for _, id := range []string{"pending/default", "neutral-package/default"} {
		if _, err := CandidatePlan(g, id); err == nil {
			t.Fatalf("source-only alias candidate enabled: %s", id)
		}
	}
	for _, alias := range []DistributionName{"base", "app", "pending", "hhf-image-other", "../other", "BAD"} {
		c.Images[2].DistributionName = alias
		if _, err := Validate(c); err == nil {
			t.Fatalf("invalid alias accepted: %s", alias)
		}
	}
	c.Images[2].DistributionName = "neutral-package"
	c.Images[2].Targets[0].RecipeRepository = "hhftechnology/hhf-image-pending"
	if _, err := Validate(c); err == nil {
		t.Fatal("canonical repository accepted for renamed distribution")
	}
	c.Images[2].Targets[0].RecipeRepository = "hhftechnology/hhf-image-neutral-package"
	c.Images = append(c.Images, Image{Slug: "other", DistributionName: "neutral-package", State: "pending", LicenseSignal: "MIT"})
	if _, err := Validate(c); err == nil {
		t.Fatal("duplicate alias accepted")
	}
}

func TestDistributionAliasExplicitJSONRejected(t *testing.T) {
	for _, value := range []string{"null", `""`, `"../foo"`, `"hhf-image-name"`, `"NAME"`, "true", "3"} {
		raw := `{"schema":1,"images":[{"slug":"sample","state":"pending","license_signal":"MIT","distribution_name":` + value + `}]}`
		if _, err := Decode(strings.NewReader(raw)); err == nil {
			t.Fatalf("invalid alias JSON accepted: %s", value)
		}
	}
}

func TestReadyDistributionAliasRefused(t *testing.T) {
	c := fixture()
	c.Images[0].DistributionName = "neutral-base"
	for i := range c.Images[0].Targets {
		c.Images[0].Targets[i].RecipeRepository = "hhftechnology/hhf-image-neutral-base"
	}
	if _, err := Validate(c); err == nil || !strings.Contains(err.Error(), "source-only") {
		t.Fatalf("ready alias not explicitly held: %v", err)
	}
	c.Images[0].State = "pending"
	if _, err := Validate(c); err == nil || !strings.Contains(err.Error(), "source-only") {
		t.Fatalf("ready target alias not explicitly held: %v", err)
	}
}
