package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestCandidatePlanDoesNotActivateDownstream(t *testing.T) {
	c := fixture()
	c.Images[2].Targets = []Target{{Variant: "one", State: "pending", Dependencies: []string{"base/one"}}}
	g, err := Validate(c)
	if err != nil {
		t.Fatal(err)
	}
	p, err := CandidatePlan(g, "base/one")
	if err != nil || len(p.Targets) != 1 || p.Targets[0].ID != "base/one" {
		t.Fatalf("candidate %v %v", p, err)
	}
	p, err = CandidatePlan(g, "base/two")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, target := range p.Targets {
		ids = append(ids, target.ID)
	}
	if !reflect.DeepEqual(ids, []string{"base/one", "app/one", "base/two"}) {
		t.Fatalf("unexpected prerequisite order %v", ids)
	}
	for _, invalid := range []string{"pending/one", "missing/one", "base/one,base/two", "../one", ""} {
		if _, err := CandidatePlan(g, invalid); err == nil {
			t.Fatalf("accepted %q", invalid)
		}
	}
}

func TestCandidatePlanRefusesPendingPrerequisite(t *testing.T) {
	c := fixture()
	c.Images[0].Targets[0].State = "pending"
	g, err := Validate(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CandidatePlan(g, "app/one"); err == nil || !strings.Contains(err.Error(), "base/one is not ready") {
		t.Fatalf("expected prerequisite refusal, got %v", err)
	}
}

func TestUnknownOfficialSourceOnlyPending(t *testing.T) {
	c := fixture()
	c.Images[2].Source = ""
	if _, err := Validate(c); err != nil {
		t.Fatalf("pending inventory without discovered source rejected: %v", err)
	}
	c.Images[0].Source = ""
	if _, err := Validate(c); err == nil {
		t.Fatal("ready image without an official source accepted")
	}
}
