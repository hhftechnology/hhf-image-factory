package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: factory validate|plan|candidate|poll --catalog <file> [--changed <slug/variant,...>]")
	}
	action := args[0]
	if action != "validate" && action != "plan" && action != "candidate" && action != "poll" {
		return fmt.Errorf("unknown command %q", action)
	}
	flags := flag.NewFlagSet(action, flag.ContinueOnError)
	flags.SetOutput(stderr)
	catalog := flags.String("catalog", "", "catalog JSON file")
	var changed *string
	var policy *string
	var policyOnly *bool
	if action == "poll" {
		policy = flags.String("policy", "", "reviewed poll policy JSON")
		policyOnly = flags.Bool("validate-only", false, "validate poll policy without network")
	}
	if action == "plan" || action == "candidate" {
		changed = flags.String("changed", "", "comma-separated changed target IDs")
	}
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *catalog == "" || flags.NArg() != 0 {
		return errors.New("require --catalog and no positional arguments")
	}
	f, err := os.Open(*catalog)
	if err != nil {
		return fmt.Errorf("open catalog: %w", err)
	}
	c, decodeErr := Decode(f)
	closeErr := f.Close()
	if decodeErr != nil {
		return decodeErr
	}
	if closeErr != nil {
		return fmt.Errorf("close catalog: %w", closeErr)
	}
	g, err := Validate(c)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetIndent("", "  ")
	if action == "poll" {
		if *policy == "" {
			return errors.New("poll requires --policy")
		}
		spec, err := loadPollPolicy(*policy)
		if err != nil {
			return err
		}
		if *policyOnly {
			if err := validatePollPolicy(g, spec); err != nil {
				return err
			}
			return encoder.Encode(map[string]int{"schema": 1, "poll_entries": len(spec.Entries)})
		}
		report, err := Poll(context.Background(), g, spec, nil)
		if err != nil {
			return err
		}
		if err := encoder.Encode(report); err != nil {
			return fmt.Errorf("write poll report: %w", err)
		}
		return nil
	}
	if action == "validate" {
		summary := struct {
			Schema       int `json:"schema"`
			Images       int `json:"images"`
			Targets      int `json:"targets"`
			ReadyTargets int `json:"ready_targets"`
		}{Schema: 1, Images: len(c.Images), Targets: len(g.nodes)}
		for _, n := range g.nodes {
			if n.Target.State == "ready" {
				summary.ReadyTargets++
			}
		}
		if err := encoder.Encode(summary); err != nil {
			return fmt.Errorf("write validation summary: %w", err)
		}
		return nil
	}
	var p PlanOutput
	if action == "candidate" {
		p, err = CandidatePlan(g, *changed)
	} else {
		p, err = Plan(g, strings.Split(*changed, ","))
	}
	if err != nil {
		return err
	}
	if err := encoder.Encode(p); err != nil {
		return fmt.Errorf("write plan: %w", err)
	}
	return nil
}
func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
