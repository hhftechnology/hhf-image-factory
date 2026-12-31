package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxPollEntries = 5
const maxMetadata = 1 << 20
const maxArchive = 32 << 20
const maxPollRequests = 45

type PollPolicy struct {
	Schema  int         `json:"schema"`
	Entries []PollEntry `json:"entries"`
}
type PollEntry struct {
	Target     string `json:"target"`
	Repository string `json:"repository"`
	Adapter    string `json:"adapter"`
	TagPrefix  string `json:"tag_prefix"`
}
type PollLock struct {
	Version      string `json:"version"`
	SourceCommit string `json:"source_commit"`
	SourceSHA256 string `json:"source_sha256"`
}
type PollResult struct {
	Target           string    `json:"target"`
	Repository       string    `json:"repository"`
	Status           string    `json:"status"`
	Reason           string    `json:"reason"`
	ApprovalRequired bool      `json:"approval_required"`
	Current          PollLock  `json:"current"`
	Observed         *PollLock `json:"observed,omitempty"`
	Affected         []string  `json:"affected"`
	ChangeClass      string    `json:"change_class,omitempty"`
	ETag             string    `json:"etag,omitempty"`
}
type PollReport struct {
	Schema      int          `json:"schema"`
	DryRun      bool         `json:"dry_run"`
	Publishable bool         `json:"publishable"`
	Results     []PollResult `json:"results"`
}
type pollVersion [3]uint32

var numericVersion = regexp.MustCompile("^[0-9]+[.][0-9]+[.][0-9]+$")

func parsePollVersion(adapter, value string) (pollVersion, error) {
	var v pollVersion
	if len(value) > 32 || !numericVersion.MatchString(value) {
		return v, errors.New("malformed stable version")
	}
	p := strings.Split(value, ".")
	for i, s := range p {
		if adapter == "github-release-semver" && len(s) > 1 && s[0] == '0' {
			return v, errors.New("leading zero in SemVer")
		}
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return v, errors.New("version component out of range")
		}
		v[i] = uint32(n)
	}
	switch adapter {
	case "github-release-semver":
	case "github-release-calver":
		if len(p[0]) != 4 || len(p[1]) != 2 || len(p[2]) != 2 || v[0] < 1970 || v[0] > 9999 {
			return v, errors.New("invalid YYYY.MM.DD CalVer")
		}
		d := time.Date(int(v[0]), time.Month(v[1]), int(v[2]), 0, 0, 0, 0, time.UTC)
		if d.Year() != int(v[0]) || d.Month() != time.Month(v[1]) || d.Day() != int(v[2]) {
			return v, errors.New("invalid calendar date")
		}
	default:
		return v, errors.New("unsupported polling adapter")
	}
	return v, nil
}
func compareVersion(a, b pollVersion) int {
	for i := range a {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}
func decodePollPolicy(r io.Reader) (PollPolicy, error) {
	var p PollPolicy
	raw, err := io.ReadAll(io.LimitReader(r, maxMetadata+1))
	if err != nil {
		return p, fmt.Errorf("read poll policy: %w", err)
	}
	if len(raw) > maxMetadata {
		return p, errors.New("poll policy too large")
	}
	if err := validateJSON(raw); err != nil {
		return p, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, fmt.Errorf("decode poll policy: %w", err)
	}
	return p, nil
}
func validateJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	if err := scanJSON(d, 0); err != nil {
		return fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}
func validatePollPolicy(g *Graph, p PollPolicy) error {
	if g == nil || p.Schema != 1 || p.Entries == nil || len(p.Entries) > maxPollEntries {
		return errors.New("poll policy requires schema 1 and up to five explicit entries")
	}
	seen := map[string]bool{}
	for _, e := range p.Entries {
		n, ok := g.nodes[e.Target]
		if !ok || seen[e.Target] || n.Image.State == "blocked" || n.Target.State == "blocked" {
			return fmt.Errorf("%s: unknown, duplicate or blocked poll target", e.Target)
		}
		seen[e.Target] = true
		if !validSource(e.Repository) || !strings.HasPrefix(e.Repository, "https://github.com/") || strings.HasPrefix(strings.ToLower(e.Repository), "https://github.com/11notes/") || e.Repository != n.Image.Source {
			return fmt.Errorf("%s: repository not allowlisted by catalog", e.Target)
		}
		if e.TagPrefix != "" && e.TagPrefix != "v" {
			return fmt.Errorf("%s: unsupported tag prefix", e.Target)
		}
		if _, err := parsePollVersion(e.Adapter, n.Target.Version); err != nil {
			return fmt.Errorf("%s: invalid locked version: %w", e.Target, err)
		}
		if !commitPattern.MatchString(n.Target.SourceCommit) || !digestPattern.MatchString(n.Target.SourceSHA256) {
			return fmt.Errorf("%s: requires existing immutable source lock", e.Target)
		}
	}
	return nil
}

type pollHTTPError struct{ code int }

func (e pollHTTPError) Error() string { return fmt.Sprintf("upstream HTTP %d", e.code) }
func rateLimited(err error) bool {
	var e pollHTTPError
	return errors.As(err, &e) && (e.code == 429 || e.code == 403)
}

type pollFetcher struct {
	client   *http.Client
	requests int
}

func newPollFetcher(client *http.Client) *pollFetcher {
	if client == nil {
		// Explicit transport: do not inherit proxy credentials or environment proxy.
		client = &http.Client{Transport: &http.Transport{DisableCompression: true, MaxIdleConns: 4, IdleConnTimeout: 5 * time.Second, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second}}
	}
	copied := *client
	copied.Timeout = 15 * time.Second
	copied.Jar = nil
	copied.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return &pollFetcher{client: &copied}
}
func (f *pollFetcher) close() { f.client.CloseIdleConnections() }
func (f *pollFetcher) get(ctx context.Context, address string, limit int, accept string) ([]byte, string, error) {
	for attempt := 0; attempt < 2; attempt++ {
		if f.requests >= maxPollRequests {
			return nil, "", errors.New("poll request budget exhausted")
		}
		f.requests++
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, "", errors.New("invalid generated request")
		}
		// Addresses are generated exclusively from verified catalog repository and immutable refs.
		if req.URL.Scheme != "https" || req.URL.User != nil || req.URL.RawQuery != "" || (req.URL.Host != "api.github.com" && req.URL.Host != "codeload.github.com") {
			return nil, "", errors.New("upstream endpoint not allowed")
		}
		req.Header.Set("Accept", accept)
		req.Header.Set("User-Agent", "HHF-image-factory-readonly-poll/1")
		req.Header.Set("Accept-Encoding", "identity")
		if req.URL.Host == "api.github.com" {
			req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		}
		resp, err := f.client.Do(req)
		if err != nil {
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
			return nil, "", errors.New("upstream request failed or redirect refused")
		}
		if resp.StatusCode != http.StatusOK {
			status := resp.StatusCode
			if err := resp.Body.Close(); err != nil {
				return nil, "", errors.New("upstream response close failed")
			}
			if attempt == 0 && (status == 502 || status == 503 || status == 504) {
				continue
			}
			return nil, "", pollHTTPError{status}
		}
		if resp.ContentLength > int64(limit) {
			if err := resp.Body.Close(); err != nil {
				return nil, "", errors.New("upstream response close failed")
			}
			return nil, "", errors.New("upstream response exceeds size limit")
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
		closeErr := resp.Body.Close()
		if readErr != nil || closeErr != nil {
			return nil, "", errors.New("upstream response incomplete")
		}
		if len(data) == 0 || len(data) > limit {
			return nil, "", errors.New("empty or oversized upstream response")
		}
		etag := resp.Header.Get("ETag")
		if !validText(etag) {
			etag = ""
		}
		return data, etag, nil
	}
	return nil, "", errors.New("upstream request retries exhausted")
}

func (f *pollFetcher) json(ctx context.Context, address string, out any) (string, error) {
	data, etag, err := f.get(ctx, address, maxMetadata, "application/vnd.github+json")
	if err != nil {
		return "", err
	}
	if err := validateJSON(data); err != nil {
		return "", errors.New("malformed upstream JSON")
	}
	if err := json.Unmarshal(data, out); err != nil {
		return "", errors.New("invalid upstream JSON structure")
	}
	return etag, nil
}

type refObject struct {
	Type string `json:"type"`
	SHA  string `json:"sha"`
}

func (f *pollFetcher) resolveTag(ctx context.Context, api, tag string) (string, error) {
	var ref struct {
		Ref    string    `json:"ref"`
		Object refObject `json:"object"`
	}
	if _, err := f.json(ctx, api+"/git/ref/tags/"+tag, &ref); err != nil {
		return "", err
	}
	if ref.Ref != "refs/tags/"+tag {
		return "", errors.New("upstream ref does not match requested tag")
	}
	obj := ref.Object
	seen := map[string]bool{}
	for depth := 0; depth < 4; depth++ {
		if !commitPattern.MatchString(obj.SHA) || seen[obj.SHA] {
			return "", errors.New("invalid or cyclic git object")
		}
		seen[obj.SHA] = true
		if obj.Type == "commit" {
			return obj.SHA, nil
		}
		if obj.Type != "tag" {
			return "", errors.New("unsupported git object type")
		}
		var nested struct {
			SHA    string    `json:"sha"`
			Object refObject `json:"object"`
		}
		if _, err := f.json(ctx, api+"/git/tags/"+obj.SHA, &nested); err != nil {
			return "", err
		}
		if nested.SHA != obj.SHA {
			return "", errors.New("annotated tag object mismatch")
		}
		obj = nested.Object
	}
	return "", errors.New("annotated tag nesting exceeds limit")
}
func (f *pollFetcher) observe(ctx context.Context, e PollEntry) (PollLock, string, error) {
	var lock PollLock
	repo := strings.TrimPrefix(e.Repository, "https://github.com/")
	api := "https://api.github.com/repos/" + repo
	var release struct {
		Tag        string `json:"tag_name"`
		Draft      *bool  `json:"draft"`
		Prerelease *bool  `json:"prerelease"`
	}
	etag, err := f.json(ctx, api+"/releases/latest", &release)
	if err != nil {
		return lock, "", err
	}
	if release.Draft == nil || release.Prerelease == nil || *release.Draft || *release.Prerelease {
		return lock, etag, errors.New("latest release is draft, prerelease or lacks state")
	}
	if !strings.HasPrefix(release.Tag, e.TagPrefix) {
		return lock, etag, errors.New("release tag prefix mismatch")
	}
	lock.Version = strings.TrimPrefix(release.Tag, e.TagPrefix)
	if _, err := parsePollVersion(e.Adapter, lock.Version); err != nil {
		return lock, etag, err
	}
	lock.SourceCommit, err = f.resolveTag(ctx, api, release.Tag)
	if err != nil {
		return lock, etag, err
	}
	archive, _, err := f.get(ctx, "https://codeload.github.com/"+repo+"/tar.gz/"+lock.SourceCommit, maxArchive, "application/gzip")
	if err != nil {
		return lock, etag, err
	}
	lock.SourceSHA256 = fmt.Sprintf("sha256:%x", sha256.Sum256(archive))
	confirm, err := f.resolveTag(ctx, api, release.Tag)
	if err != nil {
		return lock, etag, err
	}
	if confirm != lock.SourceCommit {
		return lock, etag, errors.New("release tag moved during poll")
	}
	return lock, etag, nil
}
func impact(g *Graph, target string) []string {
	seen := map[string]bool{}
	stack := []string{target}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[id] {
			continue
		}
		seen[id] = true
		stack = append(stack, g.downstream[id]...)
	}
	result := []string{}
	for _, id := range g.order {
		if seen[id] {
			result = append(result, id)
		}
	}
	return result
}
func Poll(ctx context.Context, g *Graph, p PollPolicy, client *http.Client) (PollReport, error) {
	report := PollReport{Schema: 1, DryRun: true, Publishable: false, Results: []PollResult{}}
	if err := validatePollPolicy(g, p); err != nil {
		return report, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	f := newPollFetcher(client)
	defer f.close()
	entries := append([]PollEntry{}, p.Entries...)
	sort.Slice(entries, func(i, j int) bool { return entries[i].Target < entries[j].Target })
	stop := false
	for _, e := range entries {
		t := g.nodes[e.Target].Target
		old := PollLock{Version: t.Version, SourceCommit: t.SourceCommit, SourceSHA256: t.SourceSHA256}
		r := PollResult{Target: e.Target, Repository: e.Repository, Status: "hold", Reason: "poll stopped after rate limit", ApprovalRequired: true, Current: old, Affected: []string{}}
		if !stop {
			observed, etag, err := f.observe(ctx, e)
			r.ETag = etag
			if err != nil {
				r.Reason = err.Error()
				if rateLimited(err) {
					stop = true
				}
			} else {
				r.Observed = &observed
				a, err := parsePollVersion(e.Adapter, observed.Version)
				if err != nil {
					return report, err
				}
				b, err := parsePollVersion(e.Adapter, old.Version)
				if err != nil {
					return report, err
				}
				switch compareVersion(a, b) {
				case -1:
					r.Reason = "upstream version is older than locked version; no downgrade"
				case 0:
					if observed == old {
						r.Status = "no-op"
						r.Reason = "version, commit and archive checksum unchanged"
						r.ApprovalRequired = false
					} else {
						r.Reason = "same-version commit, tag or archive checksum drift"
					}
				case 1:
					r.Status = "proposal"
					r.Reason = "review new version and immutable archive checksum before recipe or lock changes"
					r.Affected = impact(g, e.Target)
					if e.Adapter == "github-release-calver" {
						r.ChangeClass = "calendar-release"
					} else if a[0] != b[0] {
						r.ChangeClass = "major"
					} else if a[1] != b[1] {
						r.ChangeClass = "minor"
					} else {
						r.ChangeClass = "patch"
					}
				}
			}
		}
		report.Results = append(report.Results, r)
	}
	return report, nil
}

func loadPollPolicy(path string) (PollPolicy, error) {
	f, err := os.Open(path)
	if err != nil {
		return PollPolicy{}, fmt.Errorf("open poll policy: %w", err)
	}
	p, decodeErr := decodePollPolicy(f)
	closeErr := f.Close()
	if decodeErr != nil {
		return p, decodeErr
	}
	if closeErr != nil {
		return p, fmt.Errorf("close poll policy: %w", closeErr)
	}
	return p, nil
}
