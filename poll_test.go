package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type fakeTransport func(*http.Request) (*http.Response, error)

func (f fakeTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func httpResult(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}

func pollFixture() (*Graph, PollPolicy) {
	c := fixture()
	c.Images[0].Source = "https://github.com/example/base"
	c.Images[0].Targets[0].Version = "1.2.3"
	c.Images[0].Targets[0].SourceSHA256 = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("archive")))
	g, err := Validate(c)
	if err != nil {
		panic(err)
	}
	return g, PollPolicy{Schema: 1, Entries: []PollEntry{{Target: "base/one", Repository: c.Images[0].Source, Adapter: "github-release-semver", TagPrefix: "v"}}}
}
func testPollClient(tag, commit, archive string, releaseStatus int) *http.Client {
	return &http.Client{Transport: fakeTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.Header.Get("Authorization") != "" {
			return nil, fmt.Errorf("invalid request")
		}
		switch {
		case r.URL.Host == "api.github.com" && r.URL.Path == "/repos/example/base/releases/latest":
			return httpResult(releaseStatus, fmt.Sprintf("{\"tag_name\":%q,\"draft\":false,\"prerelease\":false}", tag)), nil
		case r.URL.Host == "api.github.com" && r.URL.Path == "/repos/example/base/git/ref/tags/"+tag:
			return httpResult(200, fmt.Sprintf("{\"ref\":%q,\"object\":{\"type\":\"commit\",\"sha\":%q}}", "refs/tags/"+tag, commit)), nil
		case r.URL.Host == "codeload.github.com" && r.URL.Path == "/example/base/tar.gz/"+commit:
			return httpResult(200, archive), nil
		default:
			return nil, fmt.Errorf("unexpected endpoint %s", r.URL)
		}
	})}
}
func TestPollObservations(t *testing.T) {
	cases := []struct {
		name, tag, commit, archive, status string
		code                               int
	}{
		{"no-op", "v1.2.3", strings.Repeat("a", 40), "archive", "no-op", 200},
		{"patch", "v1.2.4", strings.Repeat("b", 40), "new archive", "proposal", 200},
		{"major", "v2.0.0", strings.Repeat("b", 40), "new archive", "proposal", 200},
		{"downgrade", "v1.2.2", strings.Repeat("a", 40), "archive", "hold", 200},
		{"same tag moved", "v1.2.3", strings.Repeat("b", 40), "archive", "hold", 200},
		{"same checksum changed", "v1.2.3", strings.Repeat("a", 40), "other", "hold", 200},
		{"invalid tag", "../../abc", strings.Repeat("a", 40), "archive", "hold", 200},
		{"pre-release", "v1.2.4-rc.1", strings.Repeat("a", 40), "archive", "hold", 200},
		{"invalid ref", "v1.2.4", "main", "archive", "hold", 200},
		{"rate limit", "v1.2.4", strings.Repeat("a", 40), "archive", "hold", 429},
		{"outage", "v1.2.4", strings.Repeat("a", 40), "archive", "hold", 503},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g, p := pollFixture()
			result, err := Poll(context.Background(), g, p, testPollClient(c.tag, c.commit, c.archive, c.code))
			if err != nil {
				t.Fatal(err)
			}
			if len(result.Results) != 1 || result.Results[0].Status != c.status {
				t.Fatalf("unexpected %+v", result)
			}
			if c.status == "proposal" {
				if result.Results[0].ApprovalRequired != true || strings.Join(result.Results[0].Affected, ",") != "base/one,app/one,base/two" {
					t.Fatalf("unsafe proposal %+v", result)
				}
				if result.Results[0].Observed.SourceSHA256 == "" {
					t.Fatal("no checksum")
				}
			}
			raw, _ := json.Marshal(result)
			if strings.Contains(string(raw), "publishable\":true") {
				t.Fatal("unsafe report")
			}
		})
	}
}
func TestPollPolicyRejectsArbitrarySource(t *testing.T) {
	g, p := pollFixture()
	p.Entries[0].Repository = "https://github.com/evil/elsewhere"
	_, err := Poll(context.Background(), g, p, testPollClient("v1.2.3", strings.Repeat("a", 40), "archive", 200))
	if err == nil {
		t.Fatal("source not in catalog accepted")
	}
}
func TestVersionAdapters(t *testing.T) {
	for _, x := range []string{"1.2", "01.2.3", "1.2.3-rc", "1.2.3+build", "4294967296.2.3"} {
		if _, err := parsePollVersion("github-release-semver", x); err == nil {
			t.Errorf("accepted %s", x)
		}
	}
	for _, x := range []string{"2026.02.30", "2026.13.1", "26.01.01"} {
		if _, err := parsePollVersion("github-release-calver", x); err == nil {
			t.Errorf("accepted %s", x)
		}
	}
	if _, err := parsePollVersion("github-release-calver", "2026.12.31"); err != nil {
		t.Fatal(err)
	}
}

func TestPollResponseBoundsAndRedirect(t *testing.T) {
	cases := []struct {
		name     string
		response *http.Response
	}{
		{"metadata too large", httpResult(200, strings.Repeat("x", maxMetadata+1))},
		{"duplicate metadata", httpResult(200, "{\"tag_name\":\"v1.2.3\",\"tag_name\":\"v1.2.4\",\"draft\":false,\"prerelease\":false}")},
		{"draft", httpResult(200, "{\"tag_name\":\"v1.2.4\",\"draft\":true,\"prerelease\":false}")},
		{"missing release state", httpResult(200, "{\"tag_name\":\"v1.2.4\"}")},
		{"redirect", func() *http.Response {
			r := httpResult(302, "redirect")
			r.Header.Set("Location", "https://example.com/unapproved")
			return r
		}()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: fakeTransport(func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.Host != "api.github.com" {
					t.Fatal("unexpected redirected request")
				}
				return tc.response, nil
			})}
			g, p := pollFixture()
			res, err := Poll(context.Background(), g, p, client)
			if err != nil {
				t.Fatal(err)
			}
			if res.Results[0].Status != "hold" || calls != 1 {
				t.Fatalf("unexpected result %+v calls %d", res, calls)
			}
		})
	}
}
func TestPollOversizedArchive(t *testing.T) {
	c := testPollClient("v1.2.4", strings.Repeat("b", 40), "archive", 200)
	transport := c.Transport
	c.Transport = fakeTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host == "codeload.github.com" {
			r := httpResult(200, "oversize")
			r.ContentLength = maxArchive + 1
			return r, nil
		}
		return transport.RoundTrip(req)
	})
	g, p := pollFixture()
	report, err := Poll(context.Background(), g, p, c)
	if err != nil {
		t.Fatal(err)
	}
	if report.Results[0].Status != "hold" || !strings.Contains(report.Results[0].Reason, "size") {
		t.Fatalf("%+v", report)
	}
}
func TestPollTagMovedDuringRead(t *testing.T) {
	c := testPollClient("v1.2.4", strings.Repeat("b", 40), "archive", 200)
	transport := c.Transport
	calls := 0
	c.Transport = fakeTransport(func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "/git/ref/tags/") {
			calls++
			if calls == 2 {
				return httpResult(200, fmt.Sprintf("{\"ref\":\"refs/tags/v1.2.4\",\"object\":{\"type\":\"commit\",\"sha\":%q}}", strings.Repeat("c", 40))), nil
			}
		}
		return transport.RoundTrip(req)
	})
	g, p := pollFixture()
	report, err := Poll(context.Background(), g, p, c)
	if err != nil {
		t.Fatal(err)
	}
	if report.Results[0].Status != "hold" || !strings.Contains(report.Results[0].Reason, "moved") {
		t.Fatalf("%+v", report)
	}
}
func TestPollPolicyDecode(t *testing.T) {
	for _, raw := range []string{
		"{\"schema\":1,\"schema\":1,\"entries\":[]}",
		"{\"schema\":1,\"entries\":[],\"extra\":true}",
		"{\"schema\":1,\"entries\":[]}{}",
	} {
		if _, err := decodePollPolicy(strings.NewReader(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	p, err := decodePollPolicy(strings.NewReader("{\"schema\":1,\"entries\":[]}"))
	if err != nil || p.Entries == nil {
		t.Fatalf("%+v %v", p, err)
	}
}
func TestPollRateLimitStopsBatch(t *testing.T) {
	calls := 0
	g, p := pollFixture()
	p.Entries = append(p.Entries, PollEntry{Target: "base/two", Repository: p.Entries[0].Repository, Adapter: p.Entries[0].Adapter, TagPrefix: "v"})
	c := &http.Client{Transport: fakeTransport(func(_ *http.Request) (*http.Response, error) { calls++; return httpResult(429, "limit"), nil })}
	report, err := Poll(context.Background(), g, p, c)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || len(report.Results) != 2 || report.Results[0].Status != "hold" || report.Results[1].Status != "hold" {
		t.Fatalf("calls %d %+v", calls, report)
	}
}
