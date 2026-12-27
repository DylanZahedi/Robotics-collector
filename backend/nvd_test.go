package main

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNVDListedCVEAndExploitReference(t *testing.T) {
	f := NewFetcher()
	f.pace = func(*url.URL) time.Duration { return 0 }
	var asked []string
	f.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		asked = append(asked, r.URL.RawQuery)
		body := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2025-35027","published":"2025-09-26T00:00:00",
			"descriptions":[{"lang":"en","value":"Unitree Go2 command injection"}],
			"references":[{"url":"https://example.org/poc","tags":["Exploit"]},{"url":"https://example.org/note","tags":[]}]}}]}`
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	now := time.Now()
	env := &Env{F: f, Cfg: Config{NVDCVEIDs: []string{"CVE-2025-35027"}}, Start: now.AddDate(0, 0, -30), End: now}
	got, err := collectNVD(context.Background(), env)
	if err != nil || len(got) != 1 {
		t.Fatalf("got %d, err %v", len(got), err)
	}
	c := got[0]
	if !c.Trusted || !c.Item.HasPoC || len(c.Item.Exploits) != 1 {
		t.Fatalf("unexpected candidate: %+v", c)
	}
	if len(asked) != 1 || asked[0] != "cveId=CVE-2025-35027" {
		t.Fatalf("queries: %v", asked)
	}
}
