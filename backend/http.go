package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxBody    = 64 << 20
	maxRetries = 3
)

// userAgent identifies the collector; set CONTACT_EMAIL so API operators can reach you.
func userAgent() string {
	ua := "robotics-security-collector/5.0"
	if mail := os.Getenv("CONTACT_EMAIL"); mail != "" {
		ua += " (mailto:" + mail + ")"
	}
	return ua
}

// HTTPError is a non-200 answer.
type HTTPError struct {
	URL  string
	Code int
}

func (e *HTTPError) Error() string { return fmt.Sprintf("%s: HTTP %d", e.URL, e.Code) }

// Fetcher is a small HTTP client with per-host pacing, retries and status checks.
type Fetcher struct {
	client *http.Client
	mu     sync.Mutex
	next   map[string]time.Time
	// pace returns the minimum interval between two requests to a host.
	pace    func(u *url.URL) time.Duration
	backoff time.Duration
}

func NewFetcher() *Fetcher {
	return &Fetcher{
		client:  &http.Client{Timeout: 180 * time.Second},
		next:    map[string]time.Time{},
		pace:    defaultPace,
		backoff: 5 * time.Second,
	}
}

func defaultPace(u *url.URL) time.Duration {
	switch u.Host {
	case "services.nvd.nist.gov":
		if os.Getenv("NVD_API_KEY") != "" {
			return 800 * time.Millisecond
		}
		return 6500 * time.Millisecond
	case "export.arxiv.org":
		return 3500 * time.Millisecond
	case "api.semanticscholar.org":
		return 1500 * time.Millisecond
	case "api.github.com":
		if strings.HasPrefix(u.Path, "/search/") {
			if os.Getenv("GITHUB_TOKEN") != "" {
				return 2500 * time.Millisecond
			}
			return 7 * time.Second
		}
		return 500 * time.Millisecond
	default:
		return 300 * time.Millisecond
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func (f *Fetcher) wait(ctx context.Context, u *url.URL) error {
	f.mu.Lock()
	now := time.Now()
	at := f.next[u.Host]
	if at.Before(now) {
		at = now
	}
	f.next[u.Host] = at.Add(f.pace(u))
	f.mu.Unlock()
	return sleepCtx(ctx, at.Sub(now))
}

// Do performs the request and returns body and headers of a 200 response.
func (f *Fetcher) Do(ctx context.Context, method, rawURL string, payload []byte, headers map[string]string) ([]byte, http.Header, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, nil, err
	}
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if err := f.wait(ctx, u); err != nil {
			return nil, nil, errors.Join(err, lastErr)
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, bytes.NewReader(payload))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("User-Agent", userAgent())
		for k, v := range headers {
			if v != "" {
				req.Header.Set(k, v)
			}
		}
		delay := f.backoff << attempt
		resp, err := f.client.Do(req)
		if err != nil {
			lastErr = err
		} else {
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
			resp.Body.Close()
			switch {
			case resp.StatusCode == http.StatusOK && readErr == nil:
				return body, resp.Header, nil
			case readErr != nil:
				lastErr = readErr
			default:
				lastErr = &HTTPError{u.Host + u.Path, resp.StatusCode}
				rateLimited := resp.StatusCode == http.StatusTooManyRequests ||
					(resp.StatusCode == http.StatusForbidden && (resp.Header.Get("Retry-After") != "" || resp.Header.Get("X-RateLimit-Remaining") == "0"))
				if !rateLimited && resp.StatusCode < 500 {
					return nil, nil, lastErr
				}
				if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil {
					delay = min(time.Duration(s)*time.Second, 2*time.Minute)
				}
			}
		}
		if attempt < maxRetries {
			if err := sleepCtx(ctx, delay); err != nil {
				return nil, nil, errors.Join(err, lastErr)
			}
		}
	}
	return nil, nil, lastErr
}

func (f *Fetcher) GetJSON(ctx context.Context, rawURL string, headers map[string]string, v any) (http.Header, error) {
	body, hdr, err := f.Do(ctx, http.MethodGet, rawURL, nil, headers)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, v); err != nil {
		return nil, fmt.Errorf("decode %s: %w", rawURL, err)
	}
	return hdr, nil
}
