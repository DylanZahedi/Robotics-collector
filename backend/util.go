package main

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
)

func extractCVE(text string) string {
	return strings.ToUpper(cveExtractRe.FindString(text))
}

func canonicalArxivID(raw string) string {
	if m := arxivExtractRe.FindStringSubmatch(raw); len(m) > 1 {
		return "arxiv:" + m[1]
	}
	return ""
}

func shortHash(input string) string {
	h := sha1.Sum([]byte(strings.ToLower(strings.TrimSpace(input))))
	return hex.EncodeToString(h[:])[:14]
}

// paperID gives the same ID to one paper found through different indexes.
func paperID(source, arxiv, doi, fallback string) string {
	if arxiv != "" {
		if id := canonicalArxivID("arxiv:" + arxiv); id != "" {
			return id
		}
	}
	doi = strings.TrimPrefix(strings.ToLower(doi), "https://doi.org/")
	if id := canonicalArxivID(doi); id != "" {
		return id
	}
	if doi != "" {
		return "doi:" + doi
	}
	return source + ":" + shortHash(fallback)
}

func day(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

// inWindow reports whether an ISO date is on or after start. Unknown dates pass.
func inWindow(date string, start time.Time) bool {
	return date == "" || day(date) >= start.Format("2006-01-02")
}

func headline(text string) string {
	line, _, _ := strings.Cut(text, ". ")
	if r := []rune(line); len(r) > 140 {
		return string(r[:140])
	}
	return line
}

// each runs fn for every query and keeps going after failures.
func each[T any](ctx context.Context, queries []T, fn func(T) ([]Candidate, error)) ([]Candidate, error) {
	setSteps(ctx, len(queries))
	var out []Candidate
	var messages []string
	failures := 0
	for _, q := range queries {
		c, err := fn(q)
		step(ctx)
		out = append(out, c...)
		if err != nil {
			failures++
			if m := err.Error(); len(messages) < 5 && !slices.Contains(messages, m) {
				messages = append(messages, m)
			}
		}
	}
	if failures > 0 {
		return out, fmt.Errorf("%d of %d queries failed:\n    %s", failures, len(queries), strings.Join(messages, "\n    "))
	}
	return out, nil
}
