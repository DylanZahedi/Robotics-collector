package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"
)

// The first run of a source goes far back; later runs only ask for what is new
// since that source last succeeded.
const (
	historySince  = "2016-01-01" // vulnerability sources
	researchSince = "2023-01-01" // papers: ten years would swamp the database
	recentDays    = 90           // news, repositories and discussions
	overlapDays   = 3            // sources index late; duplicates are merged anyway
)

var (
	historySources  = []string{"nvd", "kev", "cisa", "ghsa", "repo-advisories", "osv", "rvd", "euvd"}
	researchSources = []string{"arxiv", "openalex", "semanticscholar", "crossref", "huggingface", "dblp", "europepmc", "zenodo", "doaj"}
)

// State maps a source to the date of its last fully successful run.
type State map[string]string

func loadState(path string) (State, error) {
	s := State{}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return s, nil
}

func (s State) save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// start returns the beginning of the window for one source.
func (s State) start(source string, now time.Time, history, research string) (time.Time, error) {
	if last, err := time.Parse("2006-01-02", s[source]); err == nil {
		return last.AddDate(0, 0, -overlapDays), nil
	}
	switch {
	case slices.Contains(historySources, source):
		return time.Parse("2006-01-02", history)
	case slices.Contains(researchSources, source):
		return time.Parse("2006-01-02", research)
	}
	return now.AddDate(0, 0, -recentDays), nil
}

// full reports a backfill window, where result limits must be higher.
func (e *Env) full() bool { return e.End.Sub(e.Start) > 366*24*time.Hour }

// pages raises a page limit during a backfill.
func (e *Env) pages(normal int) int {
	if e.full() {
		return normal * 10
	}
	return normal
}
