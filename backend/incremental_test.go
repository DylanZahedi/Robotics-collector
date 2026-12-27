package main

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestFirstRunIsFullThenIncremental(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(filepath.Join(dir, "items.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	state := State{}
	first, _ := state.start("nvd", now, historySince, researchSince)
	paper, _ := state.start("arxiv", now, historySince, researchSince)
	if first.Format("2006-01-02") != historySince || paper.Format("2006-01-02") != researchSince {
		t.Fatalf("first run: %v %v", first, paper)
	}

	var got time.Time
	sources := []Source{
		{"nvd", func(_ context.Context, e *Env) ([]Candidate, error) { got = e.Start; return nil, nil }},
		{"kev", func(context.Context, *Env) ([]Candidate, error) { return nil, errors.New("down") }},
	}
	env := &Env{End: now, State: state, StatePath: filepath.Join(dir, "state.json"), Starts: map[string]time.Time{"nvd": first}}
	if err := runCollection(context.Background(), store, env, sources); err != nil {
		t.Fatal(err)
	}
	if !got.Equal(first) {
		t.Fatalf("source got window %v", got)
	}
	saved, err := loadState(env.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := saved.start("nvd", now, historySince, researchSince)
	if next.Format("2006-01-02") != "2026-12-24" {
		t.Fatalf("next run starts %v", next)
	}
	if _, ok := saved["kev"]; ok {
		t.Fatal("a failed source must not advance")
	}
}

func TestNVDBackfillHasNoDateFilter(t *testing.T) {
	now := time.Now()
	env := &Env{Start: now.AddDate(-10, 0, 0), End: now}
	if !env.full() || env.pages(5) != 50 {
		t.Fatal("ten years must count as a backfill")
	}
}
