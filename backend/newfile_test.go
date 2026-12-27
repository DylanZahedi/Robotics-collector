package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewFileHoldsOnlyToday(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.jsonl")
	s, err := NewStore(filepath.Join(t.TempDir(), "items.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	day1 := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	s.Upsert(EvidenceItem{ID: "a", CollectedAt: day1.Format(time.RFC3339)})

	lines := func(now time.Time) int {
		if err := s.saveNew(path, now); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(b), "\n")
	}
	if n := lines(day1); n != 1 {
		t.Fatalf("first run: %d", n)
	}
	s.Upsert(EvidenceItem{ID: "b", CollectedAt: day1.Add(time.Hour).Format(time.RFC3339)})
	if n := lines(day1.Add(2 * time.Hour)); n != 2 {
		t.Fatalf("same day: %d", n)
	}
	if n := lines(day1.AddDate(0, 0, 1)); n != 0 {
		t.Fatalf("next day without records: %d", n)
	}
}
