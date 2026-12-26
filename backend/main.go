package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Candidate is a raw record from a source, before relevance filtering.
type Candidate struct {
	Item    EvidenceItem
	CPEs    []string
	Trusted bool     // from a known robotics package or repository
	CVEs    []string // all CVEs an exploit covers
}

// Env is what every collector receives.
type Env struct {
	F          *Fetcher
	Cfg        Config
	Start, End time.Time
	// ExploitStart is separate: an old public exploit still matters.
	ExploitStart time.Time
	Enrich       bool // look up PoCs and EPSS for stored CVEs
}

// Source is one collector. It may return partial results together with an error.
type Source struct {
	Name    string
	Collect func(context.Context, *Env) ([]Candidate, error)
}

var allSources = []Source{
	{"nvd", collectNVD},
	{"kev", collectKEV},
	{"cisa", collectCISA},
	{"ghsa", collectGHSA},
	{"repo-advisories", collectRepoAdvisories},
	{"osv", collectOSV},
	{"exploit-db", collectExploitDB},
	{"rvd", collectRVD},
	{"euvd", collectEUVD},
	{"metasploit", collectMetasploit},
	{"nuclei", collectNuclei},
	{"github-exploits", collectGitHubExploits},
	{"github-issues", collectGitHubIssues},
	{"dblp", collectDBLP},
	{"europepmc", collectEuropePMC},
	{"zenodo", collectZenodo},
	{"doaj", collectDOAJ},
	{"arxiv", collectArxiv},
	{"openalex", collectOpenAlex},
	{"semanticscholar", collectSemanticScholar},
	{"crossref", collectCrossref},
	{"huggingface", collectHuggingFace},
	{"github", collectGitHub},
	{"hackernews", collectHackerNews},
	{"feeds", collectFeeds},
}

type sourceResult struct {
	name  string
	items []Candidate
	err   error
}

func selectSources(only, skip string) ([]Source, error) {
	known := map[string]bool{}
	for _, s := range allSources {
		known[s.Name] = true
	}
	parse := func(list string) (map[string]bool, error) {
		m := map[string]bool{}
		for _, n := range strings.Split(list, ",") {
			if n = strings.TrimSpace(n); n == "" {
				continue
			}
			if !known[n] {
				return nil, fmt.Errorf("unknown source %q", n)
			}
			m[n] = true
		}
		return m, nil
	}
	o, err := parse(only)
	if err != nil {
		return nil, err
	}
	s, err := parse(skip)
	if err != nil {
		return nil, err
	}
	var out []Source
	for _, src := range allSources {
		if (len(o) == 0 || o[src.Name]) && !s[src.Name] {
			out = append(out, src)
		}
	}
	return out, nil
}

func runCollection(ctx context.Context, store *Store, env *Env, sources []Source) error {
	results := make([]sourceResult, len(sources))
	var wg sync.WaitGroup
	progress := NewProgress(os.Stdout, len(sources))
	fmt.Printf("Collecting from %d sources; status every 10s.\n", len(sources))
	stop := progress.Watch(10 * time.Second)
	for i, src := range sources {
		wg.Add(1)
		ctx, t := progress.Start(ctx, src.Name)
		go func() {
			defer wg.Done()
			items, err := src.Collect(ctx, env)
			t.Finish(len(items), err)
			results[i] = sourceResult{src.Name, items, err}
		}()
	}
	wg.Wait()
	stop()

	// Advisory and CVE sources go first so they own the CVE record; KEV then marks it.
	failed := 0
	fmt.Printf("\n%-18s %8s %8s %8s\n", "source", "fetched", "relevant", "new")
	for _, r := range results {
		relevant, added := 0, 0
		for _, c := range r.items {
			item := c.Item
			// The KEV collector returns the whole catalogue; only recent entries become new records.
			if r.name == "kev" && !inWindow(item.Published, env.Start) {
				continue
			}
			if !EvaluateAndEnrich(&item, c.CPEs, c.Trusted) {
				continue
			}
			relevant++
			if store.Upsert(item) {
				added++
			}
		}
		fmt.Printf("%-18s %8d %8d %8d\n", r.name, len(r.items), relevant, added)
		if r.err != nil {
			fmt.Fprintf(os.Stderr, "  [warn] %s: %v\n", r.name, r.err)
			if len(r.items) == 0 {
				failed++
			}
		}
	}
	fmt.Println()

	// After every source has been stored, flag records whose CVE is actively exploited.
	for _, r := range results {
		if r.name != "kev" {
			continue
		}
		for _, c := range r.items {
			store.MarkKnownExploited(c.Item.CVEID)
		}
	}

	// Link exploits from the indexes and PoC repositories to CVE records.
	for _, r := range results {
		for _, c := range r.items {
			for _, cve := range c.CVEs {
				store.AddExploit(cve, c.Item.URL)
			}
		}
	}
	if env.Enrich {
		fmt.Println("Looking up PoCs and EPSS scores...")
		p := NewProgress(os.Stdout, 1)
		ctx, t := p.Start(ctx, "enrich")
		stop := p.Watch(10 * time.Second)
		err := enrich(ctx, store, env)
		stop()
		t.Finish(len(store.CVEs()), err)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[warn] enrichment: %v\n", err)
		}
	}

	if err := store.Save(); err != nil {
		return err
	}
	if len(sources) > 0 && failed == len(sources) {
		return fmt.Errorf("every source failed")
	}
	return nil
}

func main() {
	days := flag.Int("days", 30, "collection window in days")
	dbPath := flag.String("db", filepath.Join("..", "data", "items.jsonl"), "database file (JSONL)")
	exploitDays := flag.Int("exploit-days", 0, "window for exploit indexes, 0 = all history")
	noEnrich := flag.Bool("no-enrich", false, "skip PoC and EPSS lookups")
	cfgPath := flag.String("config", "", "sources config file (default: built-in sources.json)")
	only := flag.String("only", "", "comma-separated sources to run")
	skip := flag.String("skip", "", "comma-separated sources to skip")
	envPath := flag.String("env", ".env", "file with API keys (KEY=value lines)")
	timeout := flag.Duration("timeout", 90*time.Minute, "overall time limit")
	list := flag.Bool("list", false, "list sources and exit")
	flag.Parse()

	if *list {
		names := make([]string, 0, len(allSources))
		for _, s := range allSources {
			names = append(names, s.Name)
		}
		sort.Strings(names)
		fmt.Println(strings.Join(names, "\n"))
		return
	}

	fail := func(err error) {
		fmt.Fprintf(os.Stderr, "[error] %v\n", err)
		os.Exit(1)
	}
	if err := loadEnvFile(*envPath); err != nil {
		fail(err)
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		fail(err)
	}
	sources, err := selectSources(*only, *skip)
	if err != nil {
		fail(err)
	}
	store, err := NewStore(*dbPath)
	if err != nil {
		fail(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	end := time.Now().UTC()
	env := &Env{F: NewFetcher(), Cfg: cfg, Start: end.AddDate(0, 0, -*days), End: end, Enrich: !*noEnrich}
	if *exploitDays > 0 {
		env.ExploitStart = end.AddDate(0, 0, -*exploitDays)
	}

	if err := runCollection(ctx, store, env, sources); err != nil {
		fail(err)
	}
}
