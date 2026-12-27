package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
)

//go:embed sources.json
var defaultConfig []byte

// Config lists the queries, packages and feeds to collect. Edit sources.json to add more.
type Config struct {
	NVDKeywords            []string     `json:"nvd_keywords"`
	NVDCVEIDs              []string     `json:"nvd_cve_ids"`
	ArxivQueries           []string     `json:"arxiv_queries"`
	OpenAlexQueries        []string     `json:"openalex_queries"`
	SemanticScholarQueries []string     `json:"semanticscholar_queries"`
	CrossrefQueries        []string     `json:"crossref_queries"`
	HuggingFaceQueries     []string     `json:"huggingface_queries"`
	GitHubRepoQueries      []string     `json:"github_repo_queries"`
	GitHubAdvisoryPackages []string     `json:"github_advisory_packages"`
	OSVPackages            []OSVPackage `json:"osv_packages"`
	GitHubWatchRepos       []string     `json:"github_watch_repos"`
	HackerNewsQueries      []string     `json:"hackernews_queries"`
	Feeds                  []Feed       `json:"feeds"`
	GitHubExploitQueries   []string     `json:"github_exploit_queries"`
	GitHubIssueQueries     []string     `json:"github_issue_queries"`
	EUVDQueries            []string     `json:"euvd_queries"`
	DBLPQueries            []string     `json:"dblp_queries"`
	EuropePMCQueries       []string     `json:"europepmc_queries"`
	ZenodoQueries          []string     `json:"zenodo_queries"`
	DOAJQueries            []string     `json:"doaj_queries"`
}

type OSVPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type Feed struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	Type string `json:"type,omitempty"` // item type, default "news"
}

func loadConfig(path string) (Config, error) {
	data := defaultConfig
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return Config{}, err
		}
		data = b
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("parse config: %w", err)
	}
	return c, nil
}
