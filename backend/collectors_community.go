package main

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var pocRe = regexp.MustCompile(`(?i)\b(poc|proof[\s-]of[\s-]concept|exploit|cve-\d{4}-\d{4,})\b`)

type ghRepo struct {
	FullName    string   `json:"full_name"`
	Description string   `json:"description"`
	HTMLURL     string   `json:"html_url"`
	CreatedAt   string   `json:"created_at"`
	Topics      []string `json:"topics"`
}

func searchRepos(ctx context.Context, env *Env, queries []string, qualifier string) ([]Candidate, error) {
	return each(ctx, queries, func(q string) ([]Candidate, error) {
		u := "https://api.github.com/search/repositories?q=" + url.QueryEscape(q+qualifier) + "&sort=updated&per_page=100"
		var res struct {
			Items []ghRepo `json:"items"`
		}
		if _, err := env.F.GetJSON(ctx, u, githubHeaders(), &res); err != nil {
			return nil, err
		}
		var out []Candidate
		for _, r := range res.Items {
			summary := r.Description + " " + strings.Join(r.Topics, " ")
			c := Candidate{Item: EvidenceItem{
				ID: "gh-repo:" + shortHash(r.FullName), CVEID: extractCVE(r.FullName + " " + summary),
				Source: "github", ItemType: "repo", Title: r.FullName, Summary: summary,
				URL: r.HTMLURL, Published: day(r.CreatedAt),
			}}
			if pocRe.MatchString(r.FullName + " " + summary) {
				c.Item.Source, c.Item.ItemType, c.Item.HasPoC = "github-exploit", "exploit", true
				c.CVEs = allCVEs(r.FullName + " " + summary)
			}
			out = append(out, c)
		}
		return out, nil
	})
}

func collectGitHub(ctx context.Context, env *Env) ([]Candidate, error) {
	return searchRepos(ctx, env, env.Cfg.GitHubRepoQueries, " created:>="+env.Start.Format("2006-01-02"))
}

// collectGitHubExploits searches all history for exploit code.
func collectGitHubExploits(ctx context.Context, env *Env) ([]Candidate, error) {
	qualifier := ""
	if !env.ExploitStart.IsZero() {
		qualifier = " created:>=" + env.ExploitStart.Format("2006-01-02")
	}
	return searchRepos(ctx, env, env.Cfg.GitHubExploitQueries, qualifier)
}

// collectGitHubIssues finds security reports that never received an advisory.
func collectGitHubIssues(ctx context.Context, env *Env) ([]Candidate, error) {
	since := env.Start.Format("2006-01-02")
	return each(ctx, env.Cfg.GitHubIssueQueries, func(q string) ([]Candidate, error) {
		u := "https://api.github.com/search/issues?q=" + url.QueryEscape(q+" is:issue created:>="+since) + "&sort=created&per_page=100"
		var res struct {
			Items []struct {
				Title   string `json:"title"`
				Body    string `json:"body"`
				HTMLURL string `json:"html_url"`
				Created string `json:"created_at"`
			} `json:"items"`
		}
		if _, err := env.F.GetJSON(ctx, u, githubHeaders(), &res); err != nil {
			return nil, err
		}
		var out []Candidate
		for _, i := range res.Items {
			out = append(out, Candidate{Item: EvidenceItem{
				ID: "gh-issue:" + shortHash(i.HTMLURL), CVEID: extractCVE(i.Title + " " + i.Body),
				Source: "github-issue", ItemType: "news", Title: i.Title, Summary: i.Body,
				URL: i.HTMLURL, Published: day(i.Created),
			}})
		}
		return out, nil
	})
}

func collectHackerNews(ctx context.Context, env *Env) ([]Candidate, error) {
	return each(ctx, env.Cfg.HackerNewsQueries, func(q string) ([]Candidate, error) {
		v := url.Values{
			"query": {q}, "tags": {"story"}, "hitsPerPage": {"100"},
			"numericFilters": {fmt.Sprintf("created_at_i>%d", env.Start.Unix())},
		}
		var res struct {
			Hits []struct {
				ID    string `json:"objectID"`
				Title string `json:"title"`
				URL   string `json:"url"`
				Text  string `json:"story_text"`
				Date  string `json:"created_at"`
			} `json:"hits"`
		}
		if _, err := env.F.GetJSON(ctx, "https://hn.algolia.com/api/v1/search_by_date?"+v.Encode(), nil, &res); err != nil {
			return nil, err
		}
		var out []Candidate
		for _, h := range res.Hits {
			link := h.URL
			if link == "" {
				link = "https://news.ycombinator.com/item?id=" + h.ID
			}
			out = append(out, Candidate{Item: EvidenceItem{
				ID: "hn:" + h.ID, CVEID: extractCVE(h.Title + " " + h.Text), Source: "hackernews",
				ItemType: "news", Title: h.Title, Summary: h.Text, URL: link, Published: day(h.Date),
			}})
		}
		return out, nil
	})
}

type feedEntry struct {
	Title string `xml:"title"`
	Links []struct {
		Href string `xml:"href,attr"`
		Rel  string `xml:"rel,attr"`
		Text string `xml:",chardata"`
	} `xml:"link"`
	Description string `xml:"description"`
	Content     string `xml:"http://purl.org/rss/1.0/modules/content/ encoded"`
	Summary     string `xml:"summary"`
	Body        string `xml:"http://www.w3.org/2005/Atom content"`
	PubDate     string `xml:"pubDate"`
	Published   string `xml:"published"`
	Updated     string `xml:"updated"`
}

func parseFeedDate(s string) string {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC1123Z, time.RFC1123, time.RFC3339, "Mon, 2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04:05 MST", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format("2006-01-02")
		}
	}
	return ""
}

// parseFeed reads RSS 2.0 and Atom.
func parseFeed(data []byte, feed Feed, start time.Time) ([]Candidate, error) {
	var doc struct {
		XMLName xml.Name
		Items   []feedEntry `xml:"channel>item"`
		Entries []feedEntry `xml:"entry"`
	}
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	dec.Strict = false
	dec.Entity = xml.HTMLEntity
	dec.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%s: %w", feed.URL, err)
	}
	if n := doc.XMLName.Local; n != "rss" && n != "feed" {
		return nil, fmt.Errorf("%s: not an RSS or Atom feed (<%s>)", feed.URL, n)
	}
	itemType := feed.Type
	if itemType == "" {
		itemType = "news"
	}
	var out []Candidate
	for _, e := range append(doc.Items, doc.Entries...) {
		link := ""
		for _, l := range e.Links {
			if l.Rel == "" || l.Rel == "alternate" {
				if link = strings.TrimSpace(l.Href + l.Text); link != "" {
					break
				}
			}
		}
		date := ""
		for _, d := range []string{e.PubDate, e.Published, e.Updated} {
			if date = parseFeedDate(d); date != "" {
				break
			}
		}
		if link == "" || !inWindow(date, start) {
			continue
		}
		text := e.Description + " " + e.Content + " " + e.Summary + " " + e.Body
		out = append(out, Candidate{Item: EvidenceItem{
			ID: feed.Name + ":" + shortHash(link), CVEID: extractCVE(e.Title + " " + text),
			Source: feed.Name, ItemType: itemType, Title: e.Title, Summary: text,
			URL: link, Published: date,
		}})
	}
	return out, nil
}

func collectFeeds(ctx context.Context, env *Env) ([]Candidate, error) {
	return each(ctx, env.Cfg.Feeds, func(feed Feed) ([]Candidate, error) {
		// Google News ranks by relevance, so the window has to be part of the query.
		days := int(env.End.Sub(env.Start).Hours()/24 + 0.5)
		body, _, err := env.F.Do(ctx, http.MethodGet, strings.ReplaceAll(feed.URL, "{days}", strconv.Itoa(days)), nil, nil)
		if err != nil {
			return nil, err
		}
		return parseFeed(body, feed, env.Start)
	})
}
