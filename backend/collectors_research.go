package main

import (
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
)

const maxPages = 5

func paper(id, source, title, abstract, link, published string) Candidate {
	return Candidate{Item: EvidenceItem{
		ID: id, CVEID: extractCVE(title + " " + abstract), Source: source, ItemType: "paper",
		Title: strings.Join(strings.Fields(title), " "), Summary: strings.TrimSpace(abstract),
		URL: strings.TrimSpace(link), Published: day(published),
	}}
}

type arxivFeed struct {
	Entries []struct {
		ID        string `xml:"id"`
		Title     string `xml:"title"`
		Summary   string `xml:"summary"`
		Published string `xml:"published"`
	} `xml:"entry"`
}

func collectArxiv(ctx context.Context, env *Env) ([]Candidate, error) {
	window := fmt.Sprintf("submittedDate:[%s0000 TO %s2359]", env.Start.Format("20060102"), env.End.Format("20060102"))
	return each(ctx, env.Cfg.ArxivQueries, func(q string) ([]Candidate, error) {
		var out []Candidate
		const size = 200
		for page := 0; page < env.pages(maxPages); page++ {
			v := url.Values{
				"search_query": {"(" + q + ") AND " + window},
				"sortBy":       {"submittedDate"}, "sortOrder": {"descending"},
				"start": {strconv.Itoa(page * size)}, "max_results": {strconv.Itoa(size)},
			}
			body, _, err := env.F.Do(ctx, http.MethodGet, "https://export.arxiv.org/api/query?"+v.Encode(), nil, nil)
			if err != nil {
				return out, err
			}
			var feed arxivFeed
			if err := xml.Unmarshal(body, &feed); err != nil {
				return out, err
			}
			for _, e := range feed.Entries {
				if !inWindow(e.Published, env.Start) {
					continue
				}
				id := canonicalArxivID(e.ID)
				if id == "" {
					id = "arxiv:" + shortHash(e.ID)
				}
				out = append(out, paper(id, "arxiv", e.Title, e.Summary, e.ID, e.Published))
			}
			if len(feed.Entries) < size {
				break
			}
		}
		return out, nil
	})
}

// invertedToText rebuilds an abstract from OpenAlex's word -> positions index.
func invertedToText(index map[string][]int) string {
	type word struct {
		pos int
		w   string
	}
	var words []word
	for w, positions := range index {
		for _, p := range positions {
			words = append(words, word{p, w})
		}
	}
	sort.Slice(words, func(i, j int) bool { return words[i].pos < words[j].pos })
	parts := make([]string, len(words))
	for i, w := range words {
		parts[i] = w.w
	}
	return strings.Join(parts, " ")
}

func collectOpenAlex(ctx context.Context, env *Env) ([]Candidate, error) {
	// The key goes in a header so it never shows up in error messages.
	headers := map[string]string{}
	if key := os.Getenv("OPENALEX_API_KEY"); key != "" {
		headers["Authorization"] = "Bearer " + key
	}
	return each(ctx, env.Cfg.OpenAlexQueries, func(q string) ([]Candidate, error) {
		var out []Candidate
		cursor := "*"
		for page := 0; page < env.pages(maxPages) && cursor != ""; page++ {
			v := url.Values{
				"search":   {q},
				"filter":   {"from_publication_date:" + env.Start.Format("2006-01-02")},
				"per_page": {"100"}, "cursor": {cursor},
			}
			var res struct {
				Meta struct {
					Next string `json:"next_cursor"`
				} `json:"meta"`
				Results []struct {
					ID       string           `json:"id"`
					DOI      string           `json:"doi"`
					Title    string           `json:"title"`
					Date     string           `json:"publication_date"`
					Abstract map[string][]int `json:"abstract_inverted_index"`
				} `json:"results"`
			}
			if _, err := env.F.GetJSON(ctx, "https://api.openalex.org/works?"+v.Encode(), headers, &res); err != nil {
				return out, err
			}
			for _, w := range res.Results {
				out = append(out, paper(paperID("openalex", "", w.DOI, w.ID), "openalex",
					w.Title, invertedToText(w.Abstract), w.ID, w.Date))
			}
			cursor = res.Meta.Next
		}
		return out, nil
	})
}

func collectSemanticScholar(ctx context.Context, env *Env) ([]Candidate, error) {
	headers := map[string]string{"x-api-key": os.Getenv("S2_API_KEY")}
	return each(ctx, env.Cfg.SemanticScholarQueries, func(q string) ([]Candidate, error) {
		var out []Candidate
		token := ""
		for page := 0; page < env.pages(maxPages); page++ {
			v := url.Values{
				"query":                 {q},
				"fields":                {"title,abstract,url,publicationDate,externalIds"},
				"publicationDateOrYear": {env.Start.Format("2006-01-02") + ":"},
			}
			if token != "" {
				v.Set("token", token)
			}
			var res struct {
				Token string `json:"token"`
				Data  []struct {
					PaperID  string         `json:"paperId"`
					Title    string         `json:"title"`
					Abstract string         `json:"abstract"`
					URL      string         `json:"url"`
					Date     string         `json:"publicationDate"`
					IDs      map[string]any `json:"externalIds"`
				} `json:"data"`
			}
			if _, err := env.F.GetJSON(ctx, "https://api.semanticscholar.org/graph/v1/paper/search/bulk?"+v.Encode(), headers, &res); err != nil {
				return out, err
			}
			for _, p := range res.Data {
				arxiv, _ := p.IDs["ArXiv"].(string)
				doi, _ := p.IDs["DOI"].(string)
				out = append(out, paper(paperID("s2", arxiv, doi, p.PaperID), "semanticscholar",
					p.Title, p.Abstract, p.URL, p.Date))
			}
			if token = res.Token; token == "" {
				break
			}
		}
		return out, nil
	})
}

func collectCrossref(ctx context.Context, env *Env) ([]Candidate, error) {
	return each(ctx, env.Cfg.CrossrefQueries, func(q string) ([]Candidate, error) {
		v := url.Values{
			"query.bibliographic": {q}, "rows": {"100"},
			"filter": {"from-pub-date:" + env.Start.Format("2006-01-02")},
		}
		var res struct {
			Message struct {
				Items []struct {
					DOI      string   `json:"DOI"`
					Title    []string `json:"title"`
					Abstract string   `json:"abstract"`
					URL      string   `json:"URL"`
					Issued   struct {
						Parts [][]int `json:"date-parts"`
					} `json:"issued"`
				} `json:"items"`
			} `json:"message"`
		}
		if _, err := env.F.GetJSON(ctx, "https://api.crossref.org/works?"+v.Encode(), nil, &res); err != nil {
			return nil, err
		}
		var out []Candidate
		for _, w := range res.Message.Items {
			if len(w.Title) == 0 {
				continue
			}
			date := ""
			if p := w.Issued.Parts; len(p) > 0 && len(p[0]) == 3 {
				date = fmt.Sprintf("%04d-%02d-%02d", p[0][0], p[0][1], p[0][2])
			}
			out = append(out, paper(paperID("crossref", "", w.DOI, w.URL), "crossref", w.Title[0], w.Abstract, w.URL, date))
		}
		return out, nil
	})
}

func collectHuggingFace(ctx context.Context, env *Env) ([]Candidate, error) {
	return each(ctx, env.Cfg.HuggingFaceQueries, func(q string) ([]Candidate, error) {
		var res []struct {
			Paper struct {
				ID      string `json:"id"` // arXiv id
				Title   string `json:"title"`
				Summary string `json:"summary"`
				Date    string `json:"publishedAt"`
			} `json:"paper"`
		}
		if _, err := env.F.GetJSON(ctx, "https://huggingface.co/api/papers/search?q="+url.QueryEscape(q), nil, &res); err != nil {
			return nil, err
		}
		var out []Candidate
		for _, r := range res {
			p := r.Paper
			if inWindow(p.Date, env.Start) {
				out = append(out, paper(paperID("hf", p.ID, "", p.ID), "huggingface",
					p.Title, p.Summary, "https://huggingface.co/papers/"+p.ID, p.Date))
			}
		}
		return out, nil
	})
}

func collectDBLP(ctx context.Context, env *Env) ([]Candidate, error) {
	return each(ctx, env.Cfg.DBLPQueries, func(q string) ([]Candidate, error) {
		var res struct {
			Result struct {
				Hits struct {
					Hit []struct {
						Info struct {
							Title string `json:"title"`
							Year  string `json:"year"`
							DOI   string `json:"doi"`
							URL   string `json:"url"`
						} `json:"info"`
					} `json:"hit"`
				} `json:"hits"`
			} `json:"result"`
		}
		if _, err := env.F.GetJSON(ctx, "https://dblp.org/search/publ/api?format=json&h=300&q="+url.QueryEscape(q), nil, &res); err != nil {
			return nil, err
		}
		var out []Candidate
		for _, h := range res.Result.Hits.Hit {
			p := h.Info
			// DBLP only gives the year.
			if p.Year >= env.Start.Format("2006") {
				out = append(out, paper(paperID("dblp", "", p.DOI, p.URL), "dblp", p.Title, "", p.URL, p.Year))
			}
		}
		return out, nil
	})
}

func collectEuropePMC(ctx context.Context, env *Env) ([]Candidate, error) {
	window := " AND FIRST_PDATE:[" + env.Start.Format("2006-01-02") + " TO " + env.End.Format("2006-01-02") + "]"
	return each(ctx, env.Cfg.EuropePMCQueries, func(q string) ([]Candidate, error) {
		v := url.Values{"query": {"(" + q + ")" + window}, "format": {"json"}, "resultType": {"core"}, "pageSize": {"100"}}
		var res struct {
			List struct {
				Result []struct {
					ID       string `json:"id"`
					Source   string `json:"source"`
					DOI      string `json:"doi"`
					Title    string `json:"title"`
					Abstract string `json:"abstractText"`
					Date     string `json:"firstPublicationDate"`
				} `json:"result"`
			} `json:"resultList"`
		}
		if _, err := env.F.GetJSON(ctx, "https://www.ebi.ac.uk/europepmc/webservices/rest/search?"+v.Encode(), nil, &res); err != nil {
			return nil, err
		}
		var out []Candidate
		for _, p := range res.List.Result {
			out = append(out, paper(paperID("europepmc", "", p.DOI, p.ID), "europepmc", p.Title, p.Abstract,
				"https://europepmc.org/article/"+p.Source+"/"+p.ID, p.Date))
		}
		return out, nil
	})
}

func collectZenodo(ctx context.Context, env *Env) ([]Candidate, error) {
	return each(ctx, env.Cfg.ZenodoQueries, func(q string) ([]Candidate, error) {
		v := url.Values{"q": {q}, "sort": {"mostrecent"}, "size": {"25"}}
		var res struct {
			Hits struct {
				Hits []struct {
					DOI   string `json:"doi"`
					Links struct {
						HTML string `json:"self_html"`
					} `json:"links"`
					Metadata struct {
						Title       string `json:"title"`
						Description string `json:"description"`
						Date        string `json:"publication_date"`
					} `json:"metadata"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if _, err := env.F.GetJSON(ctx, "https://zenodo.org/api/records?"+v.Encode(), nil, &res); err != nil {
			return nil, err
		}
		var out []Candidate
		for _, r := range res.Hits.Hits {
			m := r.Metadata
			if inWindow(m.Date, env.Start) {
				out = append(out, paper(paperID("zenodo", "", r.DOI, r.Links.HTML), "zenodo", m.Title, m.Description, r.Links.HTML, m.Date))
			}
		}
		return out, nil
	})
}

func collectDOAJ(ctx context.Context, env *Env) ([]Candidate, error) {
	return each(ctx, env.Cfg.DOAJQueries, func(q string) ([]Candidate, error) {
		var res struct {
			Results []struct {
				ID  string `json:"id"`
				Bib struct {
					Title    string `json:"title"`
					Abstract string `json:"abstract"`
					Year     string `json:"year"`
					IDs      []struct {
						Type string `json:"type"`
						ID   string `json:"id"`
					} `json:"identifier"`
				} `json:"bibjson"`
			} `json:"results"`
		}
		u := "https://doaj.org/api/search/articles/" + url.PathEscape(q) + "?pageSize=100&sort=created_date%3Adesc"
		if _, err := env.F.GetJSON(ctx, u, nil, &res); err != nil {
			return nil, err
		}
		var out []Candidate
		for _, r := range res.Results {
			if r.Bib.Year < env.Start.Format("2006") {
				continue
			}
			doi := ""
			for _, id := range r.Bib.IDs {
				if id.Type == "doi" {
					doi = id.ID
				}
			}
			out = append(out, paper(paperID("doaj", "", doi, r.ID), "doaj", r.Bib.Title, r.Bib.Abstract,
				"https://doaj.org/article/"+r.ID, r.Bib.Year))
		}
		return out, nil
	})
}
