package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
)

// Store keeps the JSONL evidence database. It is used from one goroutine.
type Store struct {
	dbPath    string
	items     map[string]EvidenceItem
	cveSeen   map[string]string // CVE -> id of the cve/vuln record
	titleSeen map[string]string // normalized paper title -> id
}

// NewStore loads the database. A damaged file is an error, so that Save never
// overwrites records (and curator decisions) it could not read.
func NewStore(dbPath string) (*Store, error) {
	s := &Store{
		dbPath:    dbPath,
		items:     map[string]EvidenceItem{},
		cveSeen:   map[string]string{},
		titleSeen: map[string]string{},
	}
	if err := s.load(); err != nil {
		return nil, fmt.Errorf("load %s: %w", dbPath, err)
	}
	return s, nil
}

func (s *Store) load() error {
	f, err := os.Open(s.dbPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var item EvidenceItem
		if err := json.Unmarshal([]byte(line), &item); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if item.Categories == nil {
			item.Categories = legacyCategories([]byte(line))
		}
		if item.ID == "" {
			return fmt.Errorf("line %d: record without id", n)
		}
		// Older versions stored arXiv papers under a hash of the URL.
		if item.Source == "arxiv" {
			if id := canonicalArxivID(item.URL); id != "" {
				if _, taken := s.items[id]; !taken {
					item.ID = id
				}
			}
		}
		s.index(item)
	}
	return scanner.Err()
}

// legacyCategories reads categories saved by earlier versions under a "..._categories" key.
func legacyCategories(line []byte) []string {
	var raw map[string]json.RawMessage
	if json.Unmarshal(line, &raw) != nil {
		return nil
	}
	for key, value := range raw {
		var cats []string
		if strings.HasSuffix(key, "_categories") && json.Unmarshal(value, &cats) == nil {
			return cats
		}
	}
	return nil
}

func isVulnRecord(t string) bool { return t == "cve" || t == "vuln" }

func titleKey(title string) string {
	k := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, title)
	if len(k) < 20 { // too short to identify a work
		return ""
	}
	return k
}

func (s *Store) index(item EvidenceItem) {
	s.items[item.ID] = item
	if item.CVEID != "" && isVulnRecord(item.ItemType) {
		s.cveSeen[item.CVEID] = item.ID
	}
	if item.ItemType == "paper" {
		if k := titleKey(item.Title); k != "" {
			s.titleSeen[k] = item.ID
		}
	}
}

// merge records a second sighting. Curator fields are never touched.
func (s *Store) merge(id string, other EvidenceItem) {
	it := s.items[id]
	if other.Source != it.Source && !slices.Contains(it.SeenIn, other.Source) {
		it.SeenIn = append(it.SeenIn, other.Source)
	}
	bonus := 0
	if other.KnownExploited && !it.KnownExploited {
		it.KnownExploited = true
		bonus += 15
	}
	for _, link := range other.Exploits {
		if !slices.Contains(it.Exploits, link) {
			it.Exploits = append(it.Exploits, link)
		}
	}
	if other.HasPoC && !it.HasPoC {
		it.HasPoC = true
		bonus += 15
	}
	if bonus > 0 {
		it.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		it.EvidenceScore = min(100, it.EvidenceScore+bonus)
		it.Relevance = relevanceFor(it.EvidenceScore)
	}
	s.items[id] = it
}

// Upsert adds a new record and returns true, or merges a duplicate and returns false.
func (s *Store) Upsert(item EvidenceItem) bool {
	if _, ok := s.items[item.ID]; ok {
		s.merge(item.ID, item)
		return false
	}
	if item.CVEID != "" && isVulnRecord(item.ItemType) {
		if id, ok := s.cveSeen[item.CVEID]; ok {
			s.merge(id, item)
			return false
		}
	}
	if item.ItemType == "paper" {
		if id, ok := s.titleSeen[titleKey(item.Title)]; ok {
			s.merge(id, item)
			return false
		}
	}
	if item.TriageStatus == "" {
		item.TriageStatus = StatusPending
	}
	if item.CollectedAt == "" {
		item.CollectedAt = time.Now().UTC().Format(time.RFC3339)
	}
	s.index(item)
	return true
}

// MarkKnownExploited flags the existing record of a CVE.
func (s *Store) MarkKnownExploited(cve string) {
	if id, ok := s.cveSeen[cve]; ok {
		s.merge(id, EvidenceItem{Source: "kev", KnownExploited: true})
	}
}

// vulnRecords maps each CVE to the records that describe the vulnerability itself.
func (s *Store) vulnRecords() map[string][]string {
	m := map[string][]string{}
	for id, it := range s.items {
		if it.CVEID != "" && (isVulnRecord(it.ItemType) || it.ItemType == "advisory") {
			m[it.CVEID] = append(m[it.CVEID], id)
		}
	}
	return m
}

// AddExploit links a public exploit to the records of a CVE.
func (s *Store) AddExploit(cve, link string) {
	for _, id := range s.vulnRecords()[cve] {
		if slices.Contains(s.items[id].Exploits, link) {
			continue
		}
		s.merge(id, EvidenceItem{Source: s.items[id].Source, HasPoC: true})
		it := s.items[id]
		it.Exploits = append(it.Exploits, link)
		s.items[id] = it
	}
}

// CVEs lists the CVEs that have a vulnerability record, newest first.
func (s *Store) CVEs() []string {
	var out []string
	for cve := range s.vulnRecords() {
		out = append(out, cve)
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(b, a) })
	return out
}

func (s *Store) SetEPSS(cve string, score float64) {
	for _, id := range s.vulnRecords()[cve] {
		it := s.items[id]
		it.EPSS = score
		s.items[id] = it
	}
}

func encodeLines(items []EvidenceItem) ([]byte, error) {
	var sb strings.Builder
	for _, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			return nil, fmt.Errorf("encode %s: %w", it.ID, err)
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	return []byte(sb.String()), nil
}

func (s *Store) Save() error {
	all := make([]EvidenceItem, 0, len(s.items))
	for _, it := range s.items {
		all = append(all, it)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	data, err := encodeLines(all)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.dbPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := s.dbPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.dbPath); err != nil {
		return err
	}
	fmt.Printf("[export] Main database updated: %d total items -> %s\n", len(all), s.dbPath)

	return s.saveNew(filepath.Join(dir, "new.jsonl"), time.Now().UTC())
}

// saveNew rewrites new.jsonl with the records collected, or newly exploitable, today. A second run
// on the same day keeps the first run's records; the next day starts empty.
func (s *Store) saveNew(path string, now time.Time) error {
	today := now.Format("2006-01-02")
	var fresh []EvidenceItem
	for _, it := range s.items {
		if strings.HasPrefix(it.CollectedAt, today) || strings.HasPrefix(it.UpdatedAt, today) {
			fresh = append(fresh, it)
		}
	}
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].ID < fresh[j].ID })
	data, err := encodeLines(fresh)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	fmt.Printf("[export] Collected today: %d items -> %s\n", len(fresh), path)
	return nil
}

var (
	cveExtractRe   = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)
	arxivExtractRe = regexp.MustCompile(`(?i)(?:arxiv\.org/(?:abs|pdf|html)/|10\.48550/arxiv\.|^arxiv:)(\d{4}\.\d{4,5})`)
)
