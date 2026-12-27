package main

// TriageStatus represents the human curation state of an evidence record.
type TriageStatus string

const (
	StatusPending  TriageStatus = "pending"
	StatusVerified TriageStatus = "verified"
	StatusRejected TriageStatus = "rejected"
)

// EvidenceItem represents a normalized robotics security intelligence record.
type EvidenceItem struct {
	ID             string       `json:"id"`
	CVEID          string       `json:"cve_id,omitempty"`
	Source         string       `json:"source"`
	ItemType       string       `json:"item_type"`
	Title          string       `json:"title"`
	URL            string       `json:"url"`
	Published      string       `json:"published"`
	Summary        string       `json:"summary"`
	CVSSScore      float64      `json:"cvss_score"`
	CVSSVector     string       `json:"cvss_vector,omitempty"`
	CWEs           []string     `json:"cwes"`
	Categories     []string     `json:"categories"`
	Segments       []string     `json:"segments"`
	KineticImpact  bool         `json:"kinetic_impact"`
	HasPoC         bool         `json:"has_poc"`
	EvidenceScore  int          `json:"evidence_score"`
	Relevance      string       `json:"relevance"`
	TriageStatus   TriageStatus `json:"triage_status"`
	CuratorNotes   string       `json:"curator_notes,omitempty"`
	CollectedAt    string       `json:"collected_at"`
	UpdatedAt      string       `json:"updated_at,omitempty"` // last time exploit evidence appeared
	PhysicalAI     bool         `json:"physical_ai"`
	KnownExploited bool         `json:"known_exploited,omitempty"`
	SeenIn         []string     `json:"seen_in,omitempty"`
	Exploits       []string     `json:"exploits,omitempty"` // public exploit / PoC links, unverified
	EPSS           float64      `json:"epss,omitempty"`
}
