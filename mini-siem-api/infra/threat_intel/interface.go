package threat_intel

import "context"

// ThreatIntelProvider defines the interface for threat intelligence lookups.
type ThreatIntelProvider interface {
	// CheckIP returns reputation score (0-100, higher = more malicious) and metadata
	CheckIP(ctx context.Context, ip string) (*IPReputation, error)
	Name() string
}

// IPReputation contains threat intelligence data for an IP address.
type IPReputation struct {
	IP              string
	Score           int // 0-100, higher = more malicious
	IsMalicious     bool
	Categories      []string // e.g., ["brute-force", "spam", "proxy"]
	TotalReports    int
	LastReportedAt  string
	CountryCode     string
	ISP             string
	ProviderName    string
	ProviderDetails map[string]any
}

// MultiProvider aggregates results from multiple threat intelligence sources.
type MultiProvider struct {
	providers []ThreatIntelProvider
}

// NewMultiProvider creates a provider that queries multiple sources.
func NewMultiProvider(providers ...ThreatIntelProvider) *MultiProvider {
	return &MultiProvider{providers: providers}
}

// CheckIP queries all providers and returns the highest threat score.
func (m *MultiProvider) CheckIP(ctx context.Context, ip string) (*IPReputation, error) {
	if len(m.providers) == 0 {
		return &IPReputation{IP: ip, Score: 0, IsMalicious: false}, nil
	}

	var bestRep *IPReputation
	maxScore := 0

	for _, provider := range m.providers {
		rep, err := provider.CheckIP(ctx, ip)
		if err != nil {
			// Log but continue with other providers
			continue
		}
		if rep.Score > maxScore {
			maxScore = rep.Score
			bestRep = rep
		}
	}

	if bestRep == nil {
		return &IPReputation{IP: ip, Score: 0, IsMalicious: false}, nil
	}

	return bestRep, nil
}

func (m *MultiProvider) Name() string {
	return "MultiProvider"
}
