package enrichment

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"server-analyst/mini-siem-api/domain"
	"server-analyst/mini-siem-api/infra/threat_intel"
)

// EnrichmentService adds context to events using threat intelligence.
type EnrichmentService struct {
	threatIntel threat_intel.ThreatIntelProvider
	cache       *reputationCache
	logger      zerolog.Logger
	enabled     bool
}

// NewEnrichmentService creates an enrichment service with optional caching.
func NewEnrichmentService(threatIntel threat_intel.ThreatIntelProvider, logger zerolog.Logger, enabled bool) *EnrichmentService {
	return &EnrichmentService{
		threatIntel: threatIntel,
		cache:       newReputationCache(15 * time.Minute),
		logger:      logger,
		enabled:     enabled,
	}
}

// EnrichEvent adds threat intelligence metadata to an event.
func (e *EnrichmentService) EnrichEvent(ctx context.Context, event *domain.Event) error {
	if !e.enabled || e.threatIntel == nil {
		return nil
	}

	// Skip if no IP
	if event.IP == "" || !isValidIP(event.IP) {
		return nil
	}

	// Check cache first
	if rep := e.cache.Get(event.IP); rep != nil {
		e.addReputationToEvent(event, rep)
		return nil
	}

	// Query threat intelligence
	rep, err := e.threatIntel.CheckIP(ctx, event.IP)
	if err != nil {
		e.logger.Warn().Err(err).Str("ip", event.IP).Msg("failed to check IP reputation")
		return nil // Don't fail the event ingestion
	}

	// Cache the result
	e.cache.Set(event.IP, rep)

	// Add to event metadata
	e.addReputationToEvent(event, rep)

	// Upgrade event severity if IP is malicious
	if rep.IsMalicious && rep.Score >= 75 {
		if event.Severity == "" || event.Severity == domain.SeverityLow {
			event.Severity = domain.SeverityHigh
		}
	}

	e.logger.Info().
		Str("ip", event.IP).
		Int("reputation_score", rep.Score).
		Bool("is_malicious", rep.IsMalicious).
		Msg("event enriched with threat intel")

	return nil
}

func (e *EnrichmentService) addReputationToEvent(event *domain.Event, rep *threat_intel.IPReputation) {
	if event.Metadata == nil {
		event.Metadata = make(map[string]any)
	}

	event.Metadata["reputation"] = map[string]any{
		"score":          rep.Score,
		"is_malicious":   rep.IsMalicious,
		"categories":     rep.Categories,
		"total_reports":  rep.TotalReports,
		"country_code":   rep.CountryCode,
		"isp":            rep.ISP,
		"provider":       rep.ProviderName,
		"last_reported":  rep.LastReportedAt,
	}
}

func isValidIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	// Skip private IPs and localhost
	if parsed.IsLoopback() || parsed.IsPrivate() {
		return false
	}
	return true
}

// reputationCache provides simple in-memory caching with TTL.
type reputationCache struct {
	mu      sync.RWMutex
	entries map[string]*cacheEntry
	ttl     time.Duration
}

type cacheEntry struct {
	reputation *threat_intel.IPReputation
	expiresAt  time.Time
}

func newReputationCache(ttl time.Duration) *reputationCache {
	c := &reputationCache{
		entries: make(map[string]*cacheEntry),
		ttl:     ttl,
	}
	// Start cleanup goroutine
	go c.cleanup()
	return c
}

func (c *reputationCache) Get(ip string) *threat_intel.IPReputation {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, exists := c.entries[ip]
	if !exists || time.Now().After(entry.expiresAt) {
		return nil
	}
	return entry.reputation
}

func (c *reputationCache) Set(ip string, rep *threat_intel.IPReputation) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.entries[ip] = &cacheEntry{
		reputation: rep,
		expiresAt:  time.Now().Add(c.ttl),
	}
}

func (c *reputationCache) cleanup() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		c.mu.Lock()
		now := time.Now()
		for ip, entry := range c.entries {
			if now.After(entry.expiresAt) {
				delete(c.entries, ip)
			}
		}
		c.mu.Unlock()
	}
}
