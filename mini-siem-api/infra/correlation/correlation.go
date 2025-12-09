package correlation

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"server-analyst/mini-siem-api/domain"
)

// CorrelationEngine detects patterns across multiple events in time windows.
type CorrelationEngine struct {
	mu      sync.RWMutex
	windows map[string]*TimeWindow
	rules   []CorrelationRule
	logger  zerolog.Logger
	enabled bool
}

// CorrelationRule defines a time-windowed detection pattern.
type CorrelationRule struct {
	Name        string
	Description string
	Window      time.Duration
	Threshold   int
	Matcher     func(*domain.Event) (key string, match bool)
	Severity    domain.SeverityLevel
	Category    string
}

// TimeWindow tracks events for a specific key (e.g., IP address) within a time window.
type TimeWindow struct {
	Events    []*domain.Event
	FirstSeen time.Time
	LastSeen  time.Time
}

// NewCorrelationEngine creates a correlation engine with predefined rules.
func NewCorrelationEngine(logger zerolog.Logger, enabled bool) *CorrelationEngine {
	engine := &CorrelationEngine{
		windows: make(map[string]*TimeWindow),
		logger:  logger,
		enabled: enabled,
	}

	// Define correlation rules
	engine.rules = []CorrelationRule{
		{
			Name:        "Brute Force Attack",
			Description: "5+ failed login attempts from same IP within 5 minutes",
			Window:      5 * time.Minute,
			Threshold:   5,
			Matcher: func(e *domain.Event) (string, bool) {
				// Match failed login patterns
				keywords := []string{"failed login", "authentication failed", "invalid password", "login failed", "failed password"}
				for _, kw := range keywords {
					if contains(e.Message, kw) {
						return e.IP, true
					}
				}
				return "", false
			},
			Severity: domain.SeverityHigh,
			Category: "brute-force",
		},
		{
			Name:        "Port Scan Detection",
			Description: "10+ connection attempts from same IP within 2 minutes",
			Window:      2 * time.Minute,
			Threshold:   10,
			Matcher: func(e *domain.Event) (string, bool) {
				keywords := []string{"connection attempt", "port scan", "syn scan", "probe"}
				for _, kw := range keywords {
					if contains(e.Message, kw) {
						return e.IP, true
					}
				}
				return "", false
			},
			Severity: domain.SeverityMedium,
			Category: "port-scan",
		},
		{
			Name:        "HTTP Flood",
			Description: "50+ HTTP requests from same IP within 1 minute",
			Window:      1 * time.Minute,
			Threshold:   50,
			Matcher: func(e *domain.Event) (string, bool) {
				if e.Source == "web" || e.Source == "nginx" || e.Source == "apache" {
					return e.IP, true
				}
				return "", false
			},
			Severity: domain.SeverityCritical,
			Category: "http-flood",
		},
		{
			Name:        "SQL Injection Attempts",
			Description: "3+ SQL injection attempts from same IP within 10 minutes",
			Window:      10 * time.Minute,
			Threshold:   3,
			Matcher: func(e *domain.Event) (string, bool) {
				keywords := []string{"union select", "information_schema", "sql injection", "or 1=1"}
				for _, kw := range keywords {
					if contains(e.Message, kw) {
						return e.IP, true
					}
				}
				return "", false
			},
			Severity: domain.SeverityHigh,
			Category: "sqli",
		},
	}

	// Start cleanup goroutine
	go engine.cleanup()

	return engine
}

// Evaluate checks if an event triggers any correlation rules.
func (e *CorrelationEngine) Evaluate(ctx context.Context, event *domain.Event) []*domain.Detection {
	if !e.enabled {
		return nil
	}

	var detections []*domain.Detection

	for _, rule := range e.rules {
		key, match := rule.Matcher(event)
		if !match || key == "" {
			continue
		}

		// Build window key: ruleName:matchKey
		windowKey := fmt.Sprintf("%s:%s", rule.Name, key)

		e.mu.Lock()
		window, exists := e.windows[windowKey]
		if !exists {
			window = &TimeWindow{
				Events:    []*domain.Event{},
				FirstSeen: time.Now(),
			}
			e.windows[windowKey] = window
		}

		// Add event to window
		window.Events = append(window.Events, event)
		window.LastSeen = time.Now()

		// Clean old events outside the time window
		cutoff := time.Now().Add(-rule.Window)
		filtered := make([]*domain.Event, 0)
		for _, evt := range window.Events {
			if evt.Timestamp.After(cutoff) {
				filtered = append(filtered, evt)
			}
		}
		window.Events = filtered

		// Check if threshold exceeded
		count := len(window.Events)
		e.mu.Unlock()

		if count >= rule.Threshold {
			detection := &domain.Detection{
				EventID:   event.ID,
				RuleID:    0, // Correlation rules don't have DB rule IDs
				Summary:   fmt.Sprintf("%s: %d events from %s in %v", rule.Name, count, key, rule.Window),
				Severity:  rule.Severity,
				MatchedAt: time.Now(),
				Metadata: map[string]any{
					"correlation_rule": rule.Name,
					"description":      rule.Description,
					"category":         rule.Category,
					"event_count":      count,
					"threshold":        rule.Threshold,
					"window":           rule.Window.String(),
					"key":              key,
					"first_seen":       window.FirstSeen,
					"last_seen":        window.LastSeen,
				},
			}
			detections = append(detections, detection)

			e.logger.Warn().
				Str("rule", rule.Name).
				Str("key", key).
				Int("count", count).
				Int("threshold", rule.Threshold).
				Msg("correlation rule triggered")

			// Clear window to avoid duplicate detections
			e.mu.Lock()
			delete(e.windows, windowKey)
			e.mu.Unlock()
		}
	}

	return detections
}

func (e *CorrelationEngine) cleanup() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	for range ticker.C {
		e.mu.Lock()
		now := time.Now()
		for key, window := range e.windows {
			// Remove windows older than 30 minutes
			if now.Sub(window.LastSeen) > 30*time.Minute {
				delete(e.windows, key)
			}
		}
		e.mu.Unlock()
	}
}

func contains(text, substr string) bool {
	// Case-insensitive substring search
	return len(text) >= len(substr) &&
		(text == substr ||
		 len(text) > 0 && len(substr) > 0 &&
		 (indexOf(text, substr) >= 0))
}

func indexOf(s, substr string) int {
	// Simple case-insensitive search
	s = toLower(s)
	substr = toLower(substr)
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

func toLower(s string) string {
	result := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			result[i] = c + ('a' - 'A')
		} else {
			result[i] = c
		}
	}
	return string(result)
}
