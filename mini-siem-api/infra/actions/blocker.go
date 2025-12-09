package actions

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"server-analyst/mini-siem-api/domain"
)

// ActionExecutor executes automated security actions.
type ActionExecutor interface {
	BlockIP(ctx context.Context, ip string, reason string) error
	UnblockIP(ctx context.Context, ip string) error
	IsBlocked(ctx context.Context, ip string) (bool, error)
	Name() string
}

// IPBlockerService coordinates automated IP blocking actions.
type IPBlockerService struct {
	executor   ActionExecutor
	blockedIPs map[string]*BlockRecord
	mu         sync.RWMutex
	logger     zerolog.Logger
	enabled    bool
	dryRun     bool
}

// BlockRecord tracks when and why an IP was blocked.
type BlockRecord struct {
	IP        string
	Reason    string
	BlockedAt time.Time
	Source    string
}

// NewIPBlockerService creates a blocker service with the specified executor.
func NewIPBlockerService(executor ActionExecutor, logger zerolog.Logger, enabled bool, dryRun bool) *IPBlockerService {
	return &IPBlockerService{
		executor:   executor,
		blockedIPs: make(map[string]*BlockRecord),
		logger:     logger,
		enabled:    enabled,
		dryRun:     dryRun,
	}
}

// AutoBlockFromDetection evaluates a detection and blocks IP if criteria met.
func (s *IPBlockerService) AutoBlockFromDetection(ctx context.Context, detection *domain.Detection, event *domain.Event) error {
	if !s.enabled {
		return nil
	}

	// Only auto-block high/critical severity
	if detection.Severity != domain.SeverityHigh && detection.Severity != domain.SeverityCritical {
		return nil
	}

	// Need valid IP
	if event.IP == "" || !isPublicIP(event.IP) {
		return nil
	}

	// Check if already blocked
	if s.IsIPBlocked(event.IP) {
		return nil
	}

	reason := fmt.Sprintf("Auto-blocked: %s (severity: %s)", detection.Summary, detection.Severity)

	if s.dryRun {
		s.logger.Info().
			Str("ip", event.IP).
			Str("reason", reason).
			Msg("[DRY RUN] Would block IP")
		return nil
	}

	// Execute blocking
	if err := s.executor.BlockIP(ctx, event.IP, reason); err != nil {
		s.logger.Error().Err(err).Str("ip", event.IP).Msg("failed to block IP")
		return err
	}

	// Track the block
	s.mu.Lock()
	s.blockedIPs[event.IP] = &BlockRecord{
		IP:        event.IP,
		Reason:    reason,
		BlockedAt: time.Now(),
		Source:    "auto",
	}
	s.mu.Unlock()

	s.logger.Warn().
		Str("ip", event.IP).
		Str("reason", reason).
		Str("severity", string(detection.Severity)).
		Msg("IP automatically blocked")

	return nil
}

// BlockIP manually blocks an IP address.
func (s *IPBlockerService) BlockIP(ctx context.Context, ip string, reason string) error {
	if !s.enabled {
		return fmt.Errorf("blocker service disabled")
	}

	if s.dryRun {
		s.logger.Info().Str("ip", ip).Str("reason", reason).Msg("[DRY RUN] Would block IP")
		return nil
	}

	if err := s.executor.BlockIP(ctx, ip, reason); err != nil {
		return err
	}

	s.mu.Lock()
	s.blockedIPs[ip] = &BlockRecord{
		IP:        ip,
		Reason:    reason,
		BlockedAt: time.Now(),
		Source:    "manual",
	}
	s.mu.Unlock()

	s.logger.Info().Str("ip", ip).Str("reason", reason).Msg("IP blocked")
	return nil
}

// UnblockIP removes an IP from the blocklist.
func (s *IPBlockerService) UnblockIP(ctx context.Context, ip string) error {
	if !s.enabled {
		return fmt.Errorf("blocker service disabled")
	}

	if s.dryRun {
		s.logger.Info().Str("ip", ip).Msg("[DRY RUN] Would unblock IP")
		return nil
	}

	if err := s.executor.UnblockIP(ctx, ip); err != nil {
		return err
	}

	s.mu.Lock()
	delete(s.blockedIPs, ip)
	s.mu.Unlock()

	s.logger.Info().Str("ip", ip).Msg("IP unblocked")
	return nil
}

// IsIPBlocked checks if an IP is in the blocked list.
func (s *IPBlockerService) IsIPBlocked(ip string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.blockedIPs[ip]
	return exists
}

// GetBlockedIPs returns all currently blocked IPs.
func (s *IPBlockerService) GetBlockedIPs() []*BlockRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()

	records := make([]*BlockRecord, 0, len(s.blockedIPs))
	for _, record := range s.blockedIPs {
		records = append(records, record)
	}
	return records
}

func isPublicIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	return !parsed.IsLoopback() && !parsed.IsPrivate()
}

// IptablesExecutor implements IP blocking using iptables.
type IptablesExecutor struct {
	logger zerolog.Logger
	chain  string
}

// NewIptablesExecutor creates an iptables-based executor.
func NewIptablesExecutor(logger zerolog.Logger) *IptablesExecutor {
	executor := &IptablesExecutor{
		logger: logger,
		chain:  "MINI_SIEM_BLOCK",
	}
	// Ensure chain exists
	_ = executor.ensureChain()
	return executor
}

func (e *IptablesExecutor) Name() string {
	return "iptables"
}

func (e *IptablesExecutor) ensureChain() error {
	// Create chain if not exists
	cmd := exec.Command("iptables", "-N", e.chain)
	_ = cmd.Run() // Ignore error if chain exists

	// Ensure chain is referenced in INPUT
	cmd = exec.Command("iptables", "-C", "INPUT", "-j", e.chain)
	if err := cmd.Run(); err != nil {
		// Add reference
		cmd = exec.Command("iptables", "-I", "INPUT", "1", "-j", e.chain)
		return cmd.Run()
	}
	return nil
}

func (e *IptablesExecutor) BlockIP(ctx context.Context, ip string, reason string) error {
	// Check if rule already exists
	cmd := exec.CommandContext(ctx, "iptables", "-C", e.chain, "-s", ip, "-j", "DROP")
	if err := cmd.Run(); err == nil {
		// Already blocked
		return nil
	}

	// Add block rule
	cmd = exec.CommandContext(ctx, "iptables", "-A", e.chain, "-s", ip, "-j", "DROP", "-m", "comment", "--comment", truncate(reason, 250))
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables block failed: %s: %w", string(output), err)
	}

	e.logger.Info().Str("ip", ip).Msg("iptables rule added")
	return nil
}

func (e *IptablesExecutor) UnblockIP(ctx context.Context, ip string) error {
	cmd := exec.CommandContext(ctx, "iptables", "-D", e.chain, "-s", ip, "-j", "DROP")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("iptables unblock failed: %s: %w", string(output), err)
	}

	e.logger.Info().Str("ip", ip).Msg("iptables rule removed")
	return nil
}

func (e *IptablesExecutor) IsBlocked(ctx context.Context, ip string) (bool, error) {
	cmd := exec.CommandContext(ctx, "iptables", "-C", e.chain, "-s", ip, "-j", "DROP")
	err := cmd.Run()
	return err == nil, nil
}

// UFWExecutor implements IP blocking using UFW (Uncomplicated Firewall).
type UFWExecutor struct {
	logger zerolog.Logger
}

// NewUFWExecutor creates a UFW-based executor.
func NewUFWExecutor(logger zerolog.Logger) *UFWExecutor {
	return &UFWExecutor{logger: logger}
}

func (u *UFWExecutor) Name() string {
	return "ufw"
}

func (u *UFWExecutor) BlockIP(ctx context.Context, ip string, reason string) error {
	cmd := exec.CommandContext(ctx, "ufw", "deny", "from", ip, "comment", truncate(reason, 100))
	output, err := cmd.CombinedOutput()
	if err != nil {
		// Check if already exists
		if strings.Contains(string(output), "existing") || strings.Contains(string(output), "Skipping") {
			return nil
		}
		return fmt.Errorf("ufw block failed: %s: %w", string(output), err)
	}

	u.logger.Info().Str("ip", ip).Msg("ufw rule added")
	return nil
}

func (u *UFWExecutor) UnblockIP(ctx context.Context, ip string) error {
	cmd := exec.CommandContext(ctx, "ufw", "delete", "deny", "from", ip)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("ufw unblock failed: %s: %w", string(output), err)
	}

	u.logger.Info().Str("ip", ip).Msg("ufw rule removed")
	return nil
}

func (u *UFWExecutor) IsBlocked(ctx context.Context, ip string) (bool, error) {
	cmd := exec.CommandContext(ctx, "ufw", "status")
	output, err := cmd.CombinedOutput()
	if err != nil {
		return false, err
	}

	return strings.Contains(string(output), ip), nil
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
