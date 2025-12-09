package threat_intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// AlienVaultOTXProvider implements threat intelligence via AlienVault OTX API.
type AlienVaultOTXProvider struct {
	apiKey     string
	httpClient *http.Client
	baseURL    string
}

// NewAlienVaultOTXProvider creates an AlienVault OTX client.
// Unlimited free tier!
func NewAlienVaultOTXProvider(apiKey string) *AlienVaultOTXProvider {
	if apiKey == "" {
		return nil
	}
	return &AlienVaultOTXProvider{
		apiKey:  apiKey,
		baseURL: "https://otx.alienvault.com/api/v1",
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (a *AlienVaultOTXProvider) Name() string {
	return "AlienVault OTX"
}

func (a *AlienVaultOTXProvider) CheckIP(ctx context.Context, ip string) (*IPReputation, error) {
	if a == nil {
		return &IPReputation{IP: ip, Score: 0}, nil
	}

	// Query general IP info and reputation
	endpoint := fmt.Sprintf("%s/indicators/IPv4/%s/general", a.baseURL, ip)

	req, err := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("X-OTX-API-KEY", a.apiKey)
	req.Header.Set("Accept", "application/json")

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 429 {
		return nil, fmt.Errorf("rate limit exceeded")
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("alienvault api error: %s - %s", resp.Status, string(body))
	}

	var result struct {
		PulseInfo struct {
			Count  int `json:"count"`
			Pulses []struct {
				Name       string   `json:"name"`
				Tags       []string `json:"tags"`
				References []string `json:"references"`
			} `json:"pulses"`
		} `json:"pulse_info"`
		Reputation    int    `json:"reputation"`
		CountryCode   string `json:"country_code"`
		CountryName   string `json:"country_name"`
		ASN           string `json:"asn"`
		City          string `json:"city"`
		Latitude      float64 `json:"latitude"`
		Longitude     float64 `json:"longitude"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	// Calculate threat score based on pulse count and reputation
	score := 0
	pulseCount := result.PulseInfo.Count

	if pulseCount > 0 {
		// More pulses = higher threat
		score = min(pulseCount * 10, 100)
	}

	// Negative reputation indicates malicious
	if result.Reputation < 0 {
		score = max(score, 75)
	}

	// Extract categories from pulse tags
	categories := make([]string, 0)
	for _, pulse := range result.PulseInfo.Pulses {
		categories = append(categories, pulse.Tags...)
	}

	rep := &IPReputation{
		IP:             ip,
		Score:          score,
		IsMalicious:    pulseCount > 0 || result.Reputation < 0,
		Categories:     categories,
		TotalReports:   pulseCount,
		CountryCode:    result.CountryCode,
		ISP:            result.ASN,
		ProviderName:   "AlienVault OTX",
		ProviderDetails: map[string]any{
			"reputation":  result.Reputation,
			"pulseCount":  pulseCount,
			"city":        result.City,
			"latitude":    result.Latitude,
			"longitude":   result.Longitude,
			"countryName": result.CountryName,
		},
	}

	return rep, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
