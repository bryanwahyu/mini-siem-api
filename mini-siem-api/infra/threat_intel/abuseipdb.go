package threat_intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// AbuseIPDBProvider implements threat intelligence via AbuseIPDB API.
type AbuseIPDBProvider struct {
	apiKey     string
	httpClient *http.Client
	baseURL    string
}

// NewAbuseIPDBProvider creates an AbuseIPDB client.
// Free tier: 1,000 checks per day
func NewAbuseIPDBProvider(apiKey string) *AbuseIPDBProvider {
	if apiKey == "" {
		return nil
	}
	return &AbuseIPDBProvider{
		apiKey:  apiKey,
		baseURL: "https://api.abuseipdb.com/api/v2",
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (a *AbuseIPDBProvider) Name() string {
	return "AbuseIPDB"
}

func (a *AbuseIPDBProvider) CheckIP(ctx context.Context, ip string) (*IPReputation, error) {
	if a == nil {
		return &IPReputation{IP: ip, Score: 0}, nil
	}

	endpoint := fmt.Sprintf("%s/check", a.baseURL)
	params := url.Values{}
	params.Add("ipAddress", ip)
	params.Add("maxAgeInDays", "90")
	params.Add("verbose", "")

	req, err := http.NewRequestWithContext(ctx, "GET", endpoint+"?"+params.Encode(), nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Key", a.apiKey)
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
		return nil, fmt.Errorf("abuseipdb api error: %s - %s", resp.Status, string(body))
	}

	var result struct {
		Data struct {
			IPAddress            string   `json:"ipAddress"`
			AbuseConfidenceScore int      `json:"abuseConfidenceScore"`
			CountryCode          string   `json:"countryCode"`
			UsageType            string   `json:"usageType"`
			ISP                  string   `json:"isp"`
			Domain               string   `json:"domain"`
			TotalReports         int      `json:"totalReports"`
			LastReportedAt       string   `json:"lastReportedAt"`
			Categories           []int    `json:"reports"`
		} `json:"data"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, err
	}

	// Map category IDs to names
	categories := mapAbuseIPDBCategories(result.Data.Categories)

	rep := &IPReputation{
		IP:              result.Data.IPAddress,
		Score:           result.Data.AbuseConfidenceScore,
		IsMalicious:     result.Data.AbuseConfidenceScore >= 50,
		Categories:      categories,
		TotalReports:    result.Data.TotalReports,
		LastReportedAt:  result.Data.LastReportedAt,
		CountryCode:     result.Data.CountryCode,
		ISP:             result.Data.ISP,
		ProviderName:    "AbuseIPDB",
		ProviderDetails: map[string]any{
			"usageType": result.Data.UsageType,
			"domain":    result.Data.Domain,
		},
	}

	return rep, nil
}

func mapAbuseIPDBCategories(catIDs []int) []string {
	categoryMap := map[int]string{
		3:  "fraud",
		4:  "ddos",
		9:  "phishing",
		10: "vpn",
		14: "port-scan",
		15: "hacking",
		18: "brute-force",
		19: "badweb",
		20: "exploit",
		21: "web-app-attack",
		22: "ssh",
		23: "iot",
	}

	var names []string
	for _, id := range catIDs {
		if name, ok := categoryMap[id]; ok {
			names = append(names, name)
		}
	}
	return names
}
