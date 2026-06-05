package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type APIResponse struct {
	TotalFound int          `json:"total_found"`
	Results    []SearchItem `json:"results"`
}

type SearchOptions struct {
	Query   string
	Page    int
	Limit   int
	SortBy  string
	PoCOnly bool
	AIOnly  bool
}

type SearchItem struct {
	CVEID       string    `json:"cve_id"`
	CVSSScore   float64   `json:"cvss_score"`
	Severity    string    `json:"severity"`
	Description string    `json:"description"`
	Exploits    []Exploit `json:"exploits"`
	AIAnalysis  *AIInfo   `json:"ai_analysis"`
	CisaKev     bool      `json:"cisa_kev"`
	PublishedAt time.Time `json:"published_date"`
}

type Exploit struct {
	URL    string `json:"url"`
	Source string `json:"source"`
}

type AIInfo struct {
	Impact string `json:"impact"`
	Vector string `json:"vector"`
}

func (s *SearchItem) Summary() string {
	description := strings.Join(strings.Fields(s.Description), " ")
	if description == "" {
		return "No title available."
	}

	parts := strings.Split(description, ".")
	title := strings.TrimSpace(parts[0])
	if title == "" {
		title = description
	}

	if len(title) > 85 {
		return title[:82] + "..."
	}
	return title
}

func (o SearchOptions) normalized() SearchOptions {
	if o.Page < 1 {
		o.Page = 1
	}
	if o.Limit < 1 {
		o.Limit = 10
	}
	if o.Limit > 50 {
		o.Limit = 50
	}

	switch strings.ToLower(strings.TrimSpace(o.SortBy)) {
	case "cvss":
		o.SortBy = "cvss"
	default:
		o.SortBy = "date"
	}

	o.Query = strings.TrimSpace(o.Query)
	return o
}

func fetchIntelligence(options SearchOptions, apiKey string) (*APIResponse, error) {
	options = options.normalized()
	baseURL := "https://watchstack.io"

	values := url.Values{}
	values.Set("q", options.Query)
	values.Set("page", fmt.Sprintf("%d", options.Page))
	values.Set("limit", fmt.Sprintf("%d", options.Limit))
	values.Set("sort", options.SortBy)
	if options.PoCOnly {
		values.Set("poc", "true")
	}
	if options.AIOnly {
		values.Set("ai", "true")
	}

	fullURL := fmt.Sprintf("%s/api/v1/intelligence/search?%s", baseURL, values.Encode())

	req, _ := http.NewRequest("GET", fullURL, nil)
	req.Header.Set("X-API-KEY", apiKey)
	req.Header.Set("Accept", "application/json")

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: false}},
		Timeout:   20 * time.Second,
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, parseAPIError(resp)
	}

	var apiResp APIResponse
	if err := json.NewDecoder(resp.Body).Decode(&apiResp); err != nil {
		return nil, fmt.Errorf("JSON Parse Error: %v", err)
	}
	return &apiResp, nil
}

func parseAPIError(resp *http.Response) error {
	body, _ := io.ReadAll(resp.Body)

	var payload map[string]interface{}
	if len(body) > 0 && json.Unmarshal(body, &payload) == nil {
		for _, key := range []string{"message", "error", "detail"} {
			if value, ok := payload[key].(string); ok && strings.TrimSpace(value) != "" {
				return fmt.Errorf("API Error %d: %s", resp.StatusCode, value)
			}
		}
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("API Error 429: quota exceeded for this plan")
	}

	if len(body) > 0 {
		return fmt.Errorf("API Error %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	return fmt.Errorf("API Error %d", resp.StatusCode)
}
