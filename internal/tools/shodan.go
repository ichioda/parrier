package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cloudwego/eino/components/tool"
	"github.com/cloudwego/eino/components/tool/utils"
)

// ShodanConfig configures the native passive-recon tools.
type ShodanConfig struct {
	APIKey string
	// ShodanBase overrides https://api.shodan.io for tests.
	ShodanBase string
	// InternetDBBase overrides https://internetdb.shodan.io for tests.
	InternetDBBase string
	Client         *http.Client
	getenv         func(string) string
	lookupAPIKey   func() string
}

// ExposureInput is the net_exposure schema (keyless).
type ExposureInput struct {
	IP string `json:"ip" jsonschema:"description=IPv4 address to check for exposed services, products and known CVEs"`
}

// ShodanLookupInput is the shodan_lookup schema.
type ShodanLookupInput struct {
	Target string `json:"target" jsonschema:"description=IP or hostname (Shodan resolves hostnames)"`
}

// ShodanSearchInput is the shodan_search schema.
type ShodanSearchInput struct {
	Query string `json:"query" jsonschema:"description=Shodan query syntax, e.g. product:jenkins country:BR"`
	Limit int    `json:"limit,omitempty" jsonschema:"description=Max matches (default 25, max 100)"`
}

const (
	shodanKeyEnv     = "PARRIER_SHODAN_KEY"
	shodanEgress     = "api.shodan.io + internetdb.shodan.io"
	shodanMaxPorts   = 50
	shodanMaxMatches = 100
	exposureMaxPorts = 100
	exposureMaxVulns = 50
)

// newExposureTool builds the keyless InternetDB lookup.
func newExposureTool(cfg ShodanConfig) (tool.InvokableTool, error) {
	if cfg.InternetDBBase == "" {
		cfg.InternetDBBase = "https://internetdb.shodan.io"
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 20 * time.Second}
	}
	return utils.InferTool("net_exposure",
		"Keyless exposure check for one IPv4 via Shodan's InternetDB: open ports, CPEs, hostnames, tags and known CVE ids. No API key needed. Use it on direct IPs revealed by an app or traffic (API hosts without a CDN); behind Cloudflare it only describes the CDN edge. Data is days old at best.",
		func(ctx context.Context, in *ExposureInput) (string, error) {
			ip := strings.TrimSpace(in.IP)
			if ip == "" || !isIPv4(ip) {
				return "", fmt.Errorf("ip must be an IPv4 address")
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.InternetDBBase+"/"+ip, nil)
			if err != nil {
				return shodanJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			resp, err := cfg.Client.Do(req)
			if err != nil {
				return shodanJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if resp.StatusCode != http.StatusOK {
				return shodanJSON(map[string]any{"success": false, "error": fmt.Sprintf("internetdb HTTP %d: %s", resp.StatusCode, truncateBytes(string(raw), 200))}), nil
			}
			var db struct {
				IP        string   `json:"ip"`
				Ports     []int    `json:"ports"`
				CPES      []string `json:"cpes"`
				Hostnames []string `json:"hostnames"`
				Tags      []string `json:"tags"`
				Vulns     []string `json:"vulns"`
			}
			if err := json.Unmarshal(raw, &db); err != nil {
				return shodanJSON(map[string]any{"success": false, "error": "internetdb decode: " + err.Error()}), nil
			}
			return shodanJSON(map[string]any{
				"success": true, "ip": db.IP,
				"ports":     headInts(db.Ports, exposureMaxPorts),
				"cpes":      head(db.CPES, 20),
				"hostnames": head(db.Hostnames, 20),
				"tags":      db.Tags,
				"vulns":     head(db.Vulns, exposureMaxVulns),
				"note":      "keyless InternetDB snapshot; feed cpes/vulns into cve_search and the CVE triage",
				"egress":    shodanEgress,
			}), nil
		})
}

// newShodanLookupTool builds the keyed host lookup.
func newShodanLookupTool(cfg ShodanConfig) (tool.InvokableTool, error) {
	return utils.InferTool("shodan_lookup",
		"Full host record from Shodan for an IP or hostname: open ports with product/version banners and per-service CVE ids, TLS details, location, ASN. Requires PARRIER_SHODAN_KEY (membership). Costs no query credits on most plans. Data is days old.",
		func(ctx context.Context, in *ShodanLookupInput) (string, error) {
			key := cfg.lookupAPIKey()
			if key == "" {
				return shodanJSON(map[string]any{"success": false, "error": "shodan key not configured (" + shodanKeyEnv + "); net_exposure works keyless for plain IPs"}), nil
			}
			t := strings.TrimSpace(in.Target)
			if t == "" {
				return "", fmt.Errorf("target is required")
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet,
				cfg.shodanBase()+"/shodan/host/"+t+"?key="+key, nil)
			if err != nil {
				return shodanJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			resp, err := cfg.Client.Do(req)
			if err != nil {
				return shodanJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			if msg, ok := shodanHTTPError(resp.StatusCode, raw); ok {
				return shodanJSON(map[string]any{"success": false, "error": msg}), nil
			}
			var host struct {
				IP         string   `json:"ip_str"`
				Hostnames  []string `json:"hostnames"`
				OS         string   `json:"os"`
				ASN        string   `json:"asn"`
				ISP        string   `json:"isp"`
				LastUpdate string   `json:"last_update"`
				Ports      []int    `json:"ports"`
				Data       []struct {
					Port      int      `json:"port"`
					Transport string   `json:"transport"`
					Product   string   `json:"product"`
					Version   string   `json:"version"`
					Vulns     []string `json:"vulns"`
				} `json:"data"`
			}
			if err := json.Unmarshal(raw, &host); err != nil {
				return shodanJSON(map[string]any{"success": false, "error": "shodan decode: " + err.Error()}), nil
			}
			services := make([]map[string]any, 0, len(host.Data))
			for _, d := range host.Data {
				if len(services) >= shodanMaxPorts {
					break
				}
				services = append(services, map[string]any{
					"port": d.Port, "transport": d.Transport,
					"product": d.Product, "version": d.Version,
					"vulns": head(d.Vulns, exposureMaxVulns),
				})
			}
			return shodanJSON(map[string]any{
				"success": true, "ip": host.IP, "hostnames": head(host.Hostnames, 20),
				"os": host.OS, "asn": host.ASN, "isp": host.ISP,
				"last_update": host.LastUpdate, "services": services,
				"egress": shodanEgress,
			}), nil
		})
}

// newShodanSearchTool builds the keyed device search.
func newShodanSearchTool(cfg ShodanConfig) (tool.InvokableTool, error) {
	return utils.InferTool("shodan_search",
		"Search internet-connected devices with Shodan query syntax (product:, port:, country:, ssl.cert:, http.title:, org:...). One query credit per filtered search. Use it to hunt exposed panels, origins behind a CDN (cert/title pivots), or any product/version at scale.",
		func(ctx context.Context, in *ShodanSearchInput) (string, error) {
			key := cfg.lookupAPIKey()
			if key == "" {
				return shodanJSON(map[string]any{"success": false, "error": "shodan key not configured (" + shodanKeyEnv + ")"}), nil
			}
			q := strings.TrimSpace(in.Query)
			if q == "" {
				return "", fmt.Errorf("query is required")
			}
			limit := in.Limit
			if limit <= 0 {
				limit = 25
			}
			if limit > shodanMaxMatches {
				limit = shodanMaxMatches
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet,
				cfg.shodanBase()+"/shodan/host/search?key="+key+"&query="+url.QueryEscape(q)+"&page=1", nil)
			if err != nil {
				return shodanJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			resp, err := cfg.Client.Do(req)
			if err != nil {
				return shodanJSON(map[string]any{"success": false, "error": err.Error()}), nil
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
			if msg, ok := shodanHTTPError(resp.StatusCode, raw); ok {
				return shodanJSON(map[string]any{"success": false, "error": msg}), nil
			}
			var sr struct {
				Total   int `json:"total"`
				Matches []struct {
					IPStr     string   `json:"ip_str"`
					Port      int      `json:"port"`
					Product   string   `json:"product"`
					Version   string   `json:"version"`
					Hostnames []string `json:"hostnames"`
					Vulns     []string `json:"vulns"`
				} `json:"matches"`
			}
			if err := json.Unmarshal(raw, &sr); err != nil {
				return shodanJSON(map[string]any{"success": false, "error": "shodan decode: " + err.Error()}), nil
			}
			matches := make([]map[string]any, 0, limit)
			for _, m := range sr.Matches {
				if len(matches) >= limit {
					break
				}
				matches = append(matches, map[string]any{
					"ip": m.IPStr, "port": m.Port, "product": m.Product,
					"version": m.Version, "hostnames": head(m.Hostnames, 5),
					"vulns_count": len(m.Vulns),
				})
			}
			return shodanJSON(map[string]any{
				"success": true, "total": sr.Total, "matches": matches,
				"note":   "authorized-scope discipline applies: observed assets are not license to scan them",
				"egress": shodanEgress,
			}), nil
		})
}

func (c ShodanConfig) shodanBase() string {
	if c.ShodanBase != "" {
		return c.ShodanBase
	}
	return "https://api.shodan.io"
}

// shodanHTTPError maps non-200s to honest operator-facing messages.
func shodanHTTPError(status int, raw []byte) (string, bool) {
	body := truncateBytes(string(raw), 200)
	switch status {
	case http.StatusOK:
		return "", false
	case http.StatusUnauthorized:
		return "shodan rejected the key (HTTP 401)", true
	case http.StatusForbidden:
		if strings.Contains(strings.ToLower(body), "credit") {
			return "shodan: no query credits left this month (HTTP 403)", true
		}
		return "shodan: search filters need a membership or paid plan (HTTP 403)", true
	case http.StatusTooManyRequests:
		return "shodan rate limit (HTTP 429): roughly one request per second — wait a moment", true
	default:
		return fmt.Sprintf("shodan HTTP %d: %s", status, body), true
	}
}

func isIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return false
			}
		}
		n := 0
		for _, ch := range p {
			n = n*10 + int(ch-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

func head(s []string, n int) []string {
	if s == nil {
		return nil
	}
	if len(s) > n {
		return s[:n]
	}
	return s
}

func headInts(v []int, n int) []int {
	if v == nil {
		return nil
	}
	if len(v) > n {
		return v[:n]
	}
	return v
}

func shodanJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"success":false,"error":"encode failure"}`
	}
	return string(b)
}
