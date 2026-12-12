package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------------------------------------------------------------- types

type ctEntry struct {
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
}

type certSpotterEntry struct {
	DNSNames []string `json:"dns_names"`
}

type tlsCheck struct {
	CN     string `json:"cn"`
	Expiry string `json:"expiry"`
	Valid  bool   `json:"valid"`
}

type finding struct {
	Domain   string    `json:"domain"`
	Wildcard bool      `json:"wildcard,omitempty"`
	Source   string    `json:"source,omitempty"`
	IPs      []string  `json:"ips,omitempty"`
	Alive    bool      `json:"alive,omitempty"`
	TLS      *tlsCheck `json:"tls,omitempty"`
	Tags     []string  `json:"tags,omitempty"`
}

type sourceStats struct {
	Status     string `json:"status"`
	Certs      int    `json:"certs"`
	Subdomains int    `json:"subdomains"`
	Error      string `json:"error,omitempty"`
}

type sourceResult struct {
	Domains []string
	Stats   sourceStats
}

// ---------------------------------------------------------------- unified AI output (v1)

type uFinding struct {
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	Title       string `json:"title"`
	URL         string `json:"url,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Confidence  string `json:"confidence"`
	Remediation string `json:"remediation,omitempty"`
}

type uStats struct {
	DurationMs   int64 `json:"duration_ms"`
	RequestsMade int   `json:"requests_made"`
	Errors       int   `json:"errors"`
}

type uReport struct {
	Tool       string     `json:"tool"`
	Target     string     `json:"target"`
	StartedAt  string     `json:"started_at"`
	FinishedAt string     `json:"finished_at"`
	Findings   []uFinding `json:"findings"`
	Stats      uStats     `json:"stats"`
}

func toUnified(f finding) uFinding {
	sev := "info"
	title := "Certificate for " + f.Domain
	remed := ""
	if f.TLS != nil && !f.TLS.Valid {
		sev = "medium"
		title = "Expired certificate for " + f.Domain
		remed = "Renew the TLS certificate for " + f.Domain
	}
	var ev string
	if f.TLS != nil {
		s := "expired"
		if f.TLS.Valid { s = "valid" }
		ev = fmt.Sprintf("CN: %s, Expiry: %s, Valid: %s", f.TLS.CN, f.TLS.Expiry, s)
	} else if len(f.IPs) > 0 {
		ev = "IPs: " + strings.Join(f.IPs, ", ")
	} else {
		ev = "Domain found in CT logs"
	}
	return uFinding{
		Severity: sev, Type: "certificate", Title: title, URL: f.Domain,
		Evidence: ev, Confidence: "high", Remediation: remed,
	}
}

// ---------------------------------------------------------------- anti-forensics

func maskProcess() { maskProcessImpl() }

func selfDelete() {
	path, err := os.Executable()
	if err != nil { return }
	os.Remove(path)
}

func wipeFindings(ff []finding) {
	for i := range ff {
		ff[i].Domain = ""
		ff[i].IPs = nil
		ff[i].Source = ""
		ff[i].Tags = nil
		if ff[i].TLS != nil {
			ff[i].TLS.CN = ""
			ff[i].TLS.Expiry = ""
			ff[i].TLS = nil
		}
	}
}

func antiDebug() bool {
	{
		data, err := os.ReadFile("/proc/self/status")
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "TracerPid:") {
					parts := strings.SplitN(line, ":", 2)
					if len(parts) == 2 && strings.TrimSpace(parts[1]) != "0" {
						return true
					}
				}
			}
		}
	}
	for _, env := range []string{"LD_PRELOAD", "LD_AUDIT", "TRACE"} {
		if os.Getenv(env) != "" { return true }
	}
	if os.Getenv("DYLD_INSERT_LIBRARIES") != "" { return true }
	return false
}

// ---------------------------------------------------------------- HTTP helpers

func buildClient(timeout time.Duration, proxyURL *url.URL) *http.Client {
	tr := &http.Transport{
		MaxIdleConns: 5, IdleConnTimeout: timeout, TLSHandshakeTimeout: 10 * time.Second,
	}
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{Timeout: timeout}).DialContext(ctx, network, addr)
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func clientDoWithRetry(client *http.Client, req *http.Request, retries int, jitter time.Duration) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			delay := 1 * time.Second
			for i := 0; i < attempt-1; i++ { delay = delay * 2 }
			if jitter > 0 {
				maxMs := jitter.Milliseconds()
				if maxMs > 0 {
					delay = delay + time.Duration(rand.Int63n(maxMs)) * time.Millisecond
				}
			}
			time.Sleep(delay)
		}
		resp, err := client.Do(req)
		if err != nil { lastErr = err; continue }
		if resp.StatusCode == 429 {
			lastErr = fmt.Errorf("HTTP 429 (rate limited)")
			resp.Body.Close()
			continue
		}
		if resp.StatusCode == 200 { return resp, nil }
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return nil, lastErr
}

func getWithRetry(client *http.Client, url string, retries int, jitter time.Duration) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil { return nil, err }
	return clientDoWithRetry(client, req, retries, jitter)
}

func authGetWithRetry(client *http.Client, url string, retries int, jitter time.Duration, authHeader string) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil { return nil, err }
	req.Header.Set("Authorization", authHeader)
	return clientDoWithRetry(client, req, retries, jitter)
}

// ---------------------------------------------------------------- DBR classification

func classifyByIP(ip string) []string {
	var tags []string
	if strings.HasPrefix(ip, "173.245.") || strings.HasPrefix(ip, "103.21.") ||
		strings.HasPrefix(ip, "103.22.") || strings.HasPrefix(ip, "103.31.") ||
		strings.HasPrefix(ip, "141.101.") || strings.HasPrefix(ip, "108.162.") ||
		strings.HasPrefix(ip, "190.93.") || strings.HasPrefix(ip, "188.114.") ||
		strings.HasPrefix(ip, "197.234.") || strings.HasPrefix(ip, "198.27.") ||
		strings.HasPrefix(ip, "162.158.") || strings.HasPrefix(ip, "104.16.") ||
		strings.HasPrefix(ip, "104.17.") || strings.HasPrefix(ip, "104.18.") ||
		strings.HasPrefix(ip, "104.19.") || strings.HasPrefix(ip, "104.20.") ||
		strings.HasPrefix(ip, "104.21.") || strings.HasPrefix(ip, "104.22.") ||
		strings.HasPrefix(ip, "104.23.") || strings.HasPrefix(ip, "104.24.") ||
		strings.HasPrefix(ip, "104.25.") || strings.HasPrefix(ip, "104.26.") ||
		strings.HasPrefix(ip, "104.27.") || strings.HasPrefix(ip, "172.64.") ||
		strings.HasPrefix(ip, "172.65.") || strings.HasPrefix(ip, "172.66.") ||
		strings.HasPrefix(ip, "172.67.") || strings.HasPrefix(ip, "131.") {
		tags = append(tags, "cdn:cloudflare")
	}
	if strings.HasPrefix(ip, "23.") || strings.HasPrefix(ip, "96.") ||
		strings.HasPrefix(ip, "2.16.") || strings.HasPrefix(ip, "2.17.") ||
		strings.HasPrefix(ip, "2.18.") || strings.HasPrefix(ip, "2.19.") ||
		strings.HasPrefix(ip, "2.20.") || strings.HasPrefix(ip, "2.21.") ||
		strings.HasPrefix(ip, "2.22.") || strings.HasPrefix(ip, "2.23.") {
		tags = append(tags, "cdn:akamai")
	}
	if strings.HasPrefix(ip, "151.101.") {
		tags = append(tags, "cdn:fastly")
	}
	if strings.HasPrefix(ip, "52.84.") || strings.HasPrefix(ip, "54.182.") ||
		strings.HasPrefix(ip, "18.") || strings.HasPrefix(ip, "13.") {
		tags = append(tags, "cdn:cloudfront")
	}
	if strings.HasPrefix(ip, "3.") || strings.HasPrefix(ip, "15.") ||
		strings.HasPrefix(ip, "35.") || strings.HasPrefix(ip, "44.") ||
		strings.HasPrefix(ip, "52.") || strings.HasPrefix(ip, "54.") ||
		strings.HasPrefix(ip, "99.") {
		found := false
		for _, t := range tags { if t == "cloud:aws" { found = true } }
		if !found { tags = append(tags, "cloud:aws") }
	}
	if strings.HasPrefix(ip, "8.") || strings.HasPrefix(ip, "34.") ||
		strings.HasPrefix(ip, "107.") || strings.HasPrefix(ip, "142.") ||
		strings.HasPrefix(ip, "209.85.") || strings.HasPrefix(ip, "216.58.") ||
		strings.HasPrefix(ip, "172.217.") || strings.HasPrefix(ip, "172.253.") {
		found := false
		for _, t := range tags { if t == "cloud:gcp" { found = true } }
		if !found { tags = append(tags, "cloud:gcp") }
	}
	if strings.HasPrefix(ip, "20.") || strings.HasPrefix(ip, "40.") ||
		strings.HasPrefix(ip, "65.52.") || strings.HasPrefix(ip, "65.55.") ||
		strings.HasPrefix(ip, "65.54.") || strings.HasPrefix(ip, "157.") ||
		strings.HasPrefix(ip, "168.") || strings.HasPrefix(ip, "191.") {
		found := false
		for _, t := range tags { if t == "cloud:azure" { found = true } }
		if !found { tags = append(tags, "cloud:azure") }
	}
	return tags
}

func hasTag(tags []string, target string) bool {
	for _, t := range tags { if t == target { return true } }
	return false
}

func classifyDomain(domain string, ips []string) []string {
	var tags []string
	if len(ips) > 0 {
		seen := make(map[string]bool)
		for _, ip := range ips {
			for _, t := range classifyByIP(ip) {
				if !seen[t] { seen[t] = true; tags = append(tags, t) }
			}
		}
	}
	dl := strings.ToLower(domain)
	if strings.HasSuffix(dl, ".cloudfront.net") || strings.HasSuffix(dl, ".s3.amazonaws.com") ||
		strings.HasSuffix(dl, ".compute.amazonaws.com") || strings.HasSuffix(dl, ".amazonaws.com") {
		if !hasTag(tags, "cloud:aws") { tags = append(tags, "cloud:aws") }
	}
	if strings.HasSuffix(dl, ".cdn.cloudflare.net") || strings.HasSuffix(dl, ".cloudflare.com") {
		if !hasTag(tags, "cdn:cloudflare") { tags = append(tags, "cdn:cloudflare") }
	}
	if strings.HasSuffix(dl, ".azureedge.net") || strings.HasSuffix(dl, ".azurefd.net") ||
		strings.HasSuffix(dl, ".trafficmanager.net") || strings.HasSuffix(dl, ".azurewebsites.net") {
		if !hasTag(tags, "cloud:azure") { tags = append(tags, "cloud:azure") }
	}
	if strings.HasSuffix(dl, ".appspot.com") || strings.HasSuffix(dl, ".gstatic.com") ||
		strings.HasSuffix(dl, ".googleusercontent.com") || strings.HasSuffix(dl, ".storage.googleapis.com") {
		if !hasTag(tags, "cloud:gcp") { tags = append(tags, "cloud:gcp") }
	}
	return tags
}

// ---------------------------------------------------------------- source: crt.sh

func queryCRT(domain string, client *http.Client, retries int, jitter time.Duration) ([]ctEntry, error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	resp, err := getWithRetry(client, url, retries, jitter)
	if err != nil { return nil, fmt.Errorf("crt.sh: %w", err) }
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil { return nil, fmt.Errorf("read: %w", err) }
	var entries []ctEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	return entries, nil
}

func extractCRTDomains(entries []ctEntry, baseDomain string) []string {
	seen := make(map[string]bool)
	suffix := "." + baseDomain
	for _, e := range entries {
		for _, raw := range []string{e.CommonName, e.NameValue} {
			for _, line := range strings.Split(raw, "\n") {
				d := strings.TrimSpace(strings.ToLower(line))
				if d == "" { continue }
				if d == baseDomain || strings.HasSuffix(d, suffix) {
					seen[d] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen { out = append(out, d) }
	sort.Strings(out)
	return out
}

func sourceCRTSH(domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	entries, err := queryCRT(domain, client, retries, jitter)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: err.Error()}}
	}
	domains := extractCRTDomains(entries, domain)
	return sourceResult{Domains: domains, Stats: sourceStats{Status: "ok", Certs: len(entries), Subdomains: len(domains)}}
}

// ---------------------------------------------------------------- source: certspotter

func queryCertSpotter(domain string, client *http.Client, retries int, jitter time.Duration) ([]string, error) {
	url := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain)
	resp, err := getWithRetry(client, url, retries, jitter)
	if err != nil { return nil, fmt.Errorf("certspotter: %w", err) }
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil { return nil, fmt.Errorf("read: %w", err) }
	var entries []certSpotterEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	seen := make(map[string]bool)
	var domains []string
	for _, e := range entries {
		for _, d := range e.DNSNames {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" && !seen[d] { seen[d] = true; domains = append(domains, d) }
		}
	}
	return domains, nil
}

func sourceCertSpotter(domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	raw, err := queryCertSpotter(domain, client, retries, jitter)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: err.Error()}}
	}
	suffix := "." + domain
	var filtered []string
	for _, d := range raw {
		if d == domain || strings.HasSuffix(d, suffix) { filtered = append(filtered, d) }
	}
	sort.Strings(filtered)
	return sourceResult{Domains: filtered, Stats: sourceStats{Status: "ok", Certs: len(raw), Subdomains: len(filtered)}}
}

// ---------------------------------------------------------------- source: Censys

// extractJSONValues finds all quoted strings inside JSON arrays found after the given key.
// Uses progressive substring (no start-position parameter).
func extractJSONValues(key string, text string) []string {
	var results []string
	rest := text
	for i := 0; i < 200; i++ {
		ki := strings.Index(rest, key)
		if ki < 0 { break }
		afterKey := rest[ki+len(key):]
		bi := strings.Index(afterKey, "[")
		if bi < 0 { break }
		arrayPart := afterKey[bi+1:]
		ei := strings.Index(arrayPart, "]")
		if ei < 0 { break }
		block := arrayPart[:ei]
		rem := block
		for j := 0; j < 200; j++ {
			qs := strings.Index(rem, `"`)
			if qs < 0 { break }
			after := rem[qs+1:]
			qe := strings.Index(after, `"`)
			if qe < 0 { break }
			val := after[:qe]
			results = append(results, val)
			rem = after[qe+1:]
		}
		rest = arrayPart[ei+1:]
	}
	return results
}

func sourceCensys(domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	token := os.Getenv("CENSYS_TOKEN")
	if token == "" {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "no_key", Certs: 0, Subdomains: 0, Error: "CENSYS_TOKEN not set"}}
	}
	url := fmt.Sprintf("https://search.censys.io/api/v2/certificates/search?q=names:%%22%%.%s%%22&per_page=100", domain)
	resp, err := authGetWithRetry(client, url, retries, jitter, "Basic " + token)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: err.Error()}}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: "read: " + err.Error()}}
	}
	names := extractJSONValues(`"names"`, string(body))
	suffix := "." + domain
	seen := make(map[string]bool)
	for _, name := range names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" && (name == domain || strings.HasSuffix(name, suffix)) {
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen { out = append(out, d) }
	sort.Strings(out)
	return sourceResult{Domains: out, Stats: sourceStats{Status: "ok", Certs: 0, Subdomains: len(out)}}
}

// ---------------------------------------------------------------- source: VirusTotal

func sourceVT(domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	key := os.Getenv("VT_API_KEY")
	if key == "" {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "no_key", Certs: 0, Subdomains: 0, Error: "VT_API_KEY not set"}}
	}
	url := fmt.Sprintf("https://www.virustotal.com/api/v3/domains/%s/subdomains?limit=200", domain)
	resp, err := authGetWithRetry(client, url, retries, jitter, "Bearer " + key)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: err.Error()}}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: "read: " + err.Error()}}
	}
	// VT returns {data: [{id: "sub.example.com", type: "domain", ...}]}
	ids := extractJSONValues(`"id"`, string(body))
	suffix := "." + domain
	seen := make(map[string]bool)
	for _, name := range ids {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" && (name == domain || strings.HasSuffix(name, suffix)) {
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen { out = append(out, d) }
	sort.Strings(out)
	return sourceResult{Domains: out, Stats: sourceStats{Status: "ok", Certs: 0, Subdomains: len(out)}}
}

// ---------------------------------------------------------------- source: SecurityTrails

func sourceSecurityTrails(domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	key := os.Getenv("ST_API_KEY")
	if key == "" {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "no_key", Certs: 0, Subdomains: 0, Error: "ST_API_KEY not set"}}
	}
	req, err := http.NewRequest("GET",
		fmt.Sprintf("https://api.securitytrails.com/v1/domain/%s/subdomains", domain), nil)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: "build req"}}
	}
	req.Header.Set("APIKEY", key)
	req.Header.Set("Accept", "application/json")
	resp, err := clientDoWithRetry(client, req, retries, jitter)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: err.Error()}}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: "read: " + err.Error()}}
	}
	// ST returns {subdomains: ["x", "y"], ...}
	vals := extractJSONValues(`"subdomains"`, string(body))
	suffix := "." + domain
	seen := make(map[string]bool)
	for _, sub := range vals {
		sub = strings.ToLower(strings.TrimSpace(sub))
		fqdn := sub + "." + domain
		if strings.HasSuffix(fqdn, suffix) { seen[fqdn] = true }
	}
	out := make([]string, 0, len(seen))
	for d := range seen { out = append(out, d) }
	sort.Strings(out)
	return sourceResult{Domains: out, Stats: sourceStats{Status: "ok", Certs: 0, Subdomains: len(out)}}
}

// ---------------------------------------------------------------- source: Shodan

func sourceShodan(domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	key := os.Getenv("SHODAN_API_KEY")
	if key == "" {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "no_key", Certs: 0, Subdomains: 0, Error: "SHODAN_API_KEY not set"}}
	}
	url := fmt.Sprintf("https://api.shodan.io/dns/domain/%s?key=%s", domain, key)
	resp, err := getWithRetry(client, url, retries, jitter)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: err.Error()}}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: "read: " + err.Error()}}
	}
	// Shodan returns {domain: "...", data: [{subdomain: "x", ...}]}
	vals := extractJSONValues(`"subdomain"`, string(body))
	suffix := "." + domain
	seen := make(map[string]bool)
	for _, sub := range vals {
		sub = strings.ToLower(strings.TrimSpace(sub))
		fqdn := sub + "." + domain
		if strings.HasSuffix(fqdn, suffix) { seen[fqdn] = true }
	}
	out := make([]string, 0, len(seen))
	for d := range seen { out = append(out, d) }
	sort.Strings(out)
	return sourceResult{Domains: out, Stats: sourceStats{Status: "ok", Certs: 0, Subdomains: len(out)}}
}

// ---------------------------------------------------------------- source: Chaos

func sourceChaos(domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	key := os.Getenv("CHAOS_API_KEY")
	if key == "" {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "no_key", Certs: 0, Subdomains: 0, Error: "CHAOS_API_KEY not set"}}
	}
	url := fmt.Sprintf("https://api.projectdiscovery.io/v1/chaos/domains?domain=%s", domain)
	resp, err := authGetWithRetry(client, url, retries, jitter, "Bearer " + key)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: err.Error()}}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: "read: " + err.Error()}}
	}
	vals := extractJSONValues(`"subdomains"`, string(body))
	suffix := "." + domain
	seen := make(map[string]bool)
	for _, name := range vals {
		name = strings.ToLower(strings.TrimSpace(name))
		if name != "" && (name == domain || strings.HasSuffix(name, suffix)) {
			seen[name] = true
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen { out = append(out, d) }
	sort.Strings(out)
	return sourceResult{Domains: out, Stats: sourceStats{Status: "ok", Certs: 0, Subdomains: len(out)}}
}

// ---------------------------------------------------------------- source: BeVigil

func sourceBeVigil(domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	key := os.Getenv("BEVIGIL_API_KEY")
	if key == "" {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "no_key", Certs: 0, Subdomains: 0, Error: "BEVIGIL_API_KEY not set"}}
	}
	url := fmt.Sprintf("https://osint.bevigil.com/api/v1/%s/subdomains", domain)
	resp, err := authGetWithRetry(client, url, retries, jitter, "Bearer " + key)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: err.Error()}}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: "read: " + err.Error()}}
	}
	vals := extractJSONValues(`"subdomains"`, string(body))
	suffix := "." + domain
	seen := make(map[string]bool)
	for _, name := range vals {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" { continue }
		fqdn := name
		if !strings.HasSuffix(fqdn, suffix) {
			fqdn = name + "." + domain
		}
		if strings.HasSuffix(fqdn, suffix) { seen[fqdn] = true }
	}
	out := make([]string, 0, len(seen))
	for d := range seen { out = append(out, d) }
	sort.Strings(out)
	return sourceResult{Domains: out, Stats: sourceStats{Status: "ok", Certs: 0, Subdomains: len(out)}}
}

// ---------------------------------------------------------------- source dispatcher

var allSourceNames = []string{"crtsh", "certspotter", "censys", "vt", "st", "shodan", "chaos", "bevigil"}

func sourceByName(name string, domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	if name == "crtsh" { return sourceCRTSH(domain, client, retries, jitter) }
	if name == "certspotter" { return sourceCertSpotter(domain, client, retries, jitter) }
	if name == "censys" { return sourceCensys(domain, client, retries, jitter) }
	if name == "vt" { return sourceVT(domain, client, retries, jitter) }
	if name == "st" { return sourceSecurityTrails(domain, client, retries, jitter) }
	if name == "shodan" { return sourceShodan(domain, client, retries, jitter) }
	if name == "chaos" { return sourceChaos(domain, client, retries, jitter) }
	if name == "bevigil" { return sourceBeVigil(domain, client, retries, jitter) }
	return sourceResult{Domains: nil, Stats: sourceStats{Status: "error", Certs: 0, Subdomains: 0, Error: "unknown: " + name}}
}

func collectSources(domain string, sourceNames []string, timeout time.Duration,
	proxyURL *url.URL, retries int, jitter time.Duration, quiet bool) ([]string, map[string]sourceStats) {
	httpClient := buildClient(timeout, proxyURL)
	seen := make(map[string]bool)
	stats := make(map[string]sourceStats)
	for _, name := range sourceNames {
		res := sourceByName(name, domain, httpClient, retries, jitter)
		stats[name] = res.Stats
		if res.Domains != nil {
			for _, d := range res.Domains { if !seen[d] { seen[d] = true } }
		}
		if !quiet {
			s := res.Stats
			if s.Status == "ok" {
				fmt.Fprintf(os.Stderr, "  %s: %d subdomains\n", name, s.Subdomains)
			} else if s.Status == "no_key" {
				fmt.Fprintf(os.Stderr, "  %s: skipped (no API key)\n", name)
			} else {
				fmt.Fprintf(os.Stderr, "  %s: %s\n", name, s.Error)
			}
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen { out = append(out, d) }
	sort.Strings(out)
	return out, stats
}

// ---------------------------------------------------------------- TLS grabber

func grabTLSInfo(domain string, timeout time.Duration) *tlsCheck {
	if strings.HasPrefix(domain, "*.") { return nil }
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: timeout}, "tcp",
		net.JoinHostPort(domain, "443"),
		&tls.Config{InsecureSkipVerify: true})
	if err != nil { return nil }
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 { return nil }
	cert := state.PeerCertificates[0]
	now := time.Now()
	return &tlsCheck{
		CN: cert.Subject.CommonName, Expiry: cert.NotAfter.Format("2006-01-02"),
		Valid: now.After(cert.NotBefore) && now.Before(cert.NotAfter),
	}
}

// ---------------------------------------------------------------- DNS resolver + TLS

func resolveDomains(domains []string, workers int, timeout time.Duration, grabTLS bool) []finding {
	results := make([]finding, len(domains))
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: timeout}).DialContext(ctx, "udp", "9.9.9.9:53")
		},
	}
	for i, d := range domains {
		results[i] = finding{Domain: d, Wildcard: strings.HasPrefix(d, "*.")}
	}
	for i := range domains {
		if results[i].Wildcard { continue }
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			ips, err := resolver.LookupHost(ctx, domains[idx])
			cancel()
			if err == nil && len(ips) > 0 {
				results[idx].IPs = ips
				results[idx].Alive = true
				if grabTLS { results[idx].TLS = grabTLSInfo(domains[idx], timeout) }
			}
		}(i)
	}
	wg.Wait()
	return results
}

// ---------------------------------------------------------------- output

func printPlain(findings []finding, resolve, quiet, showTags bool) {
	for _, f := range findings {
		if resolve && !f.Alive && !f.Wildcard { continue }
		if quiet { fmt.Println(f.Domain); continue }
		if f.Wildcard {
			line := f.Domain + "  [wildcard]"
			if showTags && len(f.Tags) > 0 { line += "  " + strings.Join(f.Tags, ",") }
			fmt.Println(line)
		} else if resolve && len(f.IPs) > 0 {
			line := fmt.Sprintf("%s  %s", f.Domain, strings.Join(f.IPs, ","))
			if f.TLS != nil {
				s := "expired"
				if f.TLS.Valid { s = "valid" }
				line += fmt.Sprintf("  [%s cn=%s exp=%s]", s, f.TLS.CN, f.TLS.Expiry)
			}
			if showTags && len(f.Tags) > 0 { line += "  " + strings.Join(f.Tags, ",") }
			fmt.Println(line)
		} else {
			line := f.Domain
			if showTags && len(f.Tags) > 0 { line += "  " + strings.Join(f.Tags, ",") }
			fmt.Println(line)
		}
	}
}

func printJSON(findings []finding, resolve bool, target string, startedAt time.Time) {
	out := findings
	if resolve {
		var alive []finding
		for _, f := range findings {
			if f.Alive || f.Wildcard { alive = append(alive, f) }
		}
		out = alive
	}
	finishedAt := time.Now()
	var uFindings []uFinding
	for _, f := range out { uFindings = append(uFindings, toUnified(f)) }
	if uFindings == nil { uFindings = []uFinding{} }
	rep := uReport{
		Tool: "certwatch", Target: target,
		StartedAt: startedAt.UTC().Format(time.RFC3339),
		FinishedAt: finishedAt.UTC().Format(time.RFC3339),
		Findings: uFindings,
		Stats: uStats{
			DurationMs: finishedAt.Sub(startedAt).Milliseconds(),
			RequestsMade: len(out), Errors: 0,
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(rep)
}

// ---------------------------------------------------------------- main

func die(msg string) {
	fmt.Fprintln(os.Stderr, "  " + msg)
	os.Exit(1)
}

func main() {
	maskProcess()
	if antiDebug() { os.Exit(69) }

	// deep-copy os.Args off stack before maskCmdline overwrites argv memory
	{
		args := make([]string, len(os.Args))
		for i, a := range os.Args { args[i] = string([]byte(a)) }
		os.Args = args
	}

	domain := flag.String("d", "", "target domain")
	resolve := flag.Bool("resolve", false, "validate subdomains via DNS")
	workers := flag.Int("c", 20, "concurrent DNS resolvers")
	jsonOut := flag.Bool("json", false, "JSON output (unified AI schema)")
	timeoutSec := flag.Duration("t", 15 * time.Second, "HTTP/DNS timeout")
	quiet := flag.Bool("q", false, "quiet (domains only, no IPs)")
	source := flag.String("source", "all", "sources: crtsh, certspotter, censys, vt, st, shodan, chaos, bevigil, all")
	grabTLS := flag.Bool("tls", false, "grab TLS cert info on alive domains (needs -resolve)")
	burn := flag.Bool("burn", false, "delete binary after execution")
	proxyFlag := flag.String("proxy", "", "proxy URL (socks5://, http://)")
	retryFlag := flag.Int("retry", 3, "max retries per HTTP request")
	jitterFlag := flag.Duration("jitter", 500 * time.Millisecond, "max jitter between retries")
	noop := flag.Bool("noop", false, "dry-run: check environment and exit")
	outFile := flag.String("o", "", "output file (default: stdout)")
	tagsFlag := flag.Bool("tags", false, "classify CDN/cloud/WAF via DBR")
	flag.Parse()
	maskCmdline()

	if *noop {
		fmt.Fprintln(os.Stderr, "  certwatch noop mode")
		fmt.Fprintf(os.Stderr, "  anti-debug: %v\n", antiDebug())
		dir, err := os.Getwd()
		if err == nil { fmt.Fprintln(os.Stderr, "  cwd: " + dir) }
		path, err2 := os.Executable()
		if err2 == nil { fmt.Fprintln(os.Stderr, "  binary: " + path) }
		os.Exit(0)
	}

	if *burn { defer selfDelete() }
	startedAt := time.Now()

	if *domain == "" {
		fmt.Fprintln(os.Stderr, "usage: certwatch -d <domain> [options]")
		flag.PrintDefaults()
		os.Exit(1)
	}
	*domain = strings.ToLower(strings.TrimSpace(*domain))

	var proxyURL *url.URL
	if *proxyFlag != "" {
		var err error
		proxyURL, err = url.Parse(*proxyFlag)
		if err != nil { die("invalid proxy URL: " + err.Error()) }
	}

	// Determine which sources to query
	var sourceList []string
	if *source == "all" {
		if os.Getenv("CENSYS_TOKEN") != "" { sourceList = append(sourceList, "censys") }
		if os.Getenv("VT_API_KEY") != "" { sourceList = append(sourceList, "vt") }
		if os.Getenv("ST_API_KEY") != "" { sourceList = append(sourceList, "st") }
		if os.Getenv("SHODAN_API_KEY") != "" { sourceList = append(sourceList, "shodan") }
		if os.Getenv("CHAOS_API_KEY") != "" { sourceList = append(sourceList, "chaos") }
		if os.Getenv("BEVIGIL_API_KEY") != "" { sourceList = append(sourceList, "bevigil") }
		sourceList = append(sourceList, "crtsh")
		sourceList = append(sourceList, "certspotter")
	} else {
		sourceList = strings.Split(*source, ",")
	}

	if !*quiet && !*jsonOut {
		fmt.Fprintf(os.Stderr, "  querying CT logs for *.%s [sources: %s]...\n", *domain, strings.Join(sourceList, ","))
	}

	domains, _ := collectSources(*domain, sourceList, *timeoutSec, proxyURL, *retryFlag, *jitterFlag, *quiet)

	if len(domains) == 0 {
		if !*quiet && !*jsonOut { fmt.Fprintln(os.Stderr, "  no subdomains found") }
		if *jsonOut { printJSON(nil, false, *domain, startedAt) }
		os.Exit(0)
	}

	if !*quiet && !*jsonOut {
		fmt.Fprintf(os.Stderr, "  found %d unique subdomains\n", len(domains))
	}

	var findings []finding
	if *resolve {
		if !*quiet && !*jsonOut {
			fmt.Fprintf(os.Stderr, "  resolving DNS (%d workers)...\n", *workers)
		}
		findings = resolveDomains(domains, *workers, *timeoutSec, *grabTLS)
		alive := 0; tlsCount := 0
		for _, f := range findings {
			if f.Alive { alive++ }
			if f.TLS != nil { tlsCount++ }
		}
		if !*quiet && !*jsonOut {
			msg := fmt.Sprintf("  %d alive", alive)
			if *grabTLS { msg += fmt.Sprintf(", %d TLS certs grabbed", tlsCount) }
			fmt.Fprintln(os.Stderr, msg)
		}
	} else {
		findings = make([]finding, len(domains))
		for i, d := range domains {
			findings[i] = finding{Domain: d, Wildcard: strings.HasPrefix(d, "*.")}
		}
	}

	// Source tag
	if len(sourceList) > 0 {
		for i := range findings { findings[i].Source = sourceList[0] }
	}

	// DBR classification
	if *tagsFlag {
		for i := range findings {
			findings[i].Tags = classifyDomain(findings[i].Domain, findings[i].IPs)
		}
	}

	// -o file
	var outFileHandle *os.File
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil { die("cannot open output file: " + err.Error()) }
		outFileHandle = f
		os.Stdout = f
	}

	if *jsonOut {
		printJSON(findings, *resolve, *domain, startedAt)
	} else {
		printPlain(findings, *resolve, *quiet, *tagsFlag)
	}

	if outFileHandle != nil { outFileHandle.Close() }

	exitCode := 0
	if len(findings) > 0 { exitCode = 1 }

	wipeFindings(findings)
	findings = nil
	runtime.GC()
	os.Exit(exitCode)
}
