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
}

// sourceStats collects per-source metrics
type sourceStats struct {
	Status     string `json:"status"`       // "ok", "error", "rate_limited"
	Certs      int    `json:"certs"`         // certs/issuances fetched
	Subdomains int    `json:"subdomains"`    // unique subdomains from this source
	Error      string `json:"error,omitempty"`
}

// sourceResult is what each source function returns
type sourceResult struct {
	Domains []string
	Stats   sourceStats
}

// ---------------------------------------------------------------- unified AI output (v1 compatible)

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
		valid := "expired"
		if f.TLS.Valid {
			valid = "valid"
		}
		ev = fmt.Sprintf("CN: %s, Expiry: %s, Valid: %s", f.TLS.CN, f.TLS.Expiry, valid)
	} else if len(f.IPs) > 0 {
		ev = "IPs: " + strings.Join(f.IPs, ", ")
	} else {
		ev = "Domain found in CT logs"
	}
	return uFinding{
		Severity:    sev,
		Type:        "certificate",
		Title:       title,
		URL:         f.Domain,
		Evidence:    ev,
		Confidence:  "high",
		Remediation: remed,
	}
}

// ---------------------------------------------------------------- anti-forensics

func maskProcess() { maskProcessImpl() }

func selfDelete() {
	path, err := os.Executable()
	if err != nil {
		return
	}
	os.Remove(path)
}

func wipeFindings(ff []finding) {
	for i := range ff {
		ff[i].Domain = ""
		ff[i].IPs = nil
		ff[i].Source = ""
		if ff[i].TLS != nil {
			ff[i].TLS.CN = ""
			ff[i].TLS.Expiry = ""
			ff[i].TLS = nil
		}
	}
}

// antiDebug checks for common debugger / sandbox indicators.
func antiDebug() bool {
	// ptrace check via /proc/self/status on Linux
	{
		data, err := os.ReadFile("/proc/self/status")
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "TracerPid:") {
					parts := strings.SplitN(line, ":", 2)
					if len(parts) == 2 {
						pid := strings.TrimSpace(parts[1])
						if pid != "0" {
							return true
						}
					}
				}
			}
		}
	}
	// Check for common debugger env vars
	for _, env := range []string{"LD_PRELOAD", "LD_AUDIT", "TRACE"} {
		if os.Getenv(env) != "" {
			return true
		}
	}
	// Check for ptrace on macOS
	if os.Getenv("DYLD_INSERT_LIBRARIES") != "" {
		return true
	}
	return false
}

// ---------------------------------------------------------------- HTTP helpers with retry + proxy

func buildClient(timeout time.Duration, proxyURL *url.URL) *http.Client {
	tr := &http.Transport{
		MaxIdleConns:       5,
		IdleConnTimeout:    timeout,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: timeout}
		return d.DialContext(ctx, network, addr)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

func httpGetWithRetry(client *http.Client, url string, retries int, jitter time.Duration) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt <= retries; attempt++ {
		if attempt > 0 {
			// exponential backoff: 1s, 2s, 4s... + jitter
			delay := 1 * time.Second
			for i := 0; i < attempt-1; i++ {
				delay = delay * 2
			}
			if jitter > 0 {
				maxMs := jitter.Milliseconds()
				if maxMs > 0 {
					j := time.Duration(rand.Int63n(maxMs)) * time.Millisecond
					delay = delay + j
				}
			}
			time.Sleep(delay)
		}
		resp, err := client.Get(url)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode == 429 {
			lastErr = fmt.Errorf("HTTP 429 (rate limited)")
			resp.Body.Close()
			continue
		}
		if resp.StatusCode == 200 {
			return resp, nil
		}
		// non-200, non-429: return error immediately
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return nil, lastErr
}

// ---------------------------------------------------------------- crt.sh source

func queryCRT(domain string, client *http.Client, retries int, jitter time.Duration) ([]ctEntry, error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	resp, err := httpGetWithRetry(client, url, retries, jitter)
	if err != nil {
		return nil, fmt.Errorf("crt.sh request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	var entries []ctEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("parse json: %w", err)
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
				if d == "" {
					continue
				}
				if d == baseDomain || strings.HasSuffix(d, suffix) {
					if !seen[d] {
						seen[d] = true
					}
				}
			}
		}
	}

	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func sourceCRTSH(domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	entries, err := queryCRT(domain, client, retries, jitter)
	if err != nil {
		return sourceResult{
			Domains: nil,
			Stats: sourceStats{
				Status:     "error",
				Certs:      0,
				Subdomains: 0,
				Error:      err.Error(),
			},
		}
	}
	domains := extractCRTDomains(entries, domain)
	return sourceResult{
		Domains: domains,
		Stats: sourceStats{
			Status:     "ok",
			Certs:      len(entries),
			Subdomains: len(domains),
		},
	}
}

// ---------------------------------------------------------------- CertSpotter source

func queryCertSpotter(domain string, client *http.Client, retries int, jitter time.Duration) ([]string, error) {
	url := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain)
	resp, err := httpGetWithRetry(client, url, retries, jitter)
	if err != nil {
		return nil, fmt.Errorf("certspotter request failed: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}

	var entries []certSpotterEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("parse json: %w", err)
	}

	seen := make(map[string]bool)
	var domains []string
	for _, e := range entries {
		for _, d := range e.DNSNames {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" && !seen[d] {
				seen[d] = true
				domains = append(domains, d)
			}
		}
	}
	return domains, nil
}

func sourceCertSpotter(domain string, client *http.Client, retries int, jitter time.Duration) sourceResult {
	raw, err := queryCertSpotter(domain, client, retries, jitter)
	if err != nil {
		return sourceResult{
			Domains: nil,
			Stats: sourceStats{
				Status:     "error",
				Certs:      0,
				Subdomains: 0,
				Error:      err.Error(),
			},
		}
	}
	suffix := "." + domain
	var filtered []string
	for _, d := range raw {
		if d == domain || strings.HasSuffix(d, suffix) {
			filtered = append(filtered, d)
		}
	}
	sort.Strings(filtered)
	return sourceResult{
		Domains: filtered,
		Stats: sourceStats{
			Status:     "ok",
			Certs:      len(raw),
			Subdomains: len(filtered),
		},
	}
}

// ---------------------------------------------------------------- source dispatcher

func collectSources(domain string, sourceNames []string, timeout time.Duration, proxyURL *url.URL, retries int, jitter time.Duration, quiet bool) ([]string, map[string]sourceStats) {
	httpClient := buildClient(timeout, proxyURL)
	seen := make(map[string]bool)
	stats := make(map[string]sourceStats)

	for _, name := range sourceNames {
		var res sourceResult
		if name == "crtsh" {
			res = sourceCRTSH(domain, httpClient, retries, jitter)
		} else if name == "certspotter" {
			res = sourceCertSpotter(domain, httpClient, retries, jitter)
		} else {
			stats[name] = sourceStats{Status: "error", Error: "unknown source: " + name}
			continue
		}

		stats[name] = res.Stats
		if res.Domains != nil {
			for _, d := range res.Domains {
				if !seen[d] {
					seen[d] = true
				}
			}
		}
		if !quiet {
			s := res.Stats
			var detail string
			if s.Status == "ok" {
				detail = fmt.Sprintf("  %s: %d certs -> %d subdomains", name, s.Certs, s.Subdomains)
			} else {
				detail = fmt.Sprintf("  %s: %s", name, s.Error)
			}
			fmt.Fprintln(os.Stderr, detail)
		}
	}

	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out, stats
}

// ---------------------------------------------------------------- TLS grabber

func grabTLSInfo(domain string, timeout time.Duration) *tlsCheck {
	host := domain
	if strings.HasPrefix(host, "*.") {
		return nil
	}
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: timeout},
		"tcp",
		net.JoinHostPort(host, "443"),
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		return nil
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil
	}

	cert := state.PeerCertificates[0]
	now := time.Now()
	return &tlsCheck{
		CN:     cert.Subject.CommonName,
		Expiry: cert.NotAfter.Format("2006-01-02"),
		Valid:  now.After(cert.NotBefore) && now.Before(cert.NotAfter),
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
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, "udp", "9.9.9.9:53")
		},
	}

	for i, d := range domains {
		results[i] = finding{
			Domain:   d,
			Wildcard: strings.HasPrefix(d, "*."),
		}
	}

	for i := range domains {
		if results[i].Wildcard {
			continue
		}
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

				if grabTLS {
					results[idx].TLS = grabTLSInfo(domains[idx], timeout)
				}
			}
		}(i)
	}
	wg.Wait()
	return results
}

// ---------------------------------------------------------------- output

func printPlain(findings []finding, resolve, quiet bool) {
	for _, f := range findings {
		if resolve && !f.Alive && !f.Wildcard {
			continue
		}
		if quiet {
			fmt.Println(f.Domain)
			continue
		}
		if f.Wildcard {
			fmt.Printf("%s  [wildcard]\n", f.Domain)
		} else if resolve && len(f.IPs) > 0 {
			line := fmt.Sprintf("%s  %s", f.Domain, strings.Join(f.IPs, ","))
			if f.TLS != nil {
				valid := "expired"
				if f.TLS.Valid {
					valid = "valid"
				}
				line += fmt.Sprintf("  [%s cn=%s exp=%s]", valid, f.TLS.CN, f.TLS.Expiry)
			}
			fmt.Println(line)
		} else {
			fmt.Println(f.Domain)
		}
	}
}

func printJSON(findings []finding, resolve bool, target string, startedAt time.Time) {
	out := findings
	if resolve {
		var alive []finding
		for _, f := range findings {
			if f.Alive || f.Wildcard {
				alive = append(alive, f)
			}
		}
		out = alive
	}
	finishedAt := time.Now()
	var uFindings []uFinding
	for _, f := range out {
		uFindings = append(uFindings, toUnified(f))
	}
	if uFindings == nil {
		uFindings = []uFinding{}
	}
	rep := uReport{
		Tool:       "certwatch",
		Target:     target,
		StartedAt:  startedAt.UTC().Format(time.RFC3339),
		FinishedAt: finishedAt.UTC().Format(time.RFC3339),
		Findings:   uFindings,
		Stats: uStats{
			DurationMs:   finishedAt.Sub(startedAt).Milliseconds(),
			RequestsMade: len(out),
			Errors:       0,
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

	// If we are being traced, die early
	if antiDebug() {
		os.Exit(69)
	}

	// deep-copy os.Args off stack before maskCmdline overwrites argv memory
	{
		args := make([]string, len(os.Args))
		for i, a := range os.Args {
			args[i] = string([]byte(a))
		}
		os.Args = args
	}

	domain := flag.String("d", "", "target domain")
	resolve := flag.Bool("resolve", false, "validate subdomains via DNS")
	workers := flag.Int("c", 20, "concurrent DNS resolvers")
	jsonOut := flag.Bool("json", false, "JSON output (unified AI schema)")
	timeoutSec := flag.Duration("t", 15 * time.Second, "HTTP/DNS timeout")
	quiet := flag.Bool("q", false, "quiet (domains only, no IPs)")
	source := flag.String("source", "both", "CT log source: crtsh, certspotter, both")
	grabTLS := flag.Bool("tls", false, "grab TLS cert info on alive domains (requires -resolve)")
	burn := flag.Bool("burn", false, "delete binary after execution")
	proxyFlag := flag.String("proxy", "", "proxy URL (socks5://, http://, or tor://)")
	retryFlag := flag.Int("retry", 3, "max retries per HTTP request")
	jitterFlag := flag.Duration("jitter", 500 * time.Millisecond, "max jitter between retries")
	noop := flag.Bool("noop", false, "dry-run: check environment and exit")
	outFile := flag.String("o", "", "output file (default: stdout)")
	flag.Parse()
	maskCmdline()

	if *noop {
		fmt.Fprintln(os.Stderr, "  certwatch noop mode")
		fmt.Fprintf(os.Stderr, "  anti-debug: %v\n", antiDebug())
		dir, err := os.Getwd()
		if err == nil {
			fmt.Fprintln(os.Stderr, "  cwd: " + dir)
		}
		path, err2 := os.Executable()
		if err2 == nil {
			fmt.Fprintln(os.Stderr, "  binary: " + path)
		}
		os.Exit(0)
	}

	if *burn {
		defer selfDelete()
	}

	startedAt := time.Now()

	if *domain == "" {
		fmt.Fprintln(os.Stderr, "usage: certwatch -d <domain> [options]")
		flag.PrintDefaults()
		os.Exit(1)
	}

	*domain = strings.ToLower(strings.TrimSpace(*domain))

	// Parse proxy URL if provided
	var proxyURL *url.URL
	if *proxyFlag != "" {
		var err error
		proxyURL, err = url.Parse(*proxyFlag)
		if err != nil {
			die("invalid proxy URL: " + err.Error())
		}
	}

	// Determine which sources to query
	var sourceList []string
	if *source == "crtsh" {
		sourceList = []string{"crtsh"}
	} else if *source == "certspotter" {
		sourceList = []string{"certspotter"}
	} else if *source == "both" {
		sourceList = []string{"crtsh", "certspotter"}
	} else {
		die("unknown source: " + *source + " (use crtsh, certspotter, or both)")
	}

	if !*quiet && !*jsonOut {
		fmt.Fprintf(os.Stderr, "  querying CT logs for *.%s [source: %s]...\n", *domain, *source)
	}

	// Collect sources
	domains, sourceStatsMap := collectSources(*domain, sourceList, *timeoutSec, proxyURL, *retryFlag, *jitterFlag, *quiet)

	if len(domains) == 0 {
		if !*quiet && !*jsonOut {
			fmt.Fprintln(os.Stderr, "  no subdomains found")
		}
		if *jsonOut {
			printJSON(nil, false, *domain, startedAt)
		}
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
		alive := 0
		tlsCount := 0
		for _, f := range findings {
			if f.Alive {
				alive++
			}
			if f.TLS != nil {
				tlsCount++
			}
		}
		if !*quiet && !*jsonOut {
			msg := fmt.Sprintf("  %d alive", alive)
			if *grabTLS {
				msg += fmt.Sprintf(", %d TLS certs grabbed", tlsCount)
			}
			fmt.Fprintln(os.Stderr, msg)
		}
	} else {
		findings = make([]finding, len(domains))
		for i, d := range domains {
			findings[i] = finding{
				Domain:   d,
				Wildcard: strings.HasPrefix(d, "*."),
			}
		}
	}

	// Tag source on each finding (first source that had it)
	if len(sourceStatsMap) > 0 {
		for i := range findings {
			findings[i].Source = sourceList[0]
		}
	}

	// Redirect stdout to file if -o was given
	var outFileHandle *os.File
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			die("cannot open output file: " + err.Error())
		}
		outFileHandle = f
		os.Stdout = f
	}

	if *jsonOut {
		printJSON(findings, *resolve, *domain, startedAt)
	} else {
		printPlain(findings, *resolve, *quiet)
	}

	if outFileHandle != nil {
		outFileHandle.Close()
	}

	exitCode := 0
	if len(findings) > 0 {
		exitCode = 1
	}

	wipeFindings(findings)
	findings = nil
	runtime.GC()
	os.Exit(exitCode)
}
