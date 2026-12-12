package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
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
	IPs      []string  `json:"ips,omitempty"`
	Alive    bool      `json:"alive,omitempty"`
	TLS      *tlsCheck `json:"tls,omitempty"`
}

// ---------------------------------------------------------------- unified AI output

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
		if ff[i].TLS != nil {
			ff[i].TLS.CN = ""
			ff[i].TLS.Expiry = ""
			ff[i].TLS = nil
		}
	}
}

// ---------------------------------------------------------------- crt.sh query

func queryCRT(domain string, timeout time.Duration) ([]ctEntry, error) {
	client := &http.Client{Timeout: timeout}
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("crt.sh request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("crt.sh returned %d", resp.StatusCode)
	}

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

// ---------------------------------------------------------------- certspotter query

func queryCertSpotter(domain string, timeout time.Duration) ([]string, error) {
	client := &http.Client{Timeout: timeout}
	url := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", domain)
	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("certspotter request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("certspotter returned %d", resp.StatusCode)
	}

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

// ---------------------------------------------------------------- extract unique domains

func extractDomains(entries []ctEntry, baseDomain string) []string {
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
	fmt.Fprintln(os.Stderr, "  "+msg)
	os.Exit(1)
}

func main() {
	maskProcess()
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
	timeout := flag.Duration("t", 15*time.Second, "HTTP/DNS timeout")
	quiet := flag.Bool("q", false, "quiet (domains only, no IPs)")
	source := flag.String("source", "crtsh", "CT log source: crtsh, certspotter, both")
	grabTLS := flag.Bool("tls", false, "grab TLS cert info on alive domains (requires -resolve)")
	burn := flag.Bool("burn", false, "delete binary after execution")
	flag.Parse()
	maskCmdline()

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

	if !*quiet && !*jsonOut {
		fmt.Fprintf(os.Stderr, "  querying CT logs for *.%s [source: %s]...\n", *domain, *source)
	}

	var domains []string

	switch *source {
	case "crtsh":
		entries, err := queryCRT(*domain, *timeout)
		if err != nil {
			die(err.Error())
		}
		domains = extractDomains(entries, *domain)

	case "certspotter":
		d, err := queryCertSpotter(*domain, *timeout)
		if err != nil {
			die(err.Error())
		}
		suffix := "." + *domain
		var filtered []string
		for _, dd := range d {
			if dd == *domain || strings.HasSuffix(dd, suffix) {
				filtered = append(filtered, dd)
			}
		}
		sort.Strings(filtered)
		domains = filtered

	case "both":
		seen := make(map[string]bool)

		entries, err := queryCRT(*domain, *timeout)
		if err != nil {
			if !*quiet && !*jsonOut {
				fmt.Fprintf(os.Stderr, "  crt.sh failed: %v (continuing with certspotter)\n", err)
			}
		} else {
			for _, d := range extractDomains(entries, *domain) {
				if !seen[d] {
					seen[d] = true
				}
			}
		}

		csDomains, err := queryCertSpotter(*domain, *timeout)
		if err != nil {
			if !*quiet && !*jsonOut {
				fmt.Fprintf(os.Stderr, "  certspotter failed: %v\n", err)
			}
		} else {
			suffix := "." + *domain
			for _, d := range csDomains {
				if (d == *domain || strings.HasSuffix(d, suffix)) && !seen[d] {
					seen[d] = true
				}
			}
		}

		domains = make([]string, 0, len(seen))
		for d := range seen {
			domains = append(domains, d)
		}
		sort.Strings(domains)

	default:
		die("unknown source: " + *source + " (use crtsh, certspotter, or both)")
	}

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
		findings = resolveDomains(domains, *workers, *timeout, *grabTLS)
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

	if *jsonOut {
		printJSON(findings, *resolve, *domain, startedAt)
	} else {
		printPlain(findings, *resolve, *quiet)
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
