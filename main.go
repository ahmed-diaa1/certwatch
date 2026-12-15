// certwatch checks the TLS certificates of a list of hosts and exits non-zero
// when one is broken or about to expire, so cron can tell you.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

type outcome struct {
	res  Result
	warn bool
}

func main() {
	var (
		list     = flag.String("l", "", "file of hosts, one per line (default: arguments, or standard input)")
		port     = flag.String("port", "443", "port to connect to when the host does not carry one")
		timeout  = flag.Duration("timeout", 10*time.Second, "dial and handshake timeout per host")
		warnDays = flag.Int("warn", 30, "warn when a certificate expires within this many days")
		jsonOut  = flag.Bool("json", false, "print the report as JSON")
		workers  = flag.Int("c", 8, "hosts to check at once")
		sni      = flag.String("servername", "", "override the SNI name for every host")
		quiet    = flag.Bool("q", false, "only print hosts with a problem")
		revoke   = flag.Bool("revocation", false, "fetch the CRL and check it (contacts a URL taken from the certificate)")
	)
	flag.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintf(out, "usage: certwatch [flags] [host...]\n\n")
		fmt.Fprintf(out, "Checks the TLS certificate of each host and reports expiry, issuer, the\n")
		fmt.Fprintf(out, "negotiated version and any verification error. Exits 1 when a host is broken\n")
		fmt.Fprintf(out, "or expires within -warn days, so it can run from cron.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}

	hosts, err := readHosts(flag.Args(), *list)
	if err != nil {
		fmt.Fprintf(os.Stderr, "certwatch: %v\n", err)
		os.Exit(2)
	}
	if len(hosts) == 0 {
		fmt.Fprintln(os.Stderr, "certwatch: no hosts given")
		flag.Usage()
		os.Exit(2)
	}

	opt := Options{Port: *port, Timeout: *timeout, ServerName: *sni, Revocation: *revoke}
	results := make([]outcome, len(hosts))
	var wg sync.WaitGroup
	sem := make(chan struct{}, max(1, *workers))
	for i, h := range hosts {
		wg.Add(1)
		go func(i int, h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			res := Check(h, opt)
			results[i] = outcome{res: res, warn: res.Error == "" && res.DaysLeft <= *warnDays}
		}(i, h)
	}
	wg.Wait()

	problems := 0
	for _, o := range results {
		if o.res.Error != "" || o.warn {
			problems++
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			fmt.Fprintf(os.Stderr, "certwatch: %v\n", err)
			os.Exit(1)
		}
	} else {
		for _, o := range results {
			printResult(o, *quiet, *warnDays)
		}
	}

	if problems > 0 {
		os.Exit(1)
	}
}

func readHosts(args []string, listPath string) ([]string, error) {
	var raw []string
	raw = append(raw, args...)
	if listPath != "" {
		f, err := os.Open(listPath)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			raw = append(raw, sc.Text())
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	if len(raw) == 0 && listPath == "" && len(args) == 0 {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			raw = append(raw, sc.Text())
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	var hosts []string
	for _, h := range raw {
		h = strings.TrimSpace(h)
		if h == "" || strings.HasPrefix(h, "#") {
			continue
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

func printResult(o outcome, quiet bool, warnDays int) {
	r := o.res
	switch {
	case r.Error != "":
		detail := ""
		if !r.NotAfter.IsZero() {
			detail = fmt.Sprintf(" [expired %d days ago, issuer %s]", -r.DaysLeft, r.Issuer)
			if r.DaysLeft >= 0 {
				detail = fmt.Sprintf(" [expires in %d days, issuer %s]", r.DaysLeft, r.Issuer)
			}
		}
		fmt.Printf("%-40s ERROR  %s%s\n", r.Host, r.Error, detail)
	case o.warn:
		fmt.Printf("%-40s WARN   expires in %d days (%s), issuer %s\n", r.Host, r.DaysLeft, r.NotAfter.Format("2006-01-02"), r.Issuer)
	case !quiet:
		extra := ""
		if r.Revocation != "" {
			extra = ", " + r.Revocation
		}
		fmt.Printf("%-40s OK     expires in %d days, %s, %s%s\n", r.Host, r.DaysLeft, r.TLSVersion, r.Issuer, extra)
	}
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
