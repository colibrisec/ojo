package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/colibrisec/ojo/internal/model"
)

const (
	detailConcurrency = 10
	maxBatchSize      = 1000
)

var apiBase = "https://api.osv.dev/v1"

var httpClient = &http.Client{}

type batchQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type batchRequest struct {
	Queries []batchQuery `json:"queries"`
}

type batchResultEntry struct {
	Vulns []struct {
		ID string `json:"id"`
	} `json:"vulns"`
	NextPageToken string `json:"next_page_token"`
}

type batchResult struct {
	Results []batchResultEntry `json:"results"`
}

// target is one (name, ecosystem) pair to ask OSV about. Most packages have
// exactly one; see queryTargets for the ones that don't.
type target struct {
	name, ecosystem string
}

// rhelRepos are the OSV ecosystem suffixes a RHEL major version's advisories
// are filed under. An installed rpm doesn't record which repository it came
// from, so each package is checked against all of them.
var rhelRepos = map[string][]string{
	"7": {"::server"},
	"8": {"::baseos", "::appstream"},
	"9": {"::baseos", "::appstream"},
}

const rhelEcosystemPrefix = "Red Hat:enterprise_linux:"

// queryTargets returns what to query OSV for to cover p.
func queryTargets(p model.Package) []target {
	eco := string(p.Ecosystem)
	switch {
	case p.Ecosystem == model.EcosystemCocoaPods:
		// OSV has no CocoaPods ecosystem; Swift advisories are filed against
		// the git repository, which internal/cocoapods resolves into Origin.
		if p.Origin == "" {
			return nil
		}
		return []target{{p.Origin, string(model.EcosystemSwiftURL)}}
	case strings.HasPrefix(eco, rhelEcosystemPrefix):
		if repos, ok := rhelRepos[strings.TrimPrefix(eco, rhelEcosystemPrefix)]; ok {
			targets := make([]target, len(repos))
			for i, repo := range repos {
				targets[i] = target{p.QueryName(), eco + repo}
			}
			return targets
		}
	}
	return []target{{p.QueryName(), eco}}
}

func Scan(ctx context.Context, pkgs []model.Package) ([]model.Finding, error) {
	if len(pkgs) == 0 {
		return nil, nil
	}

	// A package found in several files is asked about once; every copy
	// gets the answer.
	var queries []batchQuery
	var owners [][]int // queries[i] was asked on behalf of each pkgs[owners[i][...]]
	asked := map[batchQuery]int{}
	for i, p := range pkgs {
		for _, t := range queryTargets(p) {
			var q batchQuery
			q.Package.Name = t.name
			q.Package.Ecosystem = t.ecosystem
			q.Version = p.Version
			qi, ok := asked[q]
			if !ok {
				qi = len(queries)
				asked[q] = qi
				queries = append(queries, q)
				owners = append(owners, nil)
			}
			owners[qi] = append(owners[qi], i)
		}
	}

	vulnIDs := make([][]string, len(pkgs))
	record := func(qi int, r batchResultEntry) {
		for _, pkg := range owners[qi] {
			for _, v := range r.Vulns {
				if !slices.Contains(vulnIDs[pkg], v.ID) {
					vulnIDs[pkg] = append(vulnIDs[pkg], v.ID)
				}
			}
		}
	}
	// OSV pages a query's results; the rest are fetched with its token.
	pending := make([]int, len(queries))
	for i := range pending {
		pending[i] = i
	}
	tokens := map[int]string{}
	for len(pending) > 0 {
		var next []int
		for start := 0; start < len(pending); start += maxBatchSize {
			chunk := pending[start:min(start+maxBatchSize, len(pending))]
			batch := make([]batchQuery, len(chunk))
			for i, qi := range chunk {
				batch[i] = queries[qi]
				batch[i].PageToken = tokens[qi]
			}
			var result batchResult
			if err := post(ctx, apiBase+"/querybatch", batchRequest{Queries: batch}, &result); err != nil {
				return nil, fmt.Errorf("osv querybatch: %w", err)
			}
			for i, r := range result.Results {
				if i >= len(chunk) {
					break
				}
				record(chunk[i], r)
				if r.NextPageToken != "" {
					tokens[chunk[i]] = r.NextPageToken
					next = append(next, chunk[i])
				}
			}
		}
		pending = next
	}

	idSet := map[string]struct{}{}
	for _, ids := range vulnIDs {
		for _, id := range ids {
			idSet[id] = struct{}{}
		}
	}
	details, err := fetchDetails(ctx, idSet)
	if err != nil {
		return nil, err
	}

	var findings []model.Finding
	for i, ids := range vulnIDs {
		if len(ids) == 0 {
			continue
		}
		f := model.Finding{Package: pkgs[i]}
		for _, id := range ids {
			if d, ok := details[id]; ok && d.Withdrawn == "" {
				f.Vulns = append(f.Vulns, toVulnerability(d, pkgs[i]))
			}
		}
		if len(f.Vulns) == 0 {
			continue
		}
		f.Vulns = dedupeVulns(f.Vulns)
		findings = append(findings, f)
	}
	return findings, nil
}

type vulnDetail struct {
	ID       string   `json:"id"`
	Summary  string   `json:"summary"`
	Details  string   `json:"details"`
	Aliases  []string `json:"aliases"`
	Upstream []string `json:"upstream"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Affected  []affected `json:"affected"`
	Withdrawn string     `json:"withdrawn,omitempty"`
}

type affected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges   []osvRange `json:"ranges"`
	Versions []string   `json:"versions,omitempty"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

func normalizeSeverity(s string) string {
	if s == "MODERATE" {
		return "MEDIUM"
	}
	return s
}

func preferredID(d vulnDetail) string {
	for _, a := range append(d.Aliases, d.Upstream...) {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	return d.ID
}

func summary(d vulnDetail) string {
	if d.Summary != "" {
		return d.Summary
	}
	const maxLen = 120
	s := d.Details
	if len(s) > maxLen {
		s = strings.TrimSpace(s[:maxLen]) + "..."
	}
	return s
}

func toVulnerability(d vulnDetail, pkg model.Package) model.Vulnerability {
	v := model.Vulnerability{ID: preferredID(d), Summary: summary(d), Severity: "UNKNOWN"}
	for _, a := range append([]string{d.ID}, d.Aliases...) {
		if a != v.ID && !slices.Contains(v.Aliases, a) {
			v.Aliases = append(v.Aliases, a)
		}
	}
	if len(d.Severity) > 0 {
		v.CVSSVector = d.Severity[0].Score
	}
	switch {
	case d.DatabaseSpecific.Severity != "":
		// GHSA-style human-reviewed label; prefer it when present.
		v.Severity = normalizeSeverity(d.DatabaseSpecific.Severity)
	default:
		if label, ok := cvss3SeverityLabel(v.CVSSVector); ok {
			v.Severity = label
		}
	}
	if len(d.References) > 0 {
		v.URL = d.References[0].URL
	}
	v.FixedVersion = resolveFixedVersion(d, pkg)
	return v
}

// fetchDetails fetches every advisory. One that still fails after retries
// fails the scan: a missing advisory would otherwise read as a clean result.
func fetchDetails(ctx context.Context, ids map[string]struct{}) (map[string]vulnDetail, error) {
	out := make(map[string]vulnDetail, len(ids))
	var failed []string
	var firstErr error
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, detailConcurrency)

	for id := range ids {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			var d vulnDetail
			err := get(ctx, apiBase+"/vulns/"+id, &d)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed = append(failed, id)
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			out[id] = d
		}()
	}
	wg.Wait()
	if len(failed) > 0 {
		sort.Strings(failed)
		const shown = 5
		list := failed
		if len(list) > shown {
			list = list[:shown]
		}
		more := ""
		if len(failed) > shown {
			more = fmt.Sprintf(" and %d more", len(failed)-shown)
		}
		return nil, fmt.Errorf("osv: couldn't fetch %d advisories (%s%s): %w", len(failed), strings.Join(list, ", "), more, firstErr)
	}
	return out, nil
}

func post(ctx context.Context, url string, body, out any) error {
	buf, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return do(req, out)
}

func get(ctx context.Context, url string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	return do(req, out)
}

var retryDelay = 500 * time.Millisecond

const maxAttempts = 5

type statusError struct {
	code int
	body string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("unexpected status %d: %s", e.code, e.body)
}

func retryable(err error) bool {
	var se *statusError
	if errors.As(err, &se) {
		return se.code == http.StatusTooManyRequests || se.code >= 500
	}
	return !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
}

// do sends req, retrying network errors, 429s and 5xx responses with
// exponential backoff (or the server's Retry-After).
func do(req *http.Request, out any) error {
	var body []byte
	if req.Body != nil {
		var err error
		if body, err = io.ReadAll(req.Body); err != nil {
			return err
		}
	}
	delay := retryDelay
	for attempt := 1; ; attempt++ {
		if body != nil {
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
		wait, err := doOnce(req, out)
		if err == nil || attempt == maxAttempts || !retryable(err) {
			return err
		}
		if wait <= 0 {
			wait = delay
		}
		delay *= 2
		select {
		case <-req.Context().Done():
			return req.Context().Err()
		case <-time.After(wait):
		}
	}
}

func doOnce(req *http.Request, out any) (time.Duration, error) {
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var wait time.Duration
		if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
			wait = min(time.Duration(s)*time.Second, 30*time.Second)
		}
		return wait, &statusError{resp.StatusCode, strings.TrimSpace(string(b))}
	}
	return 0, json.NewDecoder(resp.Body).Decode(out)
}
