package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/colibrisec/ojo/internal/model"
)

func fakeOSV(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	oldBase, oldDelay := apiBase, retryDelay
	apiBase, retryDelay = srv.URL, time.Millisecond
	t.Cleanup(func() { apiBase, retryDelay = oldBase, oldDelay })
}

var pkg = []model.Package{{Name: "x", Version: "1.0.0", Ecosystem: model.EcosystemNpm}}

func writeBatch(w http.ResponseWriter, ids ...string) {
	var e batchResultEntry
	for _, id := range ids {
		e.Vulns = append(e.Vulns, struct {
			ID string `json:"id"`
		}{id})
	}
	json.NewEncoder(w).Encode(batchResult{Results: []batchResultEntry{e}})
}

func TestScanRetriesRateLimitedRequests(t *testing.T) {
	var batchCalls, detailCalls int32
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/querybatch") {
			if atomic.AddInt32(&batchCalls, 1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			writeBatch(w, "GHSA-1")
			return
		}
		if atomic.AddInt32(&detailCalls, 1) < 3 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Write([]byte(`{"id":"GHSA-1","aliases":["CVE-2026-1"]}`))
	})
	findings, err := Scan(context.Background(), pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || len(findings[0].Vulns) != 1 || findings[0].Vulns[0].ID != "CVE-2026-1" {
		t.Fatalf("got %+v", findings)
	}
	if got := findings[0].Vulns[0].Aliases; !slices.Equal(got, []string{"GHSA-1"}) {
		t.Errorf("aliases = %v, want the GHSA ID", got)
	}
}

func TestScanFailsWhenAnAdvisoryCantBeFetched(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/querybatch") {
			writeBatch(w, "GHSA-1")
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
	})
	_, err := Scan(context.Background(), pkg)
	if err == nil || !strings.Contains(err.Error(), "GHSA-1") {
		t.Fatalf("want an error naming the advisory, got %v", err)
	}
}

func TestScanFollowsPageTokens(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/querybatch") {
			var req batchRequest
			json.NewDecoder(r.Body).Decode(&req)
			if req.Queries[0].PageToken == "" {
				var e batchResultEntry
				e.Vulns = append(e.Vulns, struct {
					ID string `json:"id"`
				}{"GHSA-1"})
				e.NextPageToken = "p2"
				json.NewEncoder(w).Encode(batchResult{Results: []batchResultEntry{e}})
				return
			}
			writeBatch(w, "GHSA-2")
			return
		}
		id := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		w.Write([]byte(`{"id":"` + id + `"}`))
	})
	findings, err := Scan(context.Background(), pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || len(findings[0].Vulns) != 2 {
		t.Fatalf("want both pages' advisories, got %+v", findings)
	}
}

func TestScanSkipsWithdrawnAdvisories(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/querybatch") {
			writeBatch(w, "GHSA-1")
			return
		}
		w.Write([]byte(`{"id":"GHSA-1","withdrawn":"2025-10-30T05:25:20Z"}`))
	})
	findings, err := Scan(context.Background(), pkg)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Errorf("a withdrawn advisory is not a finding, got %+v", findings)
	}
}
