package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMockUpstreamEndpoints(t *testing.T) {
	srv := httptest.NewServer(newHandler())
	defer srv.Close()

	// 1. Echo endpoint lowercases headers
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/echo", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-HXWAF-Request-ID", "req-123")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var echo struct {
		Path    string            `json:"path"`
		Headers map[string]string `json:"headers"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&echo); err != nil {
		t.Fatal(err)
	}
	if echo.Path != "/v1/echo" || echo.Headers["x-hxwaf-request-id"] != "req-123" {
		t.Fatalf("unexpected echo payload: %+v", echo)
	}

	// 2. SSE streaming endpoint
	sseResp, err := http.Get(srv.URL + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()
	sseBytes, _ := io.ReadAll(sseResp.Body)
	if !strings.Contains(string(sseBytes), "data: chunk-1") || !strings.Contains(string(sseBytes), "data: chunk-3") {
		t.Fatalf("unexpected SSE body: %q", string(sseBytes))
	}

	// 3. Deterministic payload endpoint
	payResp, err := http.Get(srv.URL + "/payload?bytes=2048")
	if err != nil {
		t.Fatal(err)
	}
	defer payResp.Body.Close()
	payBytes, _ := io.ReadAll(payResp.Body)
	if len(payBytes) != 2048 {
		t.Fatalf("expected 2048 bytes, got %d", len(payBytes))
	}
}
