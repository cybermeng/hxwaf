package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const maxPayloadBytes = 10 * 1024 * 1024

func newHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)

		flusher, ok := w.(http.Flusher)
		for i := 1; i <= 3; i++ {
			_, _ = fmt.Fprintf(w, "data: chunk-%d\n\n", i)
			if ok {
				flusher.Flush()
			}
			time.Sleep(20 * time.Millisecond)
		}
	})

	mux.HandleFunc("/payload", func(w http.ResponseWriter, r *http.Request) {
		n := 1024
		if raw := r.URL.Query().Get("bytes"); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 0 {
				n = parsed
			}
		}
		if n > maxPayloadBytes {
			n = maxPayloadBytes
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("A"), n))
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		hdrs := make(map[string]string, len(r.Header))
		for k, vals := range r.Header {
			hdrs[strings.ToLower(k)] = strings.Join(vals, ", ")
		}
		resp := map[string]any{
			"method":  r.Method,
			"path":    r.URL.Path,
			"host":    r.Host,
			"headers": hdrs,
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
	})

	return mux
}

func main() {
	listen := flag.String("listen", "127.0.0.1:18080", "TCP listen address")
	flag.Parse()

	srv := &http.Server{
		Addr:              *listen,
		Handler:           newHandler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("mock-upstream listening on %s", *listen)
	log.Fatal(srv.ListenAndServe())
}
