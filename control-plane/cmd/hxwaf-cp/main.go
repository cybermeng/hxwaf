package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"hxwaf/control-plane/internal/bundle"
	"hxwaf/control-plane/internal/counter"
	"hxwaf/control-plane/internal/cp"
	"hxwaf/control-plane/internal/rollout"
)

func main() {
	check := flag.Bool("check", false, "verify control-plane binary readiness and exit")
	listen := flag.String("listen", "127.0.0.1:19100", "HTTP listen address")
	neverDrop := flag.String("never-drop", "10.10.0.0/16", "comma-separated Never-Drop infrastructure CIDRs")
	flag.Parse()

	if *check {
		fmt.Println("hxwaf-cp v0.5 control plane ready (Go stdlib HTTP + Ed25519 + ACA)")
		os.Exit(0)
	}

	privSeed := os.Getenv("HXWAF_CP_PRIV_KEY")
	pubKey := os.Getenv("HXWAF_CP_PUB_KEY")
	if privSeed == "" || pubKey == "" {
		var err error
		privSeed, pubKey, err = bundle.GenerateEd25519Keypair()
		if err != nil {
			log.Fatalf("generate ed25519 keypair: %v", err)
		}
		log.Printf("generated ephemeral Ed25519 public key: %s", pubKey)
	}

	tokens := make(map[string]cp.Actor)
	if rawTokens := strings.TrimSpace(os.Getenv("HXWAF_CP_TOKENS_JSON")); rawTokens != "" {
		if err := json.Unmarshal([]byte(rawTokens), &tokens); err != nil {
			log.Fatalf("parse HXWAF_CP_TOKENS_JSON: %v", err)
		}
	} else {
		var buf [16]byte
		if _, err := rand.Read(buf[:]); err != nil {
			log.Fatalf("generate bootstrap token: %v", err)
		}
		boot := hex.EncodeToString(buf[:])
		tokens[boot] = cp.Actor{ID: "bootstrap-admin", Tenant: "default", Role: cp.RoleSecurityAdmin}
		log.Printf("generated ephemeral bootstrap admin token (set HXWAF_CP_TOKENS_JSON in production)")
	}

	var ndList []string
	for _, raw := range strings.Split(*neverDrop, ",") {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			ndList = append(ndList, trimmed)
		}
	}

	store, err := cp.NewStore(privSeed, pubKey, ndList)
	if err != nil {
		log.Fatalf("init store: %v", err)
	}
	rc := rollout.NewController(store)
	agg := counter.NewAggregator(store, 65536)
	srv := NewServer(store, rc, agg, tokens)

	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("hxwaf-cp listening on http://%s", *listen)
	log.Fatal(httpSrv.ListenAndServe())
}
