package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	check := flag.Bool("check", false, "verify control-plane binary readiness and exit")
	flag.Parse()

	if *check {
		fmt.Println("hxwaf-cp M0 skeleton ready (Go stdlib baseline)")
		os.Exit(0)
	}

	fmt.Println("hxwaf-cp M0 skeleton (API Server & Rollout Controller land in v0.5)")
}
