package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/dnoe/cargolint/pkg/conformance"
)

var (
	version = "dev"
	commit  = "none"
)

func resolvedVersion() string {
	v := strings.TrimSpace(version)
	if v != "" && v != "dev" {
		return strings.TrimPrefix(v, "v")
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	if v != "" {
		return v
	}
	return "dev"
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}

func run(args []string, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("cargoconform", flag.ContinueOnError)
	fs.SetOutput(stderr)
	baseURL := fs.String("url", "", "Target cargohook URL (e.g. https://cargohook.dev); omit or pass -offline for offline-only checks")
	apiKey := fs.String("api-key", "", "Optional CargoHook API key (defaults to $CARGOHOOK_API_KEY)")
	caseFilter := fs.String("case", "", "Optional case name substring filter")
	jsonOut := fs.Bool("json", false, "Emit full JSON conformance report")
	offline := fs.Bool("offline", false, "Force offline corpus checks only")
	updateGolden := fs.String("update-golden", "", "Optional directory path to regenerate golden outputs")
	showVersion := fs.Bool("version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "cargoconform %s (%s)\n", resolvedVersion(), commit)
		return 0
	}

	resolvedURL := strings.TrimSpace(*baseURL)
	if *offline {
		resolvedURL = ""
	}
	resolvedKey := strings.TrimSpace(*apiKey)
	if resolvedKey == "" {
		resolvedKey = strings.TrimSpace(os.Getenv("CARGOHOOK_API_KEY"))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	rep, err := conformance.Run(ctx, conformance.Config{
		BaseURL:         resolvedURL,
		APIKey:          resolvedKey,
		CaseFilter:      *caseFilter,
		HTTPClient:      client,
		UpdateGoldenDir: strings.TrimSpace(*updateGolden),
	})
	if err != nil {
		fmt.Fprintf(stderr, "conformance error: %v\n", err)
		return 2
	}

	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		target := rep.TargetURL
		if target == "" {
			target = "offline"
		}
		fmt.Fprintf(stdout, "cargoconform  mode=%s  target=%s  passed=%d  failed=%d  skipped=%d\n",
			rep.Mode, target, rep.Passed, rep.Failed, rep.Skipped)
		for _, r := range rep.Results {
			status := "PASS"
			if r.Skipped {
				status = "SKIP"
			} else if !r.Passed {
				status = "FAIL"
			}
			if r.Detail != "" {
				fmt.Fprintf(stdout, "  [%s] %s (%dms): %s\n", status, r.Name, r.DurationMs, r.Detail)
			} else {
				fmt.Fprintf(stdout, "  [%s] %s (%dms)\n", status, r.Name, r.DurationMs)
			}
		}
	}

	if !rep.OK() {
		return 1
	}
	return 0
}
