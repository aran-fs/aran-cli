package main

import (
	"flag"
	"testing"
)

func TestParseInterspersedFlags(t *testing.T) {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	cdn := fs.String("cdn", "", "")
	out := fs.String("o", "", "")
	raw := fs.Bool("raw", false, "")

	args := []string{"./demo.mp4.Aran", "--cdn", "https://example.com", "-o", "./demo.mp4", "--raw"}
	if err := parseInterspersedFlags(fs, args); err != nil {
		t.Fatalf("parseInterspersedFlags: %v", err)
	}
	if *cdn != "https://example.com" || *out != "./demo.mp4" || !*raw {
		t.Fatalf("unexpected flags: cdn=%q out=%q raw=%v", *cdn, *out, *raw)
	}
	if fs.NArg() != 1 || fs.Arg(0) != "./demo.mp4.Aran" {
		t.Fatalf("unexpected positional args: %v", fs.Args())
	}
}
