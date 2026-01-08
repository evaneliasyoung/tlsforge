package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/evaneliasyoung/tlsforge/internal/ca"
	"github.com/evaneliasyoung/tlsforge/internal/config"
	"github.com/evaneliasyoung/tlsforge/internal/issue"
	"github.com/evaneliasyoung/tlsforge/internal/util"
)

func main() {
	var configPath string
	flag.StringVar(&configPath, "config", "config.json", "Path to config.json")
	flag.Parse()

	if flag.NArg() < 1 {
		usage()
		os.Exit(2)
	}

	cfg, err := config.Load(configPath)
	fatalIf(err)

	switch flag.Arg(0) {
	case "init-ca":
		fatalIf(util.EnsureDir(cfg.OutDir))
		_, _, err := ca.EnsureCA(cfg)
		fatalIf(err)
		fmt.Println("CA ready.")
	case "issue":
		issueFlags := flag.NewFlagSet("issue", flag.ExitOnError)
		var prof string
		var all bool
		issueFlags.StringVar(&prof, "profile", "", "Profile key in config.json")
		issueFlags.BoolVar(&all, "all", false, "Issue all profiles")
		_ = issueFlags.Parse(flag.Args()[1:])

		fatalIf(util.EnsureDir(cfg.OutDir))
		caCert, caKey, err := ca.EnsureCA(cfg)
		fatalIf(err)

		if all {
			for k, p := range cfg.Profiles {
				fatalIf(issue.IssueOne(cfg, k, p, caCert, caKey))
			}
			fmt.Println("Issued all profiles.")
			return
		}
		if prof == "" {
			fatalIf(errors.New("missing -profile or -all"))
		}
		p, ok := cfg.Profiles[prof]
		if !ok {
			fatalIf(fmt.Errorf("unknown profile %q", prof))
		}
		fatalIf(issue.IssueOne(cfg, prof, p, caCert, caKey))
		fmt.Println("Issued profile:", prof)
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  tlsforge -config config.json init-ca")
	fmt.Fprintln(os.Stderr, "  tlsforge -config config.json issue <profile>")
	fmt.Fprintln(os.Stderr, "  tlsforge -config config.json issue -all")
}

func fatalIf(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
