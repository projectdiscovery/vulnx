package main

import (
	"os"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/vulnx/v2/cmd/vulnx/clis"
	"github.com/projectdiscovery/vulnx/v2/internal/scan"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == scan.RuntimeWorkerArg {
		if err := scan.RunRuntimeWorker(os.Stdin, os.Stdout); err != nil {
			gologger.Fatal().Msgf("Runtime worker failed: %s", err)
		}
		return
	}
	if err := clis.Execute(); err != nil {
		gologger.Fatal().Msgf("Could not execute CLI: %s", err)
	}
}
