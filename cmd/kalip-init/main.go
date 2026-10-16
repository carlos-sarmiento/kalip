// kalip-init installs rendered Kalip files when its environment triggers it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/carlos-sarmiento/kalip/internal/kalipinit"
)

const (
	exitUsage   = 64
	exitConfig  = 78
	exitInstall = 74
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(arguments []string) int {
	flags := flag.NewFlagSet("kalip-init", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	modeValue := flags.String("mode", "0660", "installed file mode (0600, 0640, or 0660)")
	if err := flags.Parse(arguments); err != nil {
		printUsage()
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return exitUsage
	}
	arguments = flags.Args()
	fileMode, err := kalipinit.ParseFileMode(*modeValue)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kalip-init: mode:", err)
		return exitUsage
	}

	switch {
	case len(arguments) == 0:
		// Bare invocation is the preferred one-shot interface.
	case arguments[0] == "fetch":
		if len(arguments) != 1 {
			printUsage()
			return exitUsage
		}
	case arguments[0] == "help" || arguments[0] == "-h" || arguments[0] == "--help":
		printUsage()
		return 0
	default:
		printUsage()
		return exitUsage
	}

	if kalipinit.EnvironmentTriggered(os.LookupEnv) {
		cfg, err := kalipinit.LoadEnvironment(os.LookupEnv)
		if err != nil {
			fmt.Fprintln(os.Stderr, "kalip-init: configuration:", err)
			return exitConfig
		}

		cfg.Warnings = os.Stderr

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := kalipinit.InstallWithMode(ctx, cfg, fileMode); err != nil {
			fmt.Fprintln(os.Stderr, "kalip-init:", err)
			return exitInstall
		}
		fmt.Fprintf(os.Stderr, "kalip-init: installed %d rendered file(s)\n", len(cfg.Files))
		stop()
	} else {
		fmt.Fprintln(os.Stderr, "kalip-init: warning: no KALIP_INIT_* configuration found; no configuration file was downloaded from Kalip. The service may be unconfigured and may fail to start.")
	}

	return 0
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "usage: kalip-init [--mode 0600|0640|0660] [fetch]")
}
