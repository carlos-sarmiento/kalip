// kalip-init installs rendered Kalip files before handing control to a service.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/carlos-sarmiento/kalip/internal/kalipinit"
	"golang.org/x/sys/unix"
)

const (
	exitUsage     = 64
	exitConfig    = 78
	exitInstall   = 74
	exitCannotRun = 126
	exitNotFound  = 127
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
	if len(arguments) == 0 {
		printUsage()
		return exitUsage
	}
	fileMode, err := kalipinit.ParseFileMode(*modeValue)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kalip-init: mode:", err)
		return exitUsage
	}

	var command []string
	switch arguments[0] {
	case "fetch":
		if len(arguments) != 1 {
			printUsage()
			return exitUsage
		}
	case "exec":
		if len(arguments) < 3 || arguments[1] != "--" {
			printUsage()
			return exitUsage
		}
		command = arguments[2:]
	case "help", "-h", "--help":
		printUsage()
		return 0
	default:
		printUsage()
		return exitUsage
	}

	cfg, err := kalipinit.LoadEnvironment(os.LookupEnv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kalip-init: configuration:", err)
		return exitConfig
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := kalipinit.InstallWithMode(ctx, cfg, fileMode); err != nil {
		fmt.Fprintln(os.Stderr, "kalip-init:", err)
		return exitInstall
	}
	fmt.Fprintf(os.Stderr, "kalip-init: installed %d rendered file(s)\n", len(cfg.Files))

	if len(command) == 0 {
		return 0
	}
	stop()
	executable, err := exec.LookPath(command[0])
	if err != nil {
		fmt.Fprintf(os.Stderr, "kalip-init: command not found: %s\n", command[0])
		return exitNotFound
	}
	if err := unix.Exec(executable, command, os.Environ()); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return exitNotFound
		}
		fmt.Fprintln(os.Stderr, "kalip-init: execute command:", err)
		return exitCannotRun
	}
	return 0
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "usage: kalip-init [--mode 0600|0640|0660] fetch | kalip-init [--mode 0600|0640|0660] exec -- command [args...]")
}
