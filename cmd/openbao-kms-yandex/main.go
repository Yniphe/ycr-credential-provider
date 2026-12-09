package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Yniphe/ycr-credential-provider/internal/kms"
	"github.com/openbao/go-kms-wrapping/plugin/v2"
	wrapping "github.com/openbao/go-kms-wrapping/v2"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr, servePlugin); err != nil {
		fmt.Fprintf(os.Stderr, "openbao-kms-yandex: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer, serve func()) error {
	if len(args) == 0 {
		serve()
		return nil
	}

	flags := flag.NewFlagSet("openbao-kms-yandex", flag.ContinueOnError)
	flags.SetOutput(stderr)
	showVersion := flags.Bool("version", false, "print version information")
	installTo := flags.String("install-to", "", "atomically copy this plugin binary to the target path and exit")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}
	if *showVersion {
		_, err := fmt.Fprintf(stdout, "openbao-kms-yandex %s (commit %s, built %s)\n", version, commit, date)
		return err
	}
	if dest := strings.TrimSpace(*installTo); dest != "" {
		return installSelf(dest)
	}

	serve()
	return nil
}

func servePlugin() {
	plugin.Serve(&plugin.ServeOpts{
		WrapperFactoryFunc: func() wrapping.Wrapper {
			return kms.NewWrapper(kms.WithUserAgent("openbao-kms-yandex/" + version))
		},
	})
}

func installSelf(dest string) error {
	src, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	return copyExecutable(src, dest)
}

func copyExecutable(src, dest string) error {
	dest = filepath.Clean(dest)
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create target directory: %w", err)
	}

	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open source binary: %w", err)
	}
	defer in.Close()

	tmp, err := os.CreateTemp(dir, ".openbao-kms-yandex-*")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("copy plugin binary: %w", err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod plugin binary: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync plugin binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close plugin binary: %w", err)
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return fmt.Errorf("install plugin binary to %s: %w", dest, err)
	}
	cleanup = false
	return nil
}
