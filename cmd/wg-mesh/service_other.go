//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

func redirectStderrToLogFile(_ *os.File) {}

func defaultCLIStateDir() string {
	return "/etc/wg-mesh"
}

func defaultCLISocketPath() string {
	return filepath.Join(defaultCLIStateDir(), "wg-mesh.sock")
}

func runDaemon(serviceName string, fn func(context.Context) error) error {
	_ = serviceName
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return fn(ctx)
}
