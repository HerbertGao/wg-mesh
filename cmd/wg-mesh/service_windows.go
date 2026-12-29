//go:build windows

package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

// redirectStderrToLogFile points Windows STD_ERROR_HANDLE at lf so Go runtime.winthrow
// (which writes to fd 2 via GetStdHandle and bypasses debug.SetCrashOutput when m.dying==0)
// still captures full exception details and stack traces in Windows Service logs.
func redirectStderrToLogFile(lf *os.File) {
	if lf == nil {
		return
	}
	if err := windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(lf.Fd())); err != nil {
		log.Printf("[wg-mesh] warn: SetStdHandle(STD_ERROR_HANDLE): %v", err)
	}
}

func defaultCLIStateDir() string {
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, "wg-mesh")
	}
	return `C:\ProgramData\wg-mesh`
}

func defaultCLISocketPath() string {
	return filepath.Join(defaultCLIStateDir(), "wg-mesh.sock")
}

type wgMeshWinService struct {
	runFn func(context.Context) error
}

func (s *wgMeshWinService) Execute(args []string, req <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- s.runFn(ctx)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case err := <-done:
			changes <- svc.Status{State: svc.StopPending}
			if err != nil && err != context.Canceled {
				log.Printf("[win-svc] engine exited with error: %v", err)
				return false, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(8 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func runDaemon(serviceName string, fn func(context.Context) error) error {
	isSvc, err := svc.IsWindowsService()
	if err == nil && isSvc {
		if serviceName == "" {
			serviceName = "wg-mesh"
		}
		return svc.Run(serviceName, &wgMeshWinService{runFn: fn})
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	return fn(ctx)
}
