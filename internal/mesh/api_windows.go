//go:build windows

package mesh

import (
	"net"
	"os"
	"path/filepath"
)

func defaultStateDir() string {
	if pd := os.Getenv("ProgramData"); pd != "" {
		return filepath.Join(pd, "wg-mesh")
	}
	return `C:\ProgramData\wg-mesh`
}

func listenLocalAPISocket(socketPath string) (net.Listener, error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// Windows AF_UNIX reparse points cannot be renamed while bound; remove stale file first.
	_ = os.Remove(socketPath)
	return net.Listen("unix", socketPath)
}
