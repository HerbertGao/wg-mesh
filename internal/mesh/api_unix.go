//go:build !windows

package mesh

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
)

func defaultStateDir() string {
	return "/etc/wg-mesh"
}

func listenLocalAPISocket(socketPath string) (net.Listener, error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, err
	}

	// Bind a randomized temporary socket inside the 0700 directory, chmod 0600 BEFORE publishing,
	// then atomically rename into place so there is zero Listen->Chmod permission race window!
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmpSock := filepath.Join(dir, ".wg-mesh-"+hex.EncodeToString(rnd[:])+".sock")
	_ = os.Remove(tmpSock)

	ln, err := net.Listen("unix", tmpSock)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(tmpSock, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpSock)
		return nil, err
	}
	if err := os.Rename(tmpSock, socketPath); err != nil {
		_ = ln.Close()
		_ = os.Remove(tmpSock)
		return nil, err
	}
	return ln, nil
}
