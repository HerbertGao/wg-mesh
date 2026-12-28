//go:build linux

package tlstransport

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// DefaultTCPNotSentLowat limits unsent bytes queued in the Linux kernel TCP send buffer
	// so outer TCP congestion backpressure reaches the userspace Tail-Drop queue promptly
	// without starving 150-400ms cross-border/cellular BDP.
	DefaultTCPNotSentLowat = 48 * 1024 // 48 KiB

	// DefaultTCPSockBuf caps kernel send/recv buffers to avoid multi-megabyte autotuning bloat.
	DefaultTCPSockBuf = 256 * 1024 // 256 KiB

	// DefaultTCPUserTimeout fails silently blackholed/half-open TCP lanes in 12s instead of 15m.
	DefaultTCPUserTimeout = 12000 // 12 seconds in milliseconds
	defaultTCPKeepIdle    = 15    // start keepalive probes after 15s idle
	defaultTCPKeepIntvl   = 5     // probe every 5s
	defaultTCPKeepCnt     = 3     // fail after 3 missed probes (~30s max idle detect)
	powerSaveTCPKeepIdle  = 90    // relaxed keepalive idle in power-save mode to allow radio sleep
	powerSaveTCPKeepIntvl = 15
)

func tuneTCPConn(conn net.Conn) {
	tuneTCPConnMode(conn, false)
}

func tuneTCPConnMode(conn net.Conn, powerSave bool) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetReadBuffer(DefaultTCPSockBuf)
	_ = tc.SetWriteBuffer(DefaultTCPSockBuf)

	keepIdle := defaultTCPKeepIdle
	keepIntvl := defaultTCPKeepIntvl
	if powerSave {
		keepIdle = powerSaveTCPKeepIdle
		keepIntvl = powerSaveTCPKeepIntvl
	}

	rc, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, DefaultTCPNotSentLowat)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, DefaultTCPUserTimeout)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPIDLE, keepIdle)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, keepIntvl)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPCNT, defaultTCPKeepCnt)
		_ = unix.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, DefaultTCPSockBuf)
	})
}
