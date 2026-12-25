//go:build darwin

package tlstransport

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// DefaultTCPNotSentLowat limits unsent bytes queued in the macOS kernel TCP send buffer
	// so outer TCP congestion backpressure reaches the userspace Tail-Drop queue promptly.
	DefaultTCPNotSentLowat = 48 * 1024 // 48 KiB

	// DefaultTCPSockBuf caps kernel send/recv buffers to avoid multi-megabyte autotuning bloat.
	DefaultTCPSockBuf = 256 * 1024 // 256 KiB

	defaultTCPKeepAlive = 15 // start keepalive probes after 15s idle (Darwin TCP_KEEPALIVE)
	defaultTCPKeepIntvl = 5  // probe every 5s
	defaultTCPKeepCnt   = 3  // fail after 3 missed probes
)

func tuneTCPConn(conn net.Conn) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetReadBuffer(DefaultTCPSockBuf)
	_ = tc.SetWriteBuffer(DefaultTCPSockBuf)

	rc, err := tc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, DefaultTCPNotSentLowat)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPALIVE, defaultTCPKeepAlive)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPINTVL, defaultTCPKeepIntvl)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_KEEPCNT, defaultTCPKeepCnt)
		_ = unix.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, DefaultTCPSockBuf)
	})
}
