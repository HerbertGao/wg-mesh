//go:build !linux && !darwin

package tlstransport

import "net"

const (
	DefaultTCPNotSentLowat = 24 * 1024
	DefaultTCPSockBuf      = 256 * 1024
)

func tuneTCPConn(conn net.Conn) {
	tuneTCPConnMode(conn, false)
}

func tuneTCPConnMode(conn net.Conn, _ bool) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetReadBuffer(DefaultTCPSockBuf)
	_ = tc.SetWriteBuffer(DefaultTCPSockBuf)
}
