//go:build !windows

package discovery

import (
	"context"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func (b *LANBeacon) listenSocket(ctx context.Context) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(ctx, "udp4", fmt.Sprintf("0.0.0.0:%d", b.beaconPort))
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("unexpected packet conn type")
	}
	b.joinMulticastOnLANInterfaces(conn)
	return conn, nil
}

func (b *LANBeacon) joinMulticastOnLANInterfaces(conn *net.UDPConn) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return
	}
	group4 := b.multicastAddr.IP.To4()
	if group4 == nil {
		return
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}
	joinedAny := false
	_ = raw.Control(func(fd uintptr) {
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_LOOP, 0)
		_ = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 1)
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 || ifi.Flags&net.FlagPointToPoint != 0 {
				continue
			}
			if isIgnoredBeaconInterface(ifi.Name) {
				continue
			}
			addrs, err := ifi.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet.IP == nil {
					continue
				}
				v4 := ipNet.IP.To4()
				if v4 == nil || !b.isLANIPAllowed(v4) {
					continue
				}
				mreqn := &unix.IPMreqn{
					Ifindex: int32(ifi.Index),
				}
				copy(mreqn.Multiaddr[:], group4)
				copy(mreqn.Address[:], v4)
				if err := unix.SetsockoptIPMreqn(int(fd), unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, mreqn); err == nil {
					joinedAny = true
				} else {
					// macOS/BSD IP_ADD_MEMBERSHIP expects struct ip_mreq (8 bytes) instead of Linux ip_mreqn.
					mreq := &unix.IPMreq{}
					copy(mreq.Multiaddr[:], group4)
					copy(mreq.Interface[:], v4)
					if err2 := unix.SetsockoptIPMreq(int(fd), unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, mreq); err2 == nil {
						joinedAny = true
					}
				}
				break
			}
		}
		if !joinedAny {
			mreq := &unix.IPMreq{}
			copy(mreq.Multiaddr[:], group4)
			_ = unix.SetsockoptIPMreq(int(fd), unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, mreq)
		}
	})
}
