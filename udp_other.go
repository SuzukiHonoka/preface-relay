//go:build !(linux && (amd64 || arm64))

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

type udpBatchSender struct {
	conn *net.UDPConn
}

func newUDPBatchSender(conn *net.UDPConn) *udpBatchSender {
	return &udpBatchSender{conn: conn}
}

func (s *udpBatchSender) WriteConnected(payloads [][]byte) error {
	for _, p := range payloads {
		if _, err := s.conn.Write(p); err != nil && !isTransientUDPErr(err) {
			return err
		}
	}
	return nil
}

func (s *udpBatchSender) WriteTo(payloads [][]byte, peer netip.AddrPort) error {
	for _, p := range payloads {
		if _, err := s.conn.WriteToUDPAddrPort(p, peer); err != nil && !isTransientUDPErr(err) {
			return err
		}
	}
	return nil
}

func isTransientUDPErr(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, syscall.ENOBUFS)
}

// relayConnectedUDPToTCP reads directly into buf[2:] and writes [2B len][payload] to tcpConn
// with zero intermediate copies or channel hops.
func relayConnectedUDPToTCP(ctx context.Context, udpConn *net.UDPConn, tcpConn net.Conn, active *atomic.Bool) error {
	buf := make([]byte, 2+maxUDPPayload)
	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		n, err := udpConn.Read(buf[2:])
		if err != nil {
			return err
		}
		if n <= 0 || n > maxUDPPayload {
			continue
		}
		binary.BigEndian.PutUint16(buf[:2], uint16(n)) // #nosec G115 -- bounds checked (1 <= n <= 65507)
		if _, err := tcpConn.Write(buf[:2+n]); err != nil {
			return err
		}
		markActive(active)
	}
}

func readUnconnectedUDPLoop(ctx context.Context, localUDP *net.UDPConn, onPacket func(peer netip.AddrPort, payload []byte)) {
	buf := make([]byte, maxUDPPayload)
	for {
		n, peer, err := localUDP.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Printf("preface-relay [client/udp]: read error: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if n > 0 {
			onPacket(peer, buf[:n])
		}
	}
}
