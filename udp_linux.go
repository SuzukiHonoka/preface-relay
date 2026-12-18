//go:build linux && (amd64 || arm64)

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"log"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

// Linux kernel ABI syscall numbers for recvmmsg / sendmmsg (amd64 & arm64).
var sysRecvmmsg, sysSendmmsg = func() (uintptr, uintptr) {
	if runtime.GOARCH == "arm64" {
		return 243, 269
	}
	return 299, 307 // amd64
}()

// mmsghdr matches Linux struct mmsghdr on 64-bit architectures (64 bytes).
type mmsghdr struct {
	Hdr syscall.Msghdr
	Len uint32
	_   [4]byte
}

// Compile-time check that mmsghdr matches the 64-byte Linux 64-bit ABI.
var _ [64]byte = [unsafe.Sizeof(mmsghdr{})]byte{}

const (
	// udpSlotStride covers standard Ethernet/WireGuard (1500B) and jumbo LAN (9000B)
	// datagrams plus the 2-byte frame header, keeping pooled per-session memory compact
	// (32 * 9216 = 288 KiB instead of 4 MiB).
	udpSlotStride     = 9216
	udpSlotMaxPayload = udpSlotStride - 2
)

var udpBatchBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpBatchSize*udpSlotStride)
		return &b
	},
}

// udpBatchSender writes up to udpBatchSize datagrams per Linux sendmmsg syscall.
type udpBatchSender struct {
	conn *net.UDPConn
	raw  syscall.RawConn
	msgs [udpBatchSize]mmsghdr
	iovs [udpBatchSize]syscall.Iovec
}

func newUDPBatchSender(conn *net.UDPConn) *udpBatchSender {
	raw, _ := conn.SyscallConn()
	s := &udpBatchSender{conn: conn, raw: raw}
	for i := range udpBatchSize {
		s.msgs[i].Hdr.Iov = &s.iovs[i]
		s.msgs[i].Hdr.Iovlen = 1
	}
	return s
}

func (s *udpBatchSender) WriteConnected(payloads [][]byte) error {
	if len(payloads) == 0 {
		return nil
	}
	if len(payloads) == 1 || s.raw == nil {
		for _, p := range payloads {
			if _, err := s.conn.Write(p); err != nil && !isTransientUDPErr(err) {
				return err
			}
		}
		return nil
	}
	return s.sendBatch(payloads, nil, 0)
}

func (s *udpBatchSender) WriteTo(payloads [][]byte, peer netip.AddrPort) error {
	if len(payloads) == 0 {
		return nil
	}
	// Fall back to stdlib for single datagram or scoped IPv6 zones.
	if len(payloads) == 1 || s.raw == nil || peer.Addr().Zone() != "" {
		for _, p := range payloads {
			if _, err := s.conn.WriteToUDPAddrPort(p, peer); err != nil && !isTransientUDPErr(err) {
				return err
			}
		}
		return nil
	}

	var sa4 syscall.RawSockaddrInet4
	var sa6 syscall.RawSockaddrInet6
	var namePtr *byte
	var nameLen uint32

	addr := peer.Addr()
	portBE := htons(peer.Port())
	if addr.Is4() {
		sa4.Family = syscall.AF_INET
		sa4.Port = portBE
		sa4.Addr = addr.As4()
		// #nosec G103 -- audited pointer to stack RawSockaddrInet4 kept alive across sendBatch.
		namePtr = (*byte)(unsafe.Pointer(&sa4)) //nolint:gosec // G103: Linux sendmmsg sockaddr
		nameLen = uint32(unsafe.Sizeof(sa4))
	} else {
		sa6.Family = syscall.AF_INET6
		sa6.Port = portBE
		sa6.Addr = addr.As16()
		// #nosec G103 -- audited pointer to stack RawSockaddrInet6 kept alive across sendBatch.
		namePtr = (*byte)(unsafe.Pointer(&sa6)) //nolint:gosec // G103: Linux sendmmsg sockaddr
		nameLen = uint32(unsafe.Sizeof(sa6))
	}

	err := s.sendBatch(payloads, namePtr, nameLen)
	runtime.KeepAlive(&sa4)
	runtime.KeepAlive(&sa6)
	return err
}

func (s *udpBatchSender) sendBatch(payloads [][]byte, namePtr *byte, nameLen uint32) error {
	for len(payloads) > 0 {
		n := len(payloads)
		if n > udpBatchSize {
			n = udpBatchSize
		}
		for i := range n {
			p := payloads[i]
			// #nosec G103 -- payloads slice is kept alive via runtime.KeepAlive across Syscall6.
			s.iovs[i].Base = unsafe.SliceData(p) //nolint:gosec // G103: Linux sendmmsg iovec
			s.iovs[i].Len = uint64(len(p))
			s.msgs[i].Hdr.Name = namePtr
			s.msgs[i].Hdr.Namelen = nameLen
			s.msgs[i].Len = 0
		}

		sent := 0
		var sysErr error
		rawErr := s.raw.Write(func(fd uintptr) bool {
			for sent < n {
				r1, _, errno := syscall.Syscall6(
					sysSendmmsg,
					fd,
					// #nosec G103 -- s.msgs is pinned for the duration of Syscall6.
					uintptr(unsafe.Pointer(&s.msgs[sent])), //nolint:gosec // G103: Linux sendmmsg ABI
					uintptr(n-sent),
					syscall.MSG_DONTWAIT,
					0,
					0,
				)
				if errno != 0 {
					if errno == syscall.EINTR {
						continue
					}
					if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
						return false
					}
					// Transient/per-datagram UDP errors should drop the offending datagram, not kill the tunnel.
					if errno == syscall.EMSGSIZE || errno == syscall.ENOBUFS {
						sent++
						continue
					}
					sysErr = errno
					return true
				}
				if r1 == 0 {
					return false
				}
				sent += int(r1)
			}
			return true
		})
		runtime.KeepAlive(payloads)
		for i := range n {
			s.iovs[i].Base = nil
			s.msgs[i].Hdr.Name = nil
		}
		if rawErr != nil {
			return rawErr
		}
		if sysErr != nil {
			return sysErr
		}
		payloads = payloads[n:]
	}
	return nil
}

func isTransientUDPErr(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE) || errors.Is(err, syscall.ENOBUFS)
}

// relayConnectedUDPToTCP reads up to udpBatchSize datagrams per recvmmsg directly into
// pooled pre-framed slots ([2B len][payload]) and flushes them in a single writev syscall to tcpConn.
func relayConnectedUDPToTCP(ctx context.Context, udpConn *net.UDPConn, tcpConn net.Conn, active *atomic.Bool) error {
	raw, err := udpConn.SyscallConn()
	if err != nil {
		return relayConnectedUDPToTCPFallback(ctx, udpConn, tcpConn, active)
	}

	bp := udpBatchBufPool.Get().(*[]byte)
	defer udpBatchBufPool.Put(bp)
	backing := *bp

	var msgs [udpBatchSize]mmsghdr
	var iovs [udpBatchSize]syscall.Iovec
	vecs := make(net.Buffers, 0, udpBatchSize)

	for i := range udpBatchSize {
		slot := backing[i*udpSlotStride : (i+1)*udpSlotStride]
		iovs[i].Base = &slot[2]
		iovs[i].Len = udpSlotMaxPayload
		msgs[i].Hdr.Iov = &iovs[i]
		msgs[i].Hdr.Iovlen = 1
	}

	for {
		var nMsgs int
		var sysErr error
		rawErr := raw.Read(func(fd uintptr) bool {
			for {
				r1, _, errno := syscall.Syscall6(
					sysRecvmmsg,
					fd,
					// #nosec G103 -- msgs is pinned for the duration of Syscall6.
					uintptr(unsafe.Pointer(&msgs[0])), //nolint:gosec // G103: Linux recvmmsg ABI
					udpBatchSize,
					syscall.MSG_DONTWAIT,
					0,
					0,
				)
				if errno != 0 {
					if errno == syscall.EINTR {
						continue
					}
					if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
						return false
					}
					sysErr = errno
					return true
				}
				nMsgs = int(r1)
				return true
			}
		})
		runtime.KeepAlive(backing)
		if rawErr != nil {
			return rawErr
		}
		if sysErr != nil {
			return sysErr
		}
		if nMsgs == 0 {
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			continue
		}

		vecs = vecs[:0]
		for i := range nMsgs {
			// Drop truncated datagrams exceeding udpSlotMaxPayload instead of sending corrupt frames.
			truncated := (msgs[i].Hdr.Flags & syscall.MSG_TRUNC) != 0
			msgs[i].Hdr.Flags = 0
			pktLen := int(msgs[i].Len)
			if truncated || pktLen <= 0 || pktLen > udpSlotMaxPayload {
				continue
			}
			slot := backing[i*udpSlotStride : i*udpSlotStride+2+pktLen]
			binary.BigEndian.PutUint16(slot[:2], uint16(pktLen)) // #nosec G115 -- bounds checked (1 <= pktLen <= 9214)
			vecs = append(vecs, slot)
		}
		if len(vecs) == 0 {
			continue
		}

		var werr error
		if len(vecs) == 1 {
			_, werr = tcpConn.Write(vecs[0])
		} else {
			_, werr = vecs.WriteTo(tcpConn)
		}
		clear(vecs)
		if werr != nil {
			return werr
		}
		markActive(active)
	}
}

func relayConnectedUDPToTCPFallback(ctx context.Context, udpConn *net.UDPConn, tcpConn net.Conn, active *atomic.Bool) error {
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

// readUnconnectedUDPLoop reads up to udpBatchSize datagrams + peer addresses per recvmmsg
// syscall on Linux and dispatches each datagram to onPacket with zero per-packet allocations.
func readUnconnectedUDPLoop(ctx context.Context, localUDP *net.UDPConn, onPacket func(peer netip.AddrPort, payload []byte)) {
	raw, err := localUDP.SyscallConn()
	if err != nil {
		readUnconnectedUDPLoopFallback(ctx, localUDP, onPacket)
		return
	}

	bp := udpBatchBufPool.Get().(*[]byte)
	defer udpBatchBufPool.Put(bp)
	backing := *bp

	var msgs [udpBatchSize]mmsghdr
	var iovs [udpBatchSize]syscall.Iovec
	var addrs [udpBatchSize]syscall.RawSockaddrAny
	const addrSize = uint32(unsafe.Sizeof(syscall.RawSockaddrAny{}))

	for i := range udpBatchSize {
		slot := backing[i*udpSlotStride : (i+1)*udpSlotStride]
		iovs[i].Base = &slot[0]
		iovs[i].Len = udpSlotMaxPayload
		// #nosec G103 -- addrs is kept alive across recvmmsg Syscall6.
		msgs[i].Hdr.Name = (*byte)(unsafe.Pointer(&addrs[i])) //nolint:gosec // G103: Linux recvmmsg sockaddr
		msgs[i].Hdr.Namelen = addrSize
		msgs[i].Hdr.Iov = &iovs[i]
		msgs[i].Hdr.Iovlen = 1
	}

	for {
		var nMsgs int
		var sysErr error
		rawErr := raw.Read(func(fd uintptr) bool {
			for {
				r1, _, errno := syscall.Syscall6(
					sysRecvmmsg,
					fd,
					// #nosec G103 -- msgs is pinned for the duration of Syscall6.
					uintptr(unsafe.Pointer(&msgs[0])), //nolint:gosec // G103: Linux recvmmsg ABI
					udpBatchSize,
					syscall.MSG_DONTWAIT,
					0,
					0,
				)
				if errno != 0 {
					if errno == syscall.EINTR {
						continue
					}
					if errno == syscall.EAGAIN || errno == syscall.EWOULDBLOCK {
						return false
					}
					sysErr = errno
					return true
				}
				nMsgs = int(r1)
				return true
			}
		})
		runtime.KeepAlive(backing)
		runtime.KeepAlive(&addrs)

		if rawErr != nil || sysErr != nil {
			if errors.Is(rawErr, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			err := rawErr
			if err == nil {
				err = sysErr
			}
			log.Printf("preface-relay [client/udp]: recvmmsg error: %v", err)
			time.Sleep(10 * time.Millisecond)
			continue
		}

		for i := range nMsgs {
			// Restore Namelen and clear flags for the next recvmmsg call.
			msgs[i].Hdr.Namelen = addrSize
			truncated := (msgs[i].Hdr.Flags & syscall.MSG_TRUNC) != 0
			msgs[i].Hdr.Flags = 0
			pktLen := int(msgs[i].Len)
			if truncated || pktLen <= 0 || pktLen > udpSlotMaxPayload {
				continue
			}
			peer, ok := rawSockaddrToAddrPort(&addrs[i])
			if !ok {
				continue
			}
			slot := backing[i*udpSlotStride : i*udpSlotStride+pktLen]
			onPacket(peer, slot)
		}
	}
}

func readUnconnectedUDPLoopFallback(ctx context.Context, localUDP *net.UDPConn, onPacket func(peer netip.AddrPort, payload []byte)) {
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

func rawSockaddrToAddrPort(rsa *syscall.RawSockaddrAny) (netip.AddrPort, bool) {
	switch rsa.Addr.Family {
	case syscall.AF_INET:
		// #nosec G103 -- family checked to be AF_INET before cast.
		sa := (*syscall.RawSockaddrInet4)(unsafe.Pointer(rsa)) //nolint:gosec // G103: AF_INET sockaddr decode
		addr := netip.AddrFrom4(sa.Addr)
		return netip.AddrPortFrom(addr, ntohs(sa.Port)), true
	case syscall.AF_INET6:
		// #nosec G103 -- family checked to be AF_INET6 before cast.
		sa := (*syscall.RawSockaddrInet6)(unsafe.Pointer(rsa)) //nolint:gosec // G103: AF_INET6 sockaddr decode
		addr := netip.AddrFrom16(sa.Addr)
		if sa.Scope_id != 0 {
			if iface, err := net.InterfaceByIndex(int(sa.Scope_id)); err == nil {
				addr = addr.WithZone(iface.Name)
			} else {
				addr = addr.WithZone(strconv.FormatUint(uint64(sa.Scope_id), 10))
			}
		}
		return netip.AddrPortFrom(addr, ntohs(sa.Port)), true
	default:
		return netip.AddrPort{}, false
	}
}

func htons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

func ntohs(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}
