package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// maxUDPPayload is the maximum payload size of a UDP datagram over IPv4.
	maxUDPPayload = 65507
	// udpPoolBufSize covers standard Ethernet/WireGuard MTU datagrams plus the 2-byte frame header.
	udpPoolBufSize = 2 + 2048
	// udpSendQueueLen bounds per-session queued UDP datagrams to prevent bufferbloat on TCP stalls.
	udpSendQueueLen = 1024
	// udpBatchSize caps the number of datagrams batched per recvmmsg/sendmmsg/writev syscall.
	udpBatchSize = 32
	// udpWriteBatchMaxBytes caps total bytes written in a single writev syscall.
	udpWriteBatchMaxBytes = 128 * 1024
	// udpFrameReadBufSize is the pooled raw TCP read buffer size for zero-copy frame slicing.
	// Must be at least 2*(2+maxUDPPayload) so jumbo datagrams always fit after compaction.
	udpFrameReadBufSize = 136 * 1024
)

var (
	udpFramePool = sync.Pool{
		New: func() any {
			b := make([]byte, udpPoolBufSize)
			return &b
		},
	}

	udpFrameReadBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, udpFrameReadBufSize)
			return &b
		},
	}
)

type udpFrame struct {
	data   []byte // includes 2-byte big-endian length prefix followed by payload
	pooled *[]byte
}

func allocUDPFrame(payload []byte) (udpFrame, bool) {
	n := len(payload)
	if n <= 0 || n > maxUDPPayload {
		return udpFrame{}, false
	}
	lenU16 := uint16(n) // #nosec G115 -- bounds checked above (1 <= n <= 65507)
	need := 2 + n
	if need <= udpPoolBufSize {
		bp := udpFramePool.Get().(*[]byte)
		buf := (*bp)[:need]
		binary.BigEndian.PutUint16(buf[:2], lenU16)
		copy(buf[2:], payload)
		return udpFrame{data: buf, pooled: bp}, true
	}
	buf := make([]byte, need)
	binary.BigEndian.PutUint16(buf[:2], lenU16)
	copy(buf[2:], payload)
	return udpFrame{data: buf}, true
}

func (f udpFrame) release() {
	if f.pooled != nil {
		udpFramePool.Put(f.pooled)
	}
}

// markActive records session activity with a read-only fast path (no time.Now syscall
// or atomic RMW cache-line bouncing on steady traffic).
func markActive(flag *atomic.Bool) {
	if !flag.Load() {
		flag.Store(true)
	}
}

// tuneUDPClient raises buffers on the single local client UDP listener socket.
func tuneUDPClient(c *net.UDPConn) {
	tuneUDPBuffers(c, []int{4 << 20, 2 << 20, 1 << 20, 512 << 10})
}

// tuneUDPServer uses modest buffers per accepted server session to cap kernel memory under load.
func tuneUDPServer(c *net.UDPConn) {
	tuneUDPBuffers(c, []int{1 << 20, 512 << 10, 256 << 10})
}

func tuneUDPBuffers(c *net.UDPConn, sizes []int) {
	for _, sz := range sizes {
		if err := c.SetReadBuffer(sz); err == nil {
			break
		}
	}
	for _, sz := range sizes {
		if err := c.SetWriteBuffer(sz); err == nil {
			break
		}
	}
}

// writeFramedLoop drains frames from sendCh and writes them to tcpConn using zero-copy
// vectored writes (writev) when multiple frames are queued, with zero added latency when idle.
func writeFramedLoop(ctx context.Context, tcpConn net.Conn, sendCh <-chan udpFrame, active *atomic.Bool) error {
	frames := make([]udpFrame, 0, udpBatchSize)
	vecs := make(net.Buffers, 0, udpBatchSize)

	releaseBatch := func() {
		for i := range frames {
			frames[i].release()
			frames[i] = udpFrame{}
		}
		frames = frames[:0]
		clear(vecs)
		vecs = vecs[:0]
	}

	for {
		var first udpFrame
		var ok bool
		select {
		case <-ctx.Done():
			return ctx.Err()
		case first, ok = <-sendCh:
			if !ok {
				return nil
			}
		}

		frames = append(frames, first)
		vecs = append(vecs, first.data)
		totalBytes := len(first.data)

		// Non-blockingly gather any already-queued frames into one writev batch.
		for len(frames) < udpBatchSize && totalBytes < udpWriteBatchMaxBytes {
			select {
			case next, ok := <-sendCh:
				if !ok {
					goto flush
				}
				frames = append(frames, next)
				vecs = append(vecs, next.data)
				totalBytes += len(next.data)
			default:
				goto flush
			}
		}

	flush:
		var err error
		if len(vecs) == 1 {
			_, err = tcpConn.Write(vecs[0])
		} else {
			_, err = vecs.WriteTo(tcpConn)
		}
		releaseBatch()
		if err != nil {
			return err
		}
		markActive(active)
	}
}

// readFramedBatchLoop reads 2-byte length-prefixed UDP frames from tcpConn into a
// pooled buffer and delivers zero-copy batches of up to udpBatchSize payloads to
// onBatch. Payload slices are only valid for the duration of the onBatch call.
// A zero-length frame is treated as a keepalive no-op.
func readFramedBatchLoop(tcpConn net.Conn, active *atomic.Bool, onBatch func(payloads [][]byte) error) error {
	bp := udpFrameReadBufPool.Get().(*[]byte)
	defer udpFrameReadBufPool.Put(bp)
	rxBuf := *bp

	payloads := make([][]byte, 0, udpBatchSize)
	off := 0
	end := 0
	var pendingErr error

	for {
		// Parse all complete frames currently buffered in rxBuf[off:end].
		payloads = payloads[:0]
		for end-off >= 2 && len(payloads) < udpBatchSize {
			n := int(binary.BigEndian.Uint16(rxBuf[off : off+2]))
			if n > maxUDPPayload {
				return fmt.Errorf("udp frame length %d exceeds max %d", n, maxUDPPayload)
			}
			if end-off < 2+n {
				break
			}
			if n == 0 {
				off += 2
				markActive(active)
				continue
			}
			payloads = append(payloads, rxBuf[off+2:off+2+n])
			off += 2 + n
		}

		if len(payloads) > 0 {
			markActive(active)
			if err := onBatch(payloads); err != nil {
				return err
			}
			// If more complete frames remain in rxBuf, deliver them immediately without reading.
			if end-off >= 2 {
				nextLen := int(binary.BigEndian.Uint16(rxBuf[off : off+2]))
				if nextLen <= maxUDPPayload && end-off >= 2+nextLen {
					continue
				}
			}
		}

		if pendingErr != nil {
			if errors.Is(pendingErr, io.EOF) && end > off {
				return io.ErrUnexpectedEOF
			}
			return pendingErr
		}

		// Compact trailing partial frame if needed to make room for the next Read.
		if off == end {
			off = 0
			end = 0
		} else if off > 0 && (len(rxBuf)-end < maxUDPPayload+2) {
			copy(rxBuf, rxBuf[off:end])
			end -= off
			off = 0
		}

		nr, err := tcpConn.Read(rxBuf[end:])
		if nr > 0 {
			end += nr
			pendingErr = err
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && end > off {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
}

// readFramedLoop is a single-datagram convenience wrapper over readFramedBatchLoop.
func readFramedLoop(tcpConn net.Conn, active *atomic.Bool, onDatagram func(payload []byte) error) error {
	return readFramedBatchLoop(tcpConn, active, func(payloads [][]byte) error {
		for _, p := range payloads {
			if err := onDatagram(p); err != nil {
				return err
			}
		}
		return nil
	})
}

// watchIdle invokes onIdle if no activity has been recorded for idleTimeout.
func watchIdle(ctx context.Context, idleTimeout time.Duration, active *atomic.Bool, onIdle func()) {
	if idleTimeout <= 0 {
		return
	}
	checkEvery := idleTimeout / 4
	if checkEvery < 50*time.Millisecond {
		checkEvery = 50 * time.Millisecond
	}
	if checkEvery > 5*time.Second {
		checkEvery = 5 * time.Second
	}
	ticker := time.NewTicker(checkEvery)
	defer ticker.Stop()

	lastSeen := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if active.Swap(false) {
				lastSeen = time.Now()
			} else if time.Since(lastSeen) >= idleTimeout {
				onIdle()
				return
			}
		}
	}
}

// handleServerUDPConn accepts an already-connected TCP tunnel, strips the preface,
// dials a dedicated connected UDP socket to upstreamAddr, and relays framed datagrams.
func handleServerUDPConn(
	ctx context.Context,
	c net.Conn,
	dialer *net.Dialer,
	upstreamAddr string,
	handshakeTimeout time.Duration,
	idleTimeout time.Duration,
	requirePreface bool,
	active int64,
	verbose bool,
) {
	clientConn, mode, err := StripPreface(c, handshakeTimeout)
	if err != nil {
		if verbose {
			log.Printf("preface-relay [server/udp]: %s preface error: %v", c.RemoteAddr(), err)
		}
		return
	}
	if requirePreface && mode == PrefaceNone {
		if verbose {
			log.Printf("preface-relay [server/udp]: %s rejected (missing required preface)", c.RemoteAddr())
		}
		return
	}

	rawUDP, err := dialer.DialContext(ctx, "udp", upstreamAddr)
	if err != nil {
		log.Printf("preface-relay [server/udp]: %s dial udp %s failed: %v", c.RemoteAddr(), upstreamAddr, err)
		return
	}
	udpConn, ok := rawUDP.(*net.UDPConn)
	if !ok {
		_ = rawUDP.Close()
		log.Printf("preface-relay [server/udp]: unexpected non-UDP conn %T", rawUDP)
		return
	}
	defer func() { _ = udpConn.Close() }()
	tuneUDPServer(udpConn)

	if verbose {
		log.Printf("preface-relay [server/udp]: %s -> udp://%s (local %s) detected=%s active=%d",
			c.RemoteAddr(), upstreamAddr, udpConn.LocalAddr(), mode, active)
	}

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Ensure both sockets unblock promptly when the session cancels.
	stopClose := context.AfterFunc(sessCtx, func() {
		_ = c.Close()
		_ = udpConn.Close()
	})
	defer stopClose()

	var activity atomic.Bool
	activity.Store(true)

	var wg sync.WaitGroup

	// Idle watchdog
	if idleTimeout > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			watchIdle(sessCtx, idleTimeout, &activity, cancel)
		}()
	}

	// TCP -> UDP (zero-copy framed TCP read + batched UDP write)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		sender := newUDPBatchSender(udpConn)
		err := readFramedBatchLoop(clientConn, &activity, sender.WriteConnected)
		if err != nil && verbose && sessCtx.Err() == nil && !errors.Is(err, io.EOF) {
			log.Printf("preface-relay [server/udp]: %s tcp->udp ended: %v", c.RemoteAddr(), err)
		}
	}()

	// UDP -> TCP (direct batched UDP read -> writev to TCP; zero intermediate copies)
	if err := relayConnectedUDPToTCP(sessCtx, udpConn, c, &activity); err != nil {
		if verbose && sessCtx.Err() == nil {
			log.Printf("preface-relay [server/udp]: %s udp->tcp ended: %v", c.RemoteAddr(), err)
		}
	}
	cancel()
	wg.Wait()
}

type udpClientSession struct {
	peer     netip.AddrPort
	sendCh   chan udpFrame
	cancel   context.CancelFunc
	activity atomic.Bool
	closed   atomic.Bool
}

// runUDPClient listens on localUDP and maps each local UDP peer address to a
// preface-wrapped TCP tunnel to upstreamAddr.
func runUDPClient(
	ctx context.Context,
	localUDP *net.UDPConn,
	dialer *net.Dialer,
	upstreamAddr string,
	mode PrefaceMode,
	handshakeTimeout time.Duration,
	idleTimeout time.Duration,
	sem chan struct{},
	active *atomic.Int64,
	wg *sync.WaitGroup,
	verbose bool,
) {
	tuneUDPClient(localUDP)

	var (
		mu       sync.Mutex
		sessions = make(map[netip.AddrPort]*udpClientSession)
	)

	stopClose := context.AfterFunc(ctx, func() {
		_ = localUDP.Close()
		mu.Lock()
		for _, s := range sessions {
			s.cancel()
		}
		mu.Unlock()
	})
	defer stopClose()

	removeSession := func(s *udpClientSession) {
		s.closed.Store(true)
		mu.Lock()
		if cur, ok := sessions[s.peer]; ok && cur == s {
			delete(sessions, s.peer)
		}
		mu.Unlock()
	}

	getOrCreateSession := func(peer netip.AddrPort) *udpClientSession {
		mu.Lock()
		if s, ok := sessions[peer]; ok {
			mu.Unlock()
			return s
		}

		// Enforce -max-conns before allocating session resources.
		select {
		case sem <- struct{}{}:
		default:
			mu.Unlock()
			return nil
		}

		sessCtx, cancel := context.WithCancel(ctx)
		s := &udpClientSession{
			peer:   peer,
			sendCh: make(chan udpFrame, udpSendQueueLen),
			cancel: cancel,
		}
		s.activity.Store(true)
		sessions[peer] = s
		mu.Unlock()

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer drainFrames(s.sendCh)
			defer removeSession(s)
			defer cancel()

			cur := active.Add(1)
			defer active.Add(-1)

			serveUDPClientSession(
				sessCtx, s, localUDP, dialer, upstreamAddr,
				mode, handshakeTimeout, idleTimeout, cur, verbose,
			)
		}()

		return s
	}

	var lastPeer netip.AddrPort
	var lastSess *udpClientSession

	dispatch := func(peer netip.AddrPort, payload []byte) {
		if len(payload) == 0 {
			return
		}
		var s *udpClientSession
		if lastSess != nil && peer == lastPeer && !lastSess.closed.Load() {
			s = lastSess
		} else {
			s = getOrCreateSession(peer)
			if s == nil {
				return
			}
			lastPeer = peer
			lastSess = s
		}

		markActive(&s.activity)
		f, ok := allocUDPFrame(payload)
		if !ok {
			return
		}
		select {
		case s.sendCh <- f:
		default:
			f.release()
		}
	}

	readUnconnectedUDPLoop(ctx, localUDP, dispatch)
}

func serveUDPClientSession(
	ctx context.Context,
	s *udpClientSession,
	localUDP *net.UDPConn,
	dialer *net.Dialer,
	upstreamAddr string,
	mode PrefaceMode,
	handshakeTimeout time.Duration,
	idleTimeout time.Duration,
	active int64,
	verbose bool,
) {
	upConn, err := dialer.DialContext(ctx, "tcp", upstreamAddr)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("preface-relay [client/udp]: %s dial %s failed: %v", s.peer, upstreamAddr, err)
			select {
			case <-ctx.Done():
			case <-time.After(100 * time.Millisecond):
			}
		}
		return
	}
	defer func() { _ = upConn.Close() }()
	tuneTCP(upConn)

	if err := ClientHandshake(ctx, upConn, mode, handshakeTimeout); err != nil {
		log.Printf("preface-relay [client/udp]: %s preface(%s) to %s failed: %v", s.peer, mode, upstreamAddr, err)
		return
	}

	if verbose {
		log.Printf("preface-relay [client/udp]: %s -> %s preface=%s active=%d", s.peer, upstreamAddr, mode, active)
	}

	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	stopClose := context.AfterFunc(sessCtx, func() {
		_ = upConn.Close()
	})
	defer stopClose()

	var wg sync.WaitGroup

	if idleTimeout > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			watchIdle(sessCtx, idleTimeout, &s.activity, cancel)
		}()
	}

	// Local UDP -> upstream TCP
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cancel()
		if err := writeFramedLoop(sessCtx, upConn, s.sendCh, &s.activity); err != nil {
			if verbose && sessCtx.Err() == nil {
				log.Printf("preface-relay [client/udp]: %s tcp write ended: %v", s.peer, err)
			}
		}
	}()

	// Upstream TCP -> local UDP peer (zero-copy framed TCP read + batched UDP send)
	sender := newUDPBatchSender(localUDP)
	err = readFramedBatchLoop(upConn, &s.activity, func(payloads [][]byte) error {
		return sender.WriteTo(payloads, s.peer)
	})
	if err != nil && verbose && sessCtx.Err() == nil && !errors.Is(err, io.EOF) {
		log.Printf("preface-relay [client/udp]: %s tcp read ended: %v", s.peer, err)
	}
	cancel()
	wg.Wait()
}

func drainFrames(ch chan udpFrame) {
	for {
		select {
		case f := <-ch:
			f.release()
		default:
			return
		}
	}
}
