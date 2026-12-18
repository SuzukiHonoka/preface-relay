package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func startUDPEchoServer(t *testing.T) (*net.UDPConn, string) {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("resolve udp: %v", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, peer, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], peer)
		}
	}()
	t.Cleanup(func() { _ = conn.Close() })
	return conn, conn.LocalAddr().String()
}

func startServerUDPRelay(
	t *testing.T,
	ctx context.Context,
	upstreamUDP string,
	idleTimeout time.Duration,
	requirePreface bool,
) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("server tcp listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var sessions atomic.Int64
	dialer := &net.Dialer{Timeout: 3 * time.Second}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			sessions.Add(1)
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				tuneTCP(conn)
				handleServerUDPConn(ctx, conn, dialer, upstreamUDP, 3*time.Second, idleTimeout, requirePreface, 1, false)
			}(c)
		}
	}()

	return ln.Addr().String(), &sessions
}

func TestUDPOverTCPEndToEnd(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	for _, mode := range []PrefaceMode{PrefaceSSH, PrefaceH2C, PrefaceNone} {
		t.Run("udp_over_tcp_"+mode.String(), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			srvAddr, _ := startServerUDPRelay(t, ctx, echoAddr, 10*time.Second, false)

			cliAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("resolve cli udp: %v", err)
			}
			cliUDP, err := net.ListenUDP("udp", cliAddr)
			if err != nil {
				t.Fatalf("listen cli udp: %v", err)
			}
			defer func() { _ = cliUDP.Close() }()

			sem := make(chan struct{}, 16)
			var active atomic.Int64
			var wg sync.WaitGroup
			dialer := &net.Dialer{Timeout: 3 * time.Second}

			done := make(chan struct{})
			go func() {
				defer close(done)
				runUDPClient(ctx, cliUDP, dialer, srvAddr, mode, 3*time.Second, 10*time.Second, sem, &active, &wg, false)
			}()
			defer func() {
				cancel()
				<-done
				wg.Wait()
			}()

			// Connect two independent local UDP apps (simulating multiple WireGuard peers / flows).
			for peerIdx := range 2 {
				appConn, err := net.DialTimeout("udp", cliUDP.LocalAddr().String(), 3*time.Second)
				if err != nil {
					t.Fatalf("peer %d dial udp: %v", peerIdx, err)
				}
				defer func() { _ = appConn.Close() }()

				// Send a WireGuard-like header burst + a jumbo datagram > udpPoolBufSize.
				payloads := make([][]byte, 0, 22)
				for i := range 20 {
					p := fmt.Appendf([]byte{0x04, 0x00, 0x00, 0x00}, "peer=%d-seq=%03d-wireguard-payload", peerIdx, i)
					payloads = append(payloads, p)
				}
				jumbo := bytes.Repeat([]byte{byte('A' + peerIdx)}, 4096)
				payloads = append(payloads, jumbo)

				for _, p := range payloads {
					if _, err := appConn.Write(p); err != nil {
						t.Fatalf("peer %d write: %v", peerIdx, err)
					}
				}

				rxBuf := make([]byte, 8192)
				for i, want := range payloads {
					_ = appConn.SetReadDeadline(time.Now().Add(3 * time.Second))
					n, err := appConn.Read(rxBuf)
					if err != nil {
						t.Fatalf("peer %d read #%d: %v", peerIdx, i, err)
					}
					if !bytes.Equal(rxBuf[:n], want) {
						t.Fatalf("peer %d datagram #%d mismatch: got %d bytes, want %d bytes", peerIdx, i, n, len(want))
					}
				}
			}
		})
	}
}

func TestUDPOverTCPIdleTimeoutAndReconnect(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const idle = 250 * time.Millisecond
	srvAddr, srvSessions := startServerUDPRelay(t, ctx, echoAddr, idle, true)

	cliAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	cliUDP, err := net.ListenUDP("udp", cliAddr)
	if err != nil {
		t.Fatalf("listen cli udp: %v", err)
	}
	defer func() { _ = cliUDP.Close() }()

	sem := make(chan struct{}, 16)
	var active atomic.Int64
	var wg sync.WaitGroup
	dialer := &net.Dialer{Timeout: 3 * time.Second}

	done := make(chan struct{})
	go func() {
		defer close(done)
		runUDPClient(ctx, cliUDP, dialer, srvAddr, PrefaceSSH, 3*time.Second, idle, sem, &active, &wg, false)
	}()
	defer func() {
		cancel()
		<-done
		wg.Wait()
	}()

	appConn, err := net.DialTimeout("udp", cliUDP.LocalAddr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer func() { _ = appConn.Close() }()

	roundTrip := func(msg string) {
		t.Helper()
		if _, err := appConn.Write([]byte(msg)); err != nil {
			t.Fatalf("write %q: %v", msg, err)
		}
		buf := make([]byte, 128)
		_ = appConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, err := appConn.Read(buf)
		if err != nil {
			t.Fatalf("read %q: %v", msg, err)
		}
		if string(buf[:n]) != msg {
			t.Fatalf("got %q, want %q", buf[:n], msg)
		}
	}

	// First session.
	roundTrip("before-idle")
	if got := srvSessions.Load(); got != 1 {
		t.Fatalf("server sessions = %d, want 1", got)
	}

	// Wait past idle timeout so both sides close the TCP tunnel.
	deadline := time.Now().Add(2 * time.Second)
	for active.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if got := active.Load(); got != 0 {
		t.Fatalf("expected active sessions to drop to 0 after idle timeout, got %d", got)
	}

	// Sending another datagram from the same local UDP socket should transparently reconnect.
	roundTrip("after-reconnect")
	if got := srvSessions.Load(); got != 2 {
		t.Fatalf("server sessions = %d, want 2 after reconnect", got)
	}
}

func TestReadFramedLoopKeepalive(t *testing.T) {
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()

	go func() {
		defer func() { _ = c1.Close() }()
		var buf bytes.Buffer
		// Zero-length keepalive frame
		buf.Write([]byte{0x00, 0x00})
		// Valid datagram
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], 5)
		buf.Write(hdr[:])
		buf.WriteString("hello")
		// Another keepalive
		buf.Write([]byte{0x00, 0x00})
		_, _ = c1.Write(buf.Bytes())
	}()

	var active atomic.Bool
	var got [][]byte
	_ = readFramedLoop(c2, &active, func(p []byte) error {
		cp := append([]byte(nil), p...)
		got = append(got, cp)
		return nil
	})
	if len(got) != 1 || string(got[0]) != "hello" {
		t.Fatalf("got %q, want [\"hello\"]", got)
	}
}

func TestServerUDPRequirePrefaceRejectsScanner(t *testing.T) {
	_, echoAddr := startUDPEchoServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srvAddr, _ := startServerUDPRelay(t, ctx, echoAddr, 10*time.Second, true)

	// Plain HTTP scanner probe without ssh/h2c preface should be closed promptly.
	c, err := net.DialTimeout("tcp", srvAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial server: %v", err)
	}
	defer func() { _ = c.Close() }()

	if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatalf("write probe: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [16]byte
	n, err := c.Read(buf[:])
	if err == nil || n != 0 {
		t.Fatalf("expected connection closed for unprefaced probe, got n=%d err=%v", n, err)
	}
}

func BenchmarkUDPFrameRelay(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = ln.Close() }()

	srvCh := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			srvCh <- c
		}
	}()

	cliConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = cliConn.Close() }()
	srvConn := <-srvCh
	defer func() { _ = srvConn.Close() }()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sendCh := make(chan udpFrame, udpSendQueueLen)
	var txAct, rxAct atomic.Bool
	go func() {
		_ = writeFramedLoop(ctx, cliConn, sendCh, &txAct)
	}()

	var rxCount atomic.Int64
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_ = readFramedLoop(srvConn, &rxAct, func(p []byte) error {
			rxCount.Add(1)
			return nil
		})
	}()

	payload := bytes.Repeat([]byte{0x42}, 1380)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()

	for range b.N {
		f, _ := allocUDPFrame(payload)
		sendCh <- f
	}
	close(sendCh)
	for rxCount.Load() < int64(b.N) {
		time.Sleep(50 * time.Microsecond)
	}
	b.StopTimer()
	cancel()
	_ = cliConn.Close()
	_ = srvConn.Close()
	<-doneCh
}
