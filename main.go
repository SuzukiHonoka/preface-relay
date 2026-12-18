package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// tcpKeepAliveConfig detects dead/blackholed TCP connections in ~30s (15s + 3*5s)
// rather than Linux's default ~5 minutes.
var tcpKeepAliveConfig = net.KeepAliveConfig{
	Enable:   true,
	Idle:     15 * time.Second,
	Interval: 5 * time.Second,
	Count:    3,
}

func main() {
	os.Exit(run())
}

func run() int {
	var (
		modeFlag         = flag.String("mode", "server", "relay role: server (strip preface) or client (inject preface)")
		protoFlag        = flag.String("proto", "tcp", "payload protocol to relay: tcp or udp (UDP-over-TCP)")
		prefaceFlag      = flag.String("preface", "ssh", "preface to inject in client mode: ssh, h2c, or none")
		requirePreface   = flag.Bool("require-preface", false, "in server mode, reject connections without an ssh or h2c preface")
		listenAddr       = flag.String("listen", "127.0.0.1:9000", "address to listen on (TCP, or UDP in client -proto udp mode)")
		upstreamAddr     = flag.String("upstream", "", "upstream address (host:port)")
		handshakeTimeout = flag.Duration("handshake-timeout", 5*time.Second, "max duration to complete preface handshake")
		dialTimeout      = flag.Duration("dial-timeout", 5*time.Second, "max duration to dial upstream")
		udpIdleTimeout   = flag.Duration("udp-idle-timeout", 2*time.Minute, "close idle UDP-over-TCP sessions after this duration (0 disables)")
		maxConns         = flag.Int("max-conns", 4096, "maximum concurrent relayed connections/sessions")
		verbose          = flag.Bool("v", false, "log each connection")
	)
	flag.Parse()

	role := strings.ToLower(strings.TrimSpace(*modeFlag))
	if role != "server" && role != "client" {
		log.Fatalf("preface-relay: invalid -mode %q (want server or client)", *modeFlag)
	}
	proto := strings.ToLower(strings.TrimSpace(*protoFlag))
	if proto != "tcp" && proto != "udp" {
		log.Fatalf("preface-relay: invalid -proto %q (want tcp or udp)", *protoFlag)
	}
	if *upstreamAddr == "" {
		log.Fatal("preface-relay: -upstream is required")
	}
	if *maxConns <= 0 {
		log.Fatal("preface-relay: -max-conns must be positive")
	}
	if *udpIdleTimeout < 0 {
		log.Fatal("preface-relay: -udp-idle-timeout must be non-negative")
	}

	var clientPreface PrefaceMode
	if role == "client" {
		parsed, err := ParsePreface(*prefaceFlag)
		if err != nil {
			log.Fatalf("preface-relay: %v", err)
		}
		clientPreface = parsed
	}

	// Bind listener before registering signal/defer cleanup so Fatal exits cleanly.
	var (
		localUDP *net.UDPConn
		tcpLn    net.Listener
	)
	if role == "client" && proto == "udp" {
		udpAddr, err := net.ResolveUDPAddr("udp", *listenAddr)
		if err != nil {
			log.Fatalf("preface-relay: resolve udp %s: %v", *listenAddr, err)
		}
		localUDP, err = net.ListenUDP("udp", udpAddr)
		if err != nil {
			log.Fatalf("preface-relay: listen udp %s: %v", *listenAddr, err)
		}
		log.Printf("preface-relay [client/udp]: listening on udp://%s -> tcp://%s (preface=%s, idle=%s)",
			localUDP.LocalAddr(), *upstreamAddr, clientPreface, *udpIdleTimeout)
	} else {
		var err error
		tcpLn, err = net.Listen("tcp", *listenAddr)
		if err != nil {
			log.Fatalf("preface-relay: listen %s: %v", *listenAddr, err)
		}
		switch {
		case role == "client":
			log.Printf("preface-relay [client]: listening on %s -> %s (preface=%s)", tcpLn.Addr(), *upstreamAddr, clientPreface)
		case proto == "udp":
			log.Printf("preface-relay [server/udp]: listening on tcp://%s -> udp://%s (require-preface=%v, idle=%s)",
				tcpLn.Addr(), *upstreamAddr, *requirePreface, *udpIdleTimeout)
		default:
			log.Printf("preface-relay [server]: listening on %s -> %s (require-preface=%v)",
				tcpLn.Addr(), *upstreamAddr, *requirePreface)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	childArgs := flag.Args()

	sem := make(chan struct{}, *maxConns)
	dialer := &net.Dialer{
		Timeout:         *dialTimeout,
		KeepAliveConfig: tcpKeepAliveConfig,
	}

	var active atomic.Int64
	var wg sync.WaitGroup
	acceptDone := make(chan struct{})

	if localUDP != nil {
		go func() {
			defer close(acceptDone)
			runUDPClient(ctx, localUDP, dialer, *upstreamAddr, clientPreface, *handshakeTimeout, *udpIdleTimeout, sem, &active, &wg, *verbose)
		}()
	} else {
		go func() {
			<-ctx.Done()
			_ = tcpLn.Close()
		}()

		go func() {
			defer close(acceptDone)
			for {
				conn, err := tcpLn.Accept()
				if err != nil {
					if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
						return
					}
					var ne net.Error
					if errors.As(err, &ne) && ne.Timeout() {
						continue
					}
					log.Printf("preface-relay: accept error: %v", err)
					time.Sleep(50 * time.Millisecond)
					continue
				}

				select {
				case sem <- struct{}{}:
				default:
					_ = conn.Close()
					continue
				}

				wg.Add(1)
				go func(c net.Conn) {
					defer wg.Done()
					defer func() { <-sem }()
					defer func() { _ = c.Close() }()

					cur := active.Add(1)
					defer active.Add(-1)

					tuneTCP(c)

					switch {
					case role == "client":
						handleClientConn(ctx, c, dialer, *upstreamAddr, clientPreface, *handshakeTimeout, cur, *verbose)
					case proto == "udp":
						handleServerUDPConn(ctx, c, dialer, *upstreamAddr, *handshakeTimeout, *udpIdleTimeout, *requirePreface, cur, *verbose)
					default:
						handleServerConn(ctx, c, dialer, *upstreamAddr, *handshakeTimeout, *requirePreface, cur, *verbose)
					}
				}(conn)
			}
		}()
	}

	if len(childArgs) > 0 {
		exitCode := runChild(ctx, cancel, sigCh, childArgs)
		cancel()
		<-acceptDone
		waitWithTimeout(&wg, 2*time.Second)
		return exitCode
	}

	<-sigCh
	cancel()
	<-acceptDone
	waitWithTimeout(&wg, 5*time.Second)
	log.Println("preface-relay: stopped")
	return 0
}

func runChild(ctx context.Context, cancel context.CancelFunc, sigCh <-chan os.Signal, args []string) int {
	// #nosec G204 -- launching the user-specified command after "--" is an explicit CLI feature.
	cmd := exec.Command(args[0], args[1:]...) //nolint:gosec // G204: intentional single-command child launcher
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		log.Printf("preface-relay: start command %q failed: %v", args[0], err)
		return 127
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
	case sig := <-sigCh:
		// For SIGTERM (e.g. kill/systemd stop), forward to child so it shuts
		// down cleanly. For SIGINT from a terminal, the foreground process
		// group already delivers SIGINT to the child; only signal if needed.
		if sig == syscall.SIGTERM && cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		waitErr = <-waitCh
	case <-ctx.Done():
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
		waitErr = <-waitCh
	}

	cancel()
	if waitErr == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitCode()
	}
	log.Printf("preface-relay: command %q error: %v", args[0], waitErr)
	return 1
}

func waitWithTimeout(wg *sync.WaitGroup, timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}

func handleClientConn(
	ctx context.Context,
	c net.Conn,
	dialer *net.Dialer,
	upstreamAddr string,
	mode PrefaceMode,
	handshakeTimeout time.Duration,
	active int64,
	verbose bool,
) {
	upConn, err := dialer.DialContext(ctx, "tcp", upstreamAddr)
	if err != nil {
		log.Printf("preface-relay [client]: %s dial %s failed: %v", c.RemoteAddr(), upstreamAddr, err)
		return
	}
	defer func() { _ = upConn.Close() }()
	tuneTCP(upConn)

	if err := ClientHandshake(ctx, upConn, mode, handshakeTimeout); err != nil {
		log.Printf("preface-relay [client]: %s preface(%s) to %s failed: %v", c.RemoteAddr(), mode, upstreamAddr, err)
		return
	}

	if verbose {
		log.Printf("preface-relay [client]: %s -> %s preface=%s active=%d", c.RemoteAddr(), upstreamAddr, mode, active)
	}

	stopClose := context.AfterFunc(ctx, func() {
		_ = c.Close()
		_ = upConn.Close()
	})
	defer stopClose()

	relay(c, upConn)
}

func handleServerConn(
	ctx context.Context,
	c net.Conn,
	dialer *net.Dialer,
	upstreamAddr string,
	handshakeTimeout time.Duration,
	requirePreface bool,
	active int64,
	verbose bool,
) {
	clientConn, mode, err := StripPreface(c, handshakeTimeout)
	if err != nil {
		if verbose {
			log.Printf("preface-relay [server]: %s preface error: %v", c.RemoteAddr(), err)
		}
		return
	}
	if requirePreface && mode == PrefaceNone {
		if verbose {
			log.Printf("preface-relay [server]: %s rejected (missing required preface)", c.RemoteAddr())
		}
		return
	}

	upConn, err := dialer.DialContext(ctx, "tcp", upstreamAddr)
	if err != nil {
		log.Printf("preface-relay [server]: %s dial %s failed: %v", c.RemoteAddr(), upstreamAddr, err)
		return
	}
	defer func() { _ = upConn.Close() }()
	tuneTCP(upConn)

	if verbose {
		log.Printf("preface-relay [server]: %s -> %s detected=%s active=%d", c.RemoteAddr(), upstreamAddr, mode, active)
	}

	stopClose := context.AfterFunc(ctx, func() {
		_ = c.Close()
		_ = upConn.Close()
	})
	defer stopClose()

	relay(clientConn, upConn)
}

func tuneTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAliveConfig(tcpKeepAliveConfig)
	}
}

func relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		closeWrite(dst)
	}

	go copyHalf(b, a)
	go copyHalf(a, b)
	wg.Wait()
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
