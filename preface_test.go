package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestParsePreface(t *testing.T) {
	cases := []struct {
		in      string
		want    PrefaceMode
		wantErr bool
	}{
		{"", PrefaceNone, false},
		{"none", PrefaceNone, false},
		{"ssh", PrefaceSSH, false},
		{" SSH ", PrefaceSSH, false},
		{"h2c", PrefaceH2C, false},
		{"H2C", PrefaceH2C, false},
		{"invalid", PrefaceNone, true},
	}

	for _, tc := range cases {
		got, err := ParsePreface(tc.in)
		if (err != nil) != tc.wantErr {
			t.Fatalf("ParsePreface(%q) err = %v, wantErr %v", tc.in, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Fatalf("ParsePreface(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestClientAndServerRelayEndToEnd(t *testing.T) {
	// Echo upstream server.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("upstream listen: %v", err)
	}
	defer func() { _ = upLn.Close() }()
	go func() {
		for {
			u, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(u)
		}
	}()

	// Server-mode relay (strips preface and forwards to echo upstream).
	srvLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("server relay listen: %v", err)
	}
	defer func() { _ = srvLn.Close() }()

	detectedCh := make(chan PrefaceMode, 4)
	rawTCPCh := make(chan bool, 4)
	dialer := &net.Dialer{Timeout: 3 * time.Second}

	go func() {
		for {
			in, err := srvLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				stripped, mode, err := StripPreface(c, 3*time.Second)
				if err != nil {
					return
				}
				detectedCh <- mode
				_, isRaw := stripped.(*net.TCPConn)
				rawTCPCh <- isRaw

				up, err := dialer.DialContext(context.Background(), "tcp", upLn.Addr().String())
				if err != nil {
					return
				}
				defer func() { _ = up.Close() }()
				relay(stripped, up)
			}(in)
		}
	}()

	payload := []byte("\x16\x03\x01tls-client-hello-payload")

	for _, mode := range []PrefaceMode{PrefaceSSH, PrefaceH2C, PrefaceNone} {
		t.Run("client_to_server_"+mode.String(), func(t *testing.T) {
			// Client-mode relay listening locally.
			cliLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("client relay listen: %v", err)
			}
			defer func() { _ = cliLn.Close() }()

			go func() {
				in, err := cliLn.Accept()
				if err != nil {
					return
				}
				defer func() { _ = in.Close() }()
				handleClientConn(context.Background(), in, dialer, srvLn.Addr().String(), mode, 3*time.Second, 1, false)
			}()

			// Unmodified application connects to client-mode relay.
			appConn, err := net.DialTimeout("tcp", cliLn.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatalf("app dial: %v", err)
			}
			defer func() { _ = appConn.Close() }()

			if _, err := appConn.Write(payload); err != nil {
				t.Fatalf("write payload: %v", err)
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(appConn, got); err != nil {
				t.Fatalf("read echo: %v", err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("echo = %q, want %q", got, payload)
			}
			if gotMode := <-detectedCh; gotMode != mode {
				t.Fatalf("server detected = %v, want %v", gotMode, mode)
			}
			isRaw := <-rawTCPCh
			if mode != PrefaceNone && !isRaw {
				t.Fatal("expected raw *net.TCPConn on server for zero-copy splice")
			}
		})
	}
}

func TestPostExecCommand(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "preface-relay-test")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	// Dummy upstream so flags are valid.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = upLn.Close() }()

	// Pick a free port for the client relay.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	listenAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	t.Run("exit_zero_and_listener_ready", func(t *testing.T) {
		cmd := exec.Command(bin,
			"-mode", "client",
			"-preface", "ssh",
			"-listen", listenAddr,
			"-upstream", upLn.Addr().String(),
			"--",
			"sh", "-c", "echo child-ok",
		)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("expected exit 0, got %v", err)
		}
		if got := string(bytes.TrimSpace(out)); got != "child-ok" {
			t.Fatalf("stdout = %q, want child-ok", got)
		}
	})

	t.Run("propagates_nonzero_exit_code", func(t *testing.T) {
		cmd := exec.Command(bin,
			"-mode", "client",
			"-preface", "h2c",
			"-listen", listenAddr,
			"-upstream", upLn.Addr().String(),
			"--",
			"sh", "-c", "exit 42",
		)
		err := cmd.Run()
		if err == nil {
			t.Fatal("expected non-zero exit error, got nil")
		}
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 42 {
			t.Fatalf("exit error = %v, want exit code 42", err)
		}
	})
}
