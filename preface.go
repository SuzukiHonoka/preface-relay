package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// PrefaceMode identifies the connection preface exchanged on the raw TCP stream.
type PrefaceMode uint8

const (
	PrefaceNone PrefaceMode = iota
	PrefaceSSH
	PrefaceH2C
)

const (
	sshClientBanner  = "SSH-2.0-OpenSSH_9.6\r\n"
	sshServerBanner  = "SSH-2.0-OpenSSH_9.6\r\n"
	sshBannerPrefix  = "SSH-2.0-"
	sshMaxBannerLen  = 255
	h2cClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
)

var h2cEmptySettingsFrame = []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}

func (m PrefaceMode) String() string {
	switch m {
	case PrefaceNone:
		return "none"
	case PrefaceSSH:
		return "ssh"
	case PrefaceH2C:
		return "h2c"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(m))
	}
}

// ParsePreface parses a preface mode name ("none", "ssh", "h2c").
func ParsePreface(name string) (PrefaceMode, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "none":
		return PrefaceNone, nil
	case "ssh":
		return PrefaceSSH, nil
	case "h2c":
		return PrefaceH2C, nil
	default:
		return PrefaceNone, fmt.Errorf("unsupported preface %q: want one of none, ssh, h2c", name)
	}
}

// ClientHandshake performs the client side of mode on conn before proxied
// application bytes flow. It never reads past the exact preface boundary, so
// callers keep using the raw net.Conn directly.
func ClientHandshake(ctx context.Context, conn net.Conn, mode PrefaceMode, timeout time.Duration) error {
	if mode == PrefaceNone {
		return nil
	}
	if conn == nil {
		return errors.New("preface: nil connection")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return fmt.Errorf("preface: set deadline: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer func() {
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}()

	switch mode {
	case PrefaceSSH:
		if _, err := conn.Write([]byte(sshClientBanner)); err != nil {
			return fmt.Errorf("preface(ssh): write banner: %w", err)
		}
		line, err := readLineExact(conn, sshMaxBannerLen)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("preface(ssh): read server banner: %w", err)
		}
		if !bytes.HasPrefix(line, []byte(sshBannerPrefix)) {
			return fmt.Errorf("preface(ssh): unexpected server banner %q", string(line))
		}
		return nil

	case PrefaceH2C:
		var clientMsg [len(h2cClientPreface) + 9]byte
		copy(clientMsg[:], h2cClientPreface)
		copy(clientMsg[len(h2cClientPreface):], h2cEmptySettingsFrame)
		if _, err := conn.Write(clientMsg[:]); err != nil {
			return fmt.Errorf("preface(h2c): write preface: %w", err)
		}
		var frame [9]byte
		if _, err := io.ReadFull(conn, frame[:]); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("preface(h2c): read server settings: %w", err)
		}
		if frame[3] != 0x04 {
			return fmt.Errorf("preface(h2c): unexpected frame type 0x%02x", frame[3])
		}
		payloadLen := int(frame[0])<<16 | int(frame[1])<<8 | int(frame[2])
		if payloadLen > 0 {
			if payloadLen > 16384 {
				return fmt.Errorf("preface(h2c): oversized settings frame (%d bytes)", payloadLen)
			}
			if _, err := io.CopyN(io.Discard, conn, int64(payloadLen)); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return fmt.Errorf("preface(h2c): drain server settings payload: %w", err)
			}
		}
		return nil

	default:
		return fmt.Errorf("preface: unsupported mode %v", mode)
	}
}

func readLineExact(r io.Reader, maxLen int) ([]byte, error) {
	buf := make([]byte, 0, 32)
	var b [1]byte
	for len(buf) < maxLen {
		n, err := r.Read(b[:])
		if n == 1 {
			buf = append(buf, b[0])
			if b[0] == '\n' {
				return buf, nil
			}
		}
		if err != nil {
			return buf, err
		}
	}
	return buf, fmt.Errorf("banner exceeded %d bytes without newline", maxLen)
}

// StripPreface inspects the opening bytes of an accepted TCP connection.
// If a supported preface (SSH-2.0 or h2c) is detected, it completes the
// handshake, strips the preface bytes, and returns the connection ready for
// raw upstream forwarding (returning the raw *net.TCPConn when no extra bytes
// were buffered so Linux splice() stays active). If no preface is present
// (e.g. direct TLS), all peeked bytes are preserved untouched.
func StripPreface(conn net.Conn, timeout time.Duration) (net.Conn, PrefaceMode, error) {
	if conn == nil {
		return nil, PrefaceNone, errors.New("preface: nil connection")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, PrefaceNone, fmt.Errorf("preface: set deadline: %w", err)
	}
	defer func() {
		_ = conn.SetDeadline(time.Time{})
	}()

	br := bufio.NewReaderSize(conn, 64)
	head, err := br.Peek(4)
	if err != nil {
		return nil, PrefaceNone, fmt.Errorf("preface: peek: %w", err)
	}

	switch {
	case bytes.Equal(head, []byte("SSH-")):
		line, err := readLineFromBufio(br, sshMaxBannerLen)
		if err != nil {
			return nil, PrefaceNone, fmt.Errorf("preface(ssh): read client banner: %w", err)
		}
		if !bytes.HasPrefix(line, []byte(sshBannerPrefix)) {
			return nil, PrefaceNone, fmt.Errorf("preface(ssh): unexpected client banner %q", string(line))
		}
		if _, err := conn.Write([]byte(sshServerBanner)); err != nil {
			return nil, PrefaceNone, fmt.Errorf("preface(ssh): write server banner: %w", err)
		}
		return unwrapOrWrapBufio(conn, br), PrefaceSSH, nil

	case bytes.Equal(head, []byte("PRI ")):
		preface, err := br.Peek(len(h2cClientPreface))
		if err != nil {
			return nil, PrefaceNone, fmt.Errorf("preface(h2c): peek preface: %w", err)
		}
		if !bytes.Equal(preface, []byte(h2cClientPreface)) {
			return unwrapOrWrapBufio(conn, br), PrefaceNone, nil
		}
		if _, err := br.Discard(len(h2cClientPreface)); err != nil {
			return nil, PrefaceNone, fmt.Errorf("preface(h2c): discard preface: %w", err)
		}
		var frame [9]byte
		if _, err := io.ReadFull(br, frame[:]); err != nil {
			return nil, PrefaceNone, fmt.Errorf("preface(h2c): read client settings: %w", err)
		}
		if frame[3] != 0x04 {
			return nil, PrefaceNone, fmt.Errorf("preface(h2c): unexpected frame type 0x%02x", frame[3])
		}
		payloadLen := int(frame[0])<<16 | int(frame[1])<<8 | int(frame[2])
		if payloadLen > 0 {
			if payloadLen > 16384 {
				return nil, PrefaceNone, fmt.Errorf("preface(h2c): oversized settings frame (%d bytes)", payloadLen)
			}
			if _, err := io.CopyN(io.Discard, br, int64(payloadLen)); err != nil {
				return nil, PrefaceNone, fmt.Errorf("preface(h2c): drain client settings: %w", err)
			}
		}
		if _, err := conn.Write(h2cEmptySettingsFrame); err != nil {
			return nil, PrefaceNone, fmt.Errorf("preface(h2c): write server settings: %w", err)
		}
		return unwrapOrWrapBufio(conn, br), PrefaceH2C, nil

	default:
		return unwrapOrWrapBufio(conn, br), PrefaceNone, nil
	}
}

func readLineFromBufio(br *bufio.Reader, maxLen int) ([]byte, error) {
	buf := make([]byte, 0, 32)
	for len(buf) < maxLen {
		b, err := br.ReadByte()
		if err != nil {
			return buf, err
		}
		buf = append(buf, b)
		if b == '\n' {
			return buf, nil
		}
	}
	return buf, fmt.Errorf("banner exceeded %d bytes without newline", maxLen)
}

func unwrapOrWrapBufio(conn net.Conn, br *bufio.Reader) net.Conn {
	if br.Buffered() == 0 {
		return conn
	}
	return &bufferedConn{Conn: conn, br: br}
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.br != nil {
		if c.br.Buffered() > 0 {
			return c.br.Read(p)
		}
		c.br = nil
	}
	return c.Conn.Read(p)
}

func (c *bufferedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *bufferedConn) CloseRead() error {
	if cr, ok := c.Conn.(interface{ CloseRead() error }); ok {
		return cr.CloseRead()
	}
	return nil
}
