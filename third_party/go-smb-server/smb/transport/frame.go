package transport

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	HeaderLen     = 4
	MaxMessageLen = 16 << 20
)

var ErrFrameTooLarge = errors.New("transport: frame exceeds maximum length")

func readUint24(b []byte) uint32 {
	return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
}

func writeUint24(b []byte, v uint32) {
	b[0] = byte(v >> 16)
	b[1] = byte(v >> 8)
	b[2] = byte(v)
}

type FramedConn struct {
	r       io.Reader
	w       io.Writer
	rawConn net.Conn
	readBuf []byte
	hdrBuf  [HeaderLen]byte
}

func NewFramedConn(c net.Conn) *FramedConn {
	fc := &FramedConn{r: c, w: c, rawConn: c}
	readBuf := make([]byte, 0, 64<<10)
	fc.readBuf = readBuf[:0]
	return fc
}

func (f *FramedConn) ReadMessage() ([]byte, error) {
	return f.ReadMessageWithTimeouts(0, 0)
}

// ErrIdleTimeout is returned by ReadMessageWithTimeouts only when firstByteTimeout
// expires before any byte of the next NetBIOS frame has been consumed (so the
// framing boundary remains synchronized and the caller may safely poll again).
var ErrIdleTimeout = errors.New("transport: idle timeout waiting for frame")

// ReadMessageWithTimeouts waits up to firstByteTimeout for the first byte of the
// next NetBIOS frame (returning ErrIdleTimeout cleanly without desynchronizing
// the stream if no byte arrived), then switches to bodyTimeout to finish reading
// the remaining header and frame payload.
func (f *FramedConn) ReadMessageWithTimeouts(firstByteTimeout, bodyTimeout time.Duration) ([]byte, error) {
	if firstByteTimeout > 0 && f.rawConn != nil {
		_ = f.rawConn.SetReadDeadline(time.Now().Add(firstByteTimeout))
	}
	for {
		n0, err := f.r.Read(f.hdrBuf[:1])
		if n0 == 1 {
			break
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil, fmt.Errorf("%w: %v", ErrIdleTimeout, err)
			}
			return nil, fmt.Errorf("transport: read frame header: %w", err)
		}
	}
	if bodyTimeout > 0 && f.rawConn != nil {
		_ = f.rawConn.SetReadDeadline(time.Now().Add(bodyTimeout))
	}
	if _, err := io.ReadFull(f.r, f.hdrBuf[1:]); err != nil {
		return nil, fmt.Errorf("transport: read frame header: %w", err)
	}
	if f.hdrBuf[0] != 0x00 {
		return nil, fmt.Errorf("transport: unexpected frame type byte 0x%02x", f.hdrBuf[0])
	}
	n := int(readUint24(f.hdrBuf[1:]))
	if n == 0 {
		f.readBuf = f.readBuf[:0]
		return f.readBuf, nil
	}
	if n > MaxMessageLen {
		return nil, fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, n)
	}
	if cap(f.readBuf) < n {
		f.readBuf = make([]byte, n)
	} else {
		f.readBuf = f.readBuf[:n]
	}
	if _, err := io.ReadFull(f.r, f.readBuf); err != nil {
		return nil, fmt.Errorf("transport: read frame body: %w", err)
	}
	return f.readBuf, nil
}

func (f *FramedConn) WriteMessage(payload []byte) error {
	if len(payload) == 0 {
		return errors.New("transport: cannot write empty frame")
	}
	if uint32(len(payload)) > MaxMessageLen {
		return fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, len(payload))
	}
	f.hdrBuf[0] = 0x00
	writeUint24(f.hdrBuf[1:], uint32(len(payload)))

	if _, err := f.w.Write(f.hdrBuf[:]); err != nil {
		return fmt.Errorf("transport: write frame header: %w", err)
	}
	if _, err := f.w.Write(payload); err != nil {
		return fmt.Errorf("transport: write frame body: %w", err)
	}
	return nil
}

func (f *FramedConn) Underlying() net.Conn { return f.rawConn }

func ReadFrame(r io.Reader, buf *[]byte) ([]byte, error) {
	var hdr [HeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, fmt.Errorf("transport: read frame header: %w", err)
	}
	if hdr[0] != 0x00 {
		return nil, fmt.Errorf("transport: unexpected frame type byte 0x%02x", hdr[0])
	}
	n := int(readUint24(hdr[1:]))
	if n == 0 {
		*buf = (*buf)[:0]
		return *buf, nil
	}
	if n > MaxMessageLen {
		return nil, fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, n)
	}
	if cap(*buf) < n {
		*buf = make([]byte, n)
	} else {
		*buf = (*buf)[:n]
	}
	if _, err := io.ReadFull(r, *buf); err != nil {
		return nil, fmt.Errorf("transport: read frame body (%d bytes): %w", n, err)
	}
	return *buf, nil
}

func WriteFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 {
		return errors.New("transport: cannot write empty frame")
	}
	if uint32(len(payload)) > MaxMessageLen {
		return fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, len(payload))
	}
	var hdr [HeaderLen]byte
	hdr[0] = 0x00
	writeUint24(hdr[1:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("transport: write frame header: %w", err)
	}
	if _, err := w.Write(payload); err != nil {
		return fmt.Errorf("transport: write frame body: %w", err)
	}
	return nil
}
