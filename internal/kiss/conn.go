// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package kiss

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrTimeout is returned by [Conn] when attempting to read or write with
	// a timeout or deadline configured, and it elapses.
	ErrTimeout = errors.New("read/write timeout")

	// ErrClosed is returned by [Conn] when attempting to read or write using a
	// connection where [Conn.Close] has been called.
	ErrClosed = errors.New("conn closed")
)

// Conn implements reading and writing KISS protocol [Frame] over a pluggable
// transport and supports partial read reassembly.
//
// It is safe for concurrent use.
type Conn struct {
	rwc io.ReadWriteCloser

	// intermediate buffer for partial reads.
	buf []byte
	end int

	read   sync.Mutex    // ReadFrame may span multiple read calls.
	closed atomic.Uint32 // closed > 0 when Close called.
}

// NewConn initializes a new [Conn] from a transport implementing
// [io.ReadWriteCloser] with an internal buffer for partial read reassembly.
func NewConn(rwc io.ReadWriteCloser) *Conn {
	return &Conn{
		rwc: rwc,
		buf: make([]byte, FrameMaxLength*2),
	}
}

// Close the connection, unblocking any block read or write operations.
//
// If already closed, [ErrClosed] is returned.
func (c *Conn) Close() error {
	if c.closed.Add(1) != 1 {
		// close already called.
		return ErrClosed
	}

	return c.rwc.Close()
}

// ReadFrame reads and unmarshals a single [Frame] from the connection.
//
// If the given context contains a deadline and the transport supports it,
// SetReadDeadline will be set.
func (c *Conn) ReadFrame(ctx context.Context) (*Frame, error) {
	if c.closed.Load() != 0 {
		return nil, ErrClosed
	}

	c.read.Lock()
	defer c.read.Unlock()

	for {
		// attempt to read frame from buffer if it already contains data.
		data, rest, ok := cutFrame(c.buf[:c.end])

		var frame *Frame
		var err error

		if ok {
			frame = new(Frame)
			err = frame.UnmarshalBinary(data)
		}

		// reset intermediate read buffer end.
		c.end = len(rest)

		if c.end != 0 {
			// copy any trailing data to beginning of read buffer.
			copy(c.buf, rest)
		}

		if err != nil {
			return nil, fmt.Errorf("unmarshal: %w", err)
		} else if frame != nil {
			return frame, nil
		}

		err = setReadDeadline(ctx, c.rwc)
		if err != nil {
			return nil, fmt.Errorf("could not set read deadline: %w", err)
		}

		// fill buffer from transport for next iteration.
		n, err := c.rwc.Read(c.buf[c.end:])
		if isTimeout(err) {
			return nil, ErrTimeout
		} else if err != nil {
			return nil, fmt.Errorf("read: %w", err)
		}

		c.end += n
	}
}

// WriteFrame marshals and writes a single [Frame] to the connection.
//
// If the given context contains a deadline and the transport supports it,
// SetWriteDeadline will be set.
//
// Additionally if the transport implements Flush() error, that will be called
// after each write.
func (c *Conn) WriteFrame(ctx context.Context, frame *Frame) error {
	if c.closed.Load() != 0 {
		return ErrClosed
	}

	// set deadline if configured by context and transport supports deadlines.
	err := setWriteDeadline(ctx, c.rwc)
	if err != nil {
		return fmt.Errorf("could not set write deadline: %w", err)
	}

	data, err := frame.MarshalBinary()
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	_, err = c.rwc.Write(data)
	if isTimeout(err) {
		return ErrTimeout
	} else if err != nil {
		return fmt.Errorf("write: %w", err)
	}

	if flusher, ok := c.rwc.(interface{ Flush() error }); ok {
		err := flusher.Flush()
		if err != nil {
			return fmt.Errorf("flush: %w", err)
		}
	}

	return nil
}

// setReadDeadline configures the read deadline on a [io.Reader] if it
// implements SetReadDeadline or SetReadTimeout (for go.bug.st/serial) and the
// context contains a deadline.
func setReadDeadline(ctx context.Context, r io.Reader) error {
	if deadline, ok := ctx.Deadline(); ok {
		switch r := r.(type) {
		case interface{ SetReadDeadline(time.Time) error }:
			return r.SetReadDeadline(deadline)

		case interface{ SetReadTimeout(time.Duration) error }:
			return r.SetReadTimeout(time.Until(deadline))
		}
	}

	return nil
}

// setWriteDeadline configures the write deadline on a [io.Writer] if it
// implements SetWriteDeadline and the context contains a deadline.
func setWriteDeadline(ctx context.Context, w io.Writer) error {
	if deadline, ok := ctx.Deadline(); ok {
		if conn, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
			return conn.SetWriteDeadline(deadline)
		}
	}

	return nil
}

// timeoutError is implemented by errors reading by a read or write to signal
// a timeout error, as used by the net package.
type timeoutError interface {
	error

	Timeout() bool
}

// isTimeout returns true if the error is the result of a read or write
// timeout.
func isTimeout(err error) bool {
	if err == nil {
		return false
	} else if errors.Is(err, context.DeadlineExceeded) {
		return true
	}

	te, ok := errors.AsType[timeoutError](err)
	if ok {
		return te.Timeout()
	}

	return false
}
