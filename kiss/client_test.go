// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package kiss

import (
	"errors"
	"io"
	"testing"
	"time"

	"go.jamescun.com/meshcore"
	"go.jamescun.com/meshcore/internal/kiss"

	"github.com/google/go-cmp/cmp"
)

func TestClient(t *testing.T) {
	opts := []cmp.Option{
		cmp.Comparer(func(a, b error) bool {
			if a == nil && b == nil {
				return true
			} else if (a == nil && b != nil) || (a != nil && b == nil) {
				return false
			}

			return a.Error() == b.Error()
		}),
	}

	t.Run("Frames", func(t *testing.T) {
		tests := []struct {
			desc     string
			read     []byte
			opts     []ClientOption
			err      error
			expected []*Frame
		}{
			{
				"Frame",
				[]byte{
					// KISS Data Frame -> Multipart.
					0xC0, 0x00,
					0x2a, 0x80, 0x13, 0xaf, 0x9f, 0x55, 0x23, 0x00, 0x60,
					0xC0,

					// KISS SetHardware Frame -> RxMeta.
					0xC0, 0x06,
					0xF9, 0x12, 0x34,
					0xC0,
				},
				nil,
				nil,
				[]*Frame{
					{
						Packet: &meshcore.Packet{
							Version: 1,
							Route:   meshcore.RouteDirect,
							Hash:    3,
							Payload: &meshcore.Multipart{
								Remaining: 1,
								Type:      meshcore.PayloadAck,
								Data: []byte{
									0xaf, 0x9f, 0x55, 0x23, 0x00, 0x60,
								},
							},
						},
						SNR:  4.5,
						RSSI: 52,
					},
				},
			},
			{
				"Frame/Raw",
				[]byte{
					// KISS Data Frame -> Multipart.
					0xC0, 0x00,
					0x2a, 0x80, 0x13, 0xaf, 0x9f, 0x55, 0x23, 0x00, 0x60,
					0xC0,

					// KISS SetHardware Frame -> RxMeta.
					0xC0, 0x06,
					0xF9, 0x12, 0x34,
					0xC0,
				},
				[]ClientOption{RawPayload()},
				nil,
				[]*Frame{
					{
						Packet: &meshcore.Packet{
							Version: 1,
							Route:   meshcore.RouteDirect,
							Hash:    3,
							Payload: &meshcore.RawPayload{Type: meshcore.PayloadMultipart, Data: []byte{
								0x13, 0xaf, 0x9f, 0x55, 0x23, 0x00, 0x60,
							}},
						},
						SNR:  4.5,
						RSSI: 52,
					},
				},
			},
			{
				"Frames",
				[]byte{
					// KISS Data Frame -> Multipart.
					0xC0, 0x00,
					0x2a, 0x80, 0x13, 0xaf, 0x9f, 0x55, 0x23, 0x00, 0x60,
					0xC0,

					// KISS SetHardware Frame -> RxMeta.
					0xC0, 0x06,
					0xF9, 0x12, 0x34,
					0xC0,

					// KISS Data Frame -> Request.
					0xC0, 0x00,
					0x02, 0x00, 0x3e, 0x96, 0xe8, 0x28, 0x48, 0x55, 0x03, 0xd1,
					0xe9, 0x41, 0x47, 0x89, 0xe1, 0x5f, 0x3e, 0x6f, 0x32, 0x16,
					0xc5, 0x49,
					0xC0,

					// KISS SetHardware Frame -> RxMeta.
					0xC0, 0x06,
					0xF9, 0x12, 0x34,
					0xC0,
				},
				nil,
				nil,
				[]*Frame{
					{
						Packet: &meshcore.Packet{
							Version: 1,
							Route:   meshcore.RouteDirect,
							Hash:    3,
							Payload: &meshcore.Multipart{
								Remaining: 1,
								Type:      meshcore.PayloadAck,
								Data: []byte{
									0xaf, 0x9f, 0x55, 0x23, 0x00, 0x60,
								},
							},
						},
						SNR:  4.5,
						RSSI: 52,
					},
					{
						Packet: &meshcore.Packet{
							Version: 1,
							Route:   meshcore.RouteDirect,
							Hash:    1,
							Payload: &meshcore.Encrypted{
								Type: meshcore.PayloadRequest,
								Dst:  0x3E,
								Src:  0x96,
								MAC:  [2]byte{0xE8, 0x28},
								Data: []byte{
									0x48, 0x55, 0x03, 0xd1, 0xe9, 0x41, 0x47, 0x89,
									0xe1, 0x5f, 0x3e, 0x6f, 0x32, 0x16, 0xc5, 0x49,
								},
							},
						},
						SNR:  4.5,
						RSSI: 52,
					},
				},
			},
			{
				"Frame/UnmarshalError/Packet",
				[]byte{
					// KISS Data Frame -> empty.
					0xC0, 0x00,
					0xC0,

					// KISS SetHardware Frame -> RxMeta.
					0xC0, 0x06,
					0xF9, 0x12, 0x34,
					0xC0,
				},
				nil,
				nil,
				[]*Frame{
					{
						Packet: &meshcore.Packet{},
						SNR:    4.5,
						RSSI:   52,
						Err:    errors.New("needed at least 2 bytes, got 0"),
					},
				},
			},
			{
				"Frame/UnmarshalError/RxMeta",
				[]byte{
					// KISS Data Frame -> Multipart.
					0xC0, 0x00,
					0x2a, 0x80, 0x13, 0xaf, 0x9f, 0x55, 0x23, 0x00, 0x60,
					0xC0,

					// KISS SetHardware Frame -> RxMeta empty.
					0xC0, 0x06,
					0xF9,
					0xC0,
				},
				nil,
				nil,
				[]*Frame{
					{
						Packet: &meshcore.Packet{
							Version: 1,
							Route:   meshcore.RouteDirect,
							Hash:    3,
							Payload: &meshcore.Multipart{
								Remaining: 1,
								Type:      meshcore.PayloadAck,
								Data: []byte{
									0xaf, 0x9f, 0x55, 0x23, 0x00, 0x60,
								},
							},
						},
						Err: errors.New("RxMeta: invalid response length: needed 2 bytes, got 0"),
					},
				},
			},
			{
				"Frame/ReadError",
				[]byte{
					// KISS Data Frame -> Multipart.
					0xC0, 0x00,
					0x2a, 0x80, 0x13, 0xaf, 0x9f, 0x55, 0x23, 0x00, 0x60,
					0xC0,
				},
				nil,
				io.EOF,
				[]*Frame{
					{
						Packet: &meshcore.Packet{
							Version: 1,
							Route:   meshcore.RouteDirect,
							Hash:    3,
							Payload: &meshcore.Multipart{
								Remaining: 1,
								Type:      meshcore.PayloadAck,
								Data: []byte{
									0xaf, 0x9f, 0x55, 0x23, 0x00, 0x60,
								},
							},
						},
						Err: errors.New("read: EOF"),
					},
				},
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				ts := newTransport()
				client := NewClient(ts, 16, test.opts...)

				ts.send(test.read, 0)

				if test.err != nil {
					ts.sendError(test.err)
				}

				target := []*Frame{}

				for range len(test.expected) {
					target = append(target, <-client.Frames())
				}

				if !cmp.Equal(test.expected, target, opts...) {
					t.Error(cmp.Diff(test.expected, target, opts...))
				}
			})
		}
	})

	t.Run("Do", func(t *testing.T) {
		tests := []struct {
			desc    string
			read    []byte
			opts    []ClientOption
			req     Request
			res     Response
			err     error
			written []byte
		}{
			{
				"GetRadio",
				[]byte{
					// KISS SetHardware Frame -> Radio.
					0xC0, 0x06,
					0x8B, 0x50, 0x51, 0xD5, 0x33, 0x24, 0xF4, 0x00, 0x00, 0x05,
					0x08,
					0xC0,
				},
				nil,
				RequestGetRadio,
				&Radio{
					Frequency: 869618000,
					Bandwidth: 62500,
					Spread:    5,
					Coding:    8,
				},
				nil,
				[]byte{
					// KISS SetHardware Frame -> GetRadio.
					0xC0, 0x06,
					0x0B,
					0xC0,
				},
			},
			{
				"GetRadio/Error",
				[]byte{
					// KISS SetHardware Frame -> Error.
					0xC0, 0x06,
					0xF1, 0x08,
					0xC0,
				},
				nil,
				RequestGetRadio,
				nil,
				errors.New("unsupported"),
				[]byte{
					// KISS SetHardware Frame -> GetRadio.
					0xC0, 0x06,
					0x0B,
					0xC0,
				},
			},
			{
				"GetRadio/Interrupted",
				[]byte{
					// KISS SetHardware Frame -> RxMeta.
					0xC0, 0x06,
					0xF9, 0x12, 0x34,
					0xC0,

					// KISS SetHardware Frame -> Radio.
					0xC0, 0x06,
					0x8B, 0x50, 0x51, 0xD5, 0x33, 0x24, 0xF4, 0x00, 0x00, 0x05,
					0x08,
					0xC0,
				},
				nil,
				RequestGetRadio,
				&Radio{
					Frequency: 869618000,
					Bandwidth: 62500,
					Spread:    5,
					Coding:    8,
				},
				nil,
				[]byte{
					// KISS SetHardware Frame -> GetRadio.
					0xC0, 0x06,
					0x0B,
					0xC0,
				},
			},
			{
				"GetRadio/UnmarshalError",
				[]byte{
					// KISS SetHardware Frame -> Radio (empty).
					0xC0, 0x06,
					0x8B,
					0xC0,
				},
				nil,
				RequestGetRadio,
				nil,
				errors.New("Radio: invalid response length: needed 10 bytes, got 0"),
				[]byte{
					// KISS SetHardware Frame -> GetRadio.
					0xC0, 0x06,
					0x0B,
					0xC0,
				},
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				ctx := t.Context()

				ts := newTransport()
				client := NewClient(ts, 16, test.opts...)

				go ts.send(test.read, 10*time.Millisecond)

				res, err := client.Do(ctx, test.req)

				if !cmp.Equal(test.written, ts.written) {
					t.Fatal("written", cmp.Diff(test.written, ts.written))
				}

				if test.err == nil {
					if err != nil {
						t.Fatal("unexpected error:", err)
					}

					if !cmp.Equal(test.res, res) {
						t.Error("result", cmp.Diff(test.res, res))
					}
				} else {
					if err == nil {
						t.Fatal("expected error")
					}

					expected := test.err.Error()
					target := err.Error()

					if expected != target {
						t.Errorf("expected error:\n%s\ngot:\n%s", expected, target)
					}
				}
			})
		}
	})

	t.Run("Send", func(t *testing.T) {
		tests := []struct {
			desc    string
			read    []byte
			opts    []ClientOption
			packet  *meshcore.Packet
			done    *TxDone
			err     error
			written []byte
		}{
			{
				"Success",
				[]byte{
					// KISS SetHardware -> TxDone.
					0xC0, 0x06,
					0xF8, 0x01,
					0xC0,
				},
				nil,
				&meshcore.Packet{
					Version: 1,
					Route:   meshcore.RouteDirect,
					Hash:    1,
					Hops:    []meshcore.Hop{},
					Payload: &meshcore.Encrypted{
						Type: meshcore.PayloadRequest,
						Dst:  0x3E,
						Src:  0x96,
						MAC:  [2]byte{0xE8, 0x28},
						Data: []byte{
							0x48, 0x55, 0x03, 0xd1, 0xe9, 0x41, 0x47, 0x89,
							0xe1, 0x5f, 0x3e, 0x6f, 0x32, 0x16, 0xc5, 0x49,
						},
					},
				},
				&TxDone{OK: true},
				nil,
				[]byte{
					// KISS Data Frame -> Request.
					0xC0, 0x00,
					0x02, 0x00, 0x3e, 0x96, 0xe8, 0x28, 0x48, 0x55, 0x03, 0xd1,
					0xe9, 0x41, 0x47, 0x89, 0xe1, 0x5f, 0x3e, 0x6f, 0x32, 0x16,
					0xc5, 0x49,
					0xC0,
				},
			},
			{
				"Failed",
				[]byte{
					// KISS SetHardware -> TxDone.
					0xC0, 0x06,
					0xF8, 0x00,
					0xC0,
				},
				nil,
				&meshcore.Packet{
					Version: 1,
					Route:   meshcore.RouteDirect,
					Hash:    1,
					Hops:    []meshcore.Hop{},
					Payload: &meshcore.Encrypted{
						Type: meshcore.PayloadRequest,
						Dst:  0x3E,
						Src:  0x96,
						MAC:  [2]byte{0xE8, 0x28},
						Data: []byte{
							0x48, 0x55, 0x03, 0xd1, 0xe9, 0x41, 0x47, 0x89,
							0xe1, 0x5f, 0x3e, 0x6f, 0x32, 0x16, 0xc5, 0x49,
						},
					},
				},
				&TxDone{OK: false},
				nil,
				[]byte{
					// KISS Data Frame -> Request.
					0xC0, 0x00,
					0x02, 0x00, 0x3e, 0x96, 0xe8, 0x28, 0x48, 0x55, 0x03, 0xd1,
					0xe9, 0x41, 0x47, 0x89, 0xe1, 0x5f, 0x3e, 0x6f, 0x32, 0x16,
					0xc5, 0x49,
					0xC0,
				},
			},
			{
				"Error",
				[]byte{
					// KISS SetHardware -> Error.
					0xC0, 0x06,
					0xF1, 0x07,
					0xC0,
				},
				nil,
				&meshcore.Packet{
					Version: 1,
					Route:   meshcore.RouteDirect,
					Hash:    1,
					Hops:    []meshcore.Hop{},
					Payload: &meshcore.Encrypted{
						Type: meshcore.PayloadRequest,
						Dst:  0x3E,
						Src:  0x96,
						MAC:  [2]byte{0xE8, 0x28},
						Data: []byte{
							0x48, 0x55, 0x03, 0xd1, 0xe9, 0x41, 0x47, 0x89,
							0xe1, 0x5f, 0x3e, 0x6f, 0x32, 0x16, 0xc5, 0x49,
						},
					},
				},
				nil,
				errors.New("tx busy"),
				[]byte{
					// KISS Data Frame -> Request.
					0xC0, 0x00,
					0x02, 0x00, 0x3e, 0x96, 0xe8, 0x28, 0x48, 0x55, 0x03, 0xd1,
					0xe9, 0x41, 0x47, 0x89, 0xe1, 0x5f, 0x3e, 0x6f, 0x32, 0x16,
					0xc5, 0x49,
					0xC0,
				},
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				ctx := t.Context()

				ts := newTransport()
				client := NewClient(ts, 16, test.opts...)

				go ts.send(test.read, 10*time.Millisecond)

				done, err := client.Send(ctx, test.packet)

				if !cmp.Equal(test.written, ts.written) {
					t.Fatal("written", cmp.Diff(test.written, ts.written))
				}

				if test.err == nil {
					if err != nil {
						t.Fatal("unexpected error:", err)
					}

					if !cmp.Equal(test.done, done) {
						t.Error("done", cmp.Diff(test.done, done))
					}
				} else {
					if err == nil {
						t.Fatal("expected error")
					}

					expected := test.err.Error()
					target := err.Error()

					if expected != target {
						t.Errorf("expected error:\n%s\ngot:\n%s", expected, target)
					}
				}
			})
		}
	})
}

type transport struct {
	// written is the cumulative data written to the transport.
	written []byte

	// pipe between Read and test data, closed with [kiss.ErrClosed] on Close.
	r *io.PipeReader
	w *io.PipeWriter
}

func newTransport() *transport {
	r, w := io.Pipe()

	return &transport{r: r, w: w}
}

func (t *transport) Close() error {
	return t.w.CloseWithError(kiss.ErrClosed)
}

func (t *transport) Read(b []byte) (int, error) {
	return t.r.Read(b)
}

// send writes data for the transport to Read, optionally delayed.
func (t *transport) send(b []byte, delay time.Duration) {
	if delay != 0 {
		time.Sleep(delay)
	}

	t.w.Write(b)
}

// sendError closes the transport Read with the given error.
func (t *transport) sendError(err error) {
	t.w.CloseWithError(err)
}

func (t *transport) Write(b []byte) (int, error) {
	t.written = append(t.written, b...)
	return len(b), nil
}
