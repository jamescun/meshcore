// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package kiss

import (
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestConn(t *testing.T) {
	t.Run("ReadFrame", func(t *testing.T) {
		tests := []struct {
			desc     string
			reads    [][]byte
			expected []*Frame
			errs     []error
		}{
			{
				"Frame",
				[][]byte{
					{fend, 0x06, 0x01, 0x02, fend},
				},
				[]*Frame{
					{Command: SetHardware, Data: []byte{0x01, 0x02}},
				},
				[]error{nil},
			},
			{
				"Frames",
				[][]byte{
					{fend, 0x06, 0x01, 0x02, fend},
					{fend, 0xFF, fend},
				},
				[]*Frame{
					{Command: SetHardware, Data: []byte{0x01, 0x02}},
					{Command: Return},
				},
				[]error{nil, nil},
			},
			{
				"Frames/Multiple",
				[][]byte{
					{fend, 0x06, 0x01, 0x02, fend, fend, 0xFF, fend},
				},
				[]*Frame{
					{Command: SetHardware, Data: []byte{0x01, 0x02}},
					{Command: Return},
				},
				[]error{nil, nil},
			},
			{
				"Frame/Partial",
				[][]byte{
					{fend, 0x06, 0x01},
					{0x02, fend},
				},
				[]*Frame{
					{Command: SetHardware, Data: []byte{0x01, 0x02}},
				},
				[]error{nil},
			},
			{
				"Frame/Invalid",
				[][]byte{
					{fend, 0x06, 0x01, 0x02},
				},
				[]*Frame{nil},
				[]error{
					errors.New("read: EOF"),
				},
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				ctx := t.Context()

				ts := &transport{reads: test.reads}
				conn := NewConn(ts)

				for i, expected := range test.expected {
					target, err := conn.ReadFrame(ctx)
					if test.errs[i] == nil {
						if err != nil {
							t.Fatalf("unexpected error: frame %d: %s", i, err)
						}

						if !cmp.Equal(expected, target) {
							t.Error(i, cmp.Diff(expected, target))
						}
					} else {
						if err == nil {
							t.Fatal(i, "expected error")
						}

						expected := test.errs[i].Error()
						target := err.Error()

						if expected != target {
							t.Errorf("%d: expected error:\n%s\ngot:\n%s", i, expected, target)
						}
					}
				}
			})
		}
	})

	t.Run("WriteFrame", func(t *testing.T) {
		tests := []struct {
			desc     string
			frames   []*Frame
			expected [][]byte
			errs     []error
		}{
			{
				"Frame",
				[]*Frame{
					{Command: SetHardware, Data: []byte{0x01, 0x02}},
				},
				[][]byte{
					{fend, 0x06, 0x01, 0x02, fend},
				},
				[]error{nil},
			},
			{
				"Frames",
				[]*Frame{
					{Command: SetHardware, Data: []byte{0x01, 0x02}},
					{Command: Return},
				},
				[][]byte{
					{fend, 0x06, 0x01, 0x02, fend},
					{fend, 0xFF, fend},
				},
				[]error{nil, nil},
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				ctx := t.Context()

				ts := &transport{}
				conn := NewConn(ts)

				for i, frame := range test.frames {
					err := conn.WriteFrame(ctx, frame)
					if test.errs[i] == nil {
						if err != nil {
							t.Fatalf("unexpected error: frame %d: %s", i, err)
						}

						if !cmp.Equal(test.expected[i], ts.writes[i]) {
							t.Error(i, cmp.Diff(test.expected[i], ts.writes[i]))
						}
					} else {
						if err == nil {
							t.Fatal(i, "expected error")
						}

						expected := test.errs[i].Error()
						target := err.Error()

						if expected != target {
							t.Errorf("%d: expected error:\n%s\ngot:\n%s", i, expected, target)
						}
					}
				}
			})
		}
	})
}

// transport implements a single-user [io.ReadWriteCloser] for testing.
type transport struct {
	reads  [][]byte
	writes [][]byte
}

func (t *transport) Close() error {
	return nil
}

func (t *transport) Read(b []byte) (int, error) {
	if len(t.reads) == 0 {
		return 0, io.EOF
	}

	n := copy(b, t.reads[0])

	t.reads[0] = t.reads[0][n:]
	if len(t.reads[0]) == 0 {
		t.reads = t.reads[1:]
	}

	return n, nil
}

func (t *transport) Write(b []byte) (int, error) {
	t.writes = append(t.writes, slices.Clone(b))
	return len(b), nil
}
