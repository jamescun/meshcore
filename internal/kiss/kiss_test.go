// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package kiss

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func TestFrame(t *testing.T) {
	t.Run("GetFullDuplex", func(t *testing.T) {
		tests := []struct {
			desc     string
			frame    *Frame
			expected bool
			ok       bool
		}{
			{"FullDuplex/0", &Frame{Command: FullDuplex, Data: []byte{0}}, false, true},
			{"FullDuplex/10", &Frame{Command: FullDuplex, Data: []byte{10}}, true, true},
			{"FullDuplex/100", &Frame{Command: FullDuplex, Data: []byte{100}}, true, true},
			{"FullDuplex/Invalid", &Frame{Command: FullDuplex}, false, false},
			{"Other", &Frame{Command: Data, Data: []byte{10}}, false, false},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, ok := test.frame.GetFullDuplex()
				if test.ok {
					if !ok {
						t.Fatal("expected ok")
					}

					if test.expected != target {
						t.Errorf("expected %t got %t", test.expected, target)
					}
				} else {
					if ok {
						t.Fatal("unexpected ok")
					}
				}
			})
		}
	})

	t.Run("GetPersistence", func(t *testing.T) {
		tests := []struct {
			desc     string
			frame    *Frame
			expected int
			ok       bool
		}{
			{"Persistence/10", &Frame{Command: Persistence, Data: []byte{10}}, 10, true},
			{"Persistence/100", &Frame{Command: Persistence, Data: []byte{100}}, 100, true},
			{"Persistence/Invalid", &Frame{Command: Persistence}, 0, false},
			{"Other", &Frame{Command: Data, Data: []byte{10}}, 0, false},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, ok := test.frame.GetPersistence()
				if test.ok {
					if !ok {
						t.Fatal("expected ok")
					}

					if test.expected != target {
						t.Errorf("expected %d got %d", test.expected, target)
					}
				} else {
					if ok {
						t.Fatal("unexpected ok")
					}
				}
			})
		}
	})

	t.Run("GetSlotTime", func(t *testing.T) {
		tests := []struct {
			desc     string
			frame    *Frame
			expected time.Duration
			ok       bool
		}{
			{"SlotTime/10", &Frame{Command: SlotTime, Data: []byte{10}}, 100 * time.Millisecond, true},
			{"SlotTime/100", &Frame{Command: SlotTime, Data: []byte{100}}, 1 * time.Second, true},
			{"SlotTime/Invalid", &Frame{Command: SlotTime}, 0, false},
			{"Other", &Frame{Command: Data, Data: []byte{10}}, 0, false},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, ok := test.frame.GetSlotTime()
				if test.ok {
					if !ok {
						t.Fatal("expected ok")
					}

					if test.expected != target {
						t.Errorf("expected %s got %s", test.expected, target)
					}
				} else {
					if ok {
						t.Fatal("unexpected ok")
					}
				}
			})
		}
	})

	t.Run("GetTxDelay", func(t *testing.T) {
		tests := []struct {
			desc     string
			frame    *Frame
			expected time.Duration
			ok       bool
		}{
			{"TxDelay/10", &Frame{Command: TxDelay, Data: []byte{10}}, 100 * time.Millisecond, true},
			{"TxDelay/100", &Frame{Command: TxDelay, Data: []byte{100}}, 1 * time.Second, true},
			{"TxDelay/Invalid", &Frame{Command: TxDelay}, 0, false},
			{"Other", &Frame{Command: Data, Data: []byte{10}}, 0, false},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, ok := test.frame.GetTxDelay()
				if test.ok {
					if !ok {
						t.Fatal("expected ok")
					}

					if test.expected != target {
						t.Errorf("expected %s got %s", test.expected, target)
					}
				} else {
					if ok {
						t.Fatal("unexpected ok")
					}
				}
			})
		}
	})

	t.Run("GetTxTail", func(t *testing.T) {
		tests := []struct {
			desc     string
			frame    *Frame
			expected time.Duration
			ok       bool
		}{
			{"TxTail/10", &Frame{Command: TxTail, Data: []byte{10}}, 100 * time.Millisecond, true},
			{"TxTail/100", &Frame{Command: TxTail, Data: []byte{100}}, 1 * time.Second, true},
			{"TxTail/Invalid", &Frame{Command: TxTail}, 0, false},
			{"Other", &Frame{Command: Data, Data: []byte{10}}, 0, false},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, ok := test.frame.GetTxTail()
				if test.ok {
					if !ok {
						t.Fatal("expected ok")
					}

					if test.expected != target {
						t.Errorf("expected %s got %s", test.expected, target)
					}
				} else {
					if ok {
						t.Fatal("unexpected ok")
					}
				}
			})
		}
	})

	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			frame    *Frame
			expected []byte
			err      error
		}{
			{"Zero", &Frame{}, []byte{fend, 0x00, fend}, nil},
			{
				"Data",
				&Frame{Command: Data, Data: []byte("hello")},
				[]byte{fend, 0x00, 'h', 'e', 'l', 'l', 'o', fend},
				nil,
			},
			{
				"Data/Port",
				&Frame{Port: 5, Command: Data, Data: []byte("hello")},
				[]byte{fend, 0x50, 'h', 'e', 'l', 'l', 'o', fend},
				nil,
			},
			{
				"Data/Escaped",
				&Frame{Command: Data, Data: []byte{0xC0, 0xDB}},
				[]byte{fend, 0x00, fesc, tfend, fesc, tfesc, fend},
				nil,
			},
			{
				"SetHardware",
				&Frame{Command: SetHardware, Data: []byte{0x01, 0x02}},
				[]byte{fend, 0x06, 0x01, 0x02, fend},
				nil,
			},
			{
				"SetHardware/Port",
				&Frame{Port: 5, Command: SetHardware, Data: []byte{0x01, 0x02}},
				[]byte{fend, 0x56, 0x01, 0x02, fend},
				nil,
			},
			{"Return", &Frame{Command: Return}, []byte{fend, 0xFF, fend}, nil},
			{
				"Length",
				&Frame{Command: Data, Data: make([]byte, FrameMaxLength)},
				nil,
				errors.New("frame length exceeds maximum 512 bytes, got 515"),
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.frame.MarshalBinary()
				if test.err == nil {
					if err != nil {
						t.Fatal("unexpected error:", err)
					}

					if !cmp.Equal(test.expected, target) {
						t.Error(cmp.Diff(test.expected, target))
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

	t.Run("UnmarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			raw      []byte
			expected *Frame
			err      error
		}{
			{"Nil", nil, nil, errors.New("needed at least 3 bytes, got 0")},
			{"Empty", []byte{}, nil, errors.New("needed at least 3 bytes, got 0")},
			{"Short", []byte{fend, fend}, nil, errors.New("needed at least 3 bytes, got 2")},
			{
				"Data",
				[]byte{fend, 0x00, 'h', 'e', 'l', 'l', 'o', fend},
				&Frame{Command: Data, Data: []byte("hello")},
				nil,
			},
			{
				"Data/Port",
				[]byte{fend, 0x50, 'h', 'e', 'l', 'l', 'o', fend},
				&Frame{Port: 5, Command: Data, Data: []byte("hello")},
				nil,
			},
			{
				"Data/Escaped",
				[]byte{fend, 0x00, fesc, tfend, fesc, tfesc, fend},
				&Frame{Command: Data, Data: []byte{0xC0, 0xDB}},
				nil,
			},
			{
				"Data/Escaped/Invalid",
				[]byte{fend, 0x00, 'h', 'e', 'l', 'l', 'o', fesc, fesc, fend},
				nil,
				errors.New("unexpected escape byte 0xDB at offset 6: invalid escape sequence"),
			},
			{
				"SetHardware",
				[]byte{fend, 0x06, 0x01, 0x02, fend},
				&Frame{Command: SetHardware, Data: []byte{0x01, 0x02}},
				nil,
			},
			{
				"SetHardware/Port",
				[]byte{fend, 0x56, 0x01, 0x02, fend},
				&Frame{Port: 5, Command: SetHardware, Data: []byte{0x01, 0x02}},
				nil,
			},
			{"Return", []byte{fend, 0xFF, fend}, &Frame{Command: Return}, nil},
			{"FEND/Invalid/Start", []byte{0x00, 0xFF, fend}, nil, errors.New("expected start FEND (0xC0), got 0x00")},
			{"FEND/Invalid/Stop", []byte{fend, 0xFF, 0x00}, nil, errors.New("expected stop FEND (0xC0), got 0x00")},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(Frame)

				err := target.UnmarshalBinary(test.raw)
				if test.err == nil {
					if err != nil {
						t.Fatal("unexpected error:", err)
					}

					if !cmp.Equal(test.expected, target) {
						t.Error(cmp.Diff(test.expected, target))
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

func TestCutFrame(t *testing.T) {
	tests := []struct {
		desc  string
		raw   []byte
		frame []byte
		rest  []byte
		ok    bool
	}{
		{"Nil", nil, nil, nil, false},
		{"Empty", []byte{}, nil, nil, false},
		{
			"Frame",
			[]byte{fend, 0xFF, fend},
			[]byte{fend, 0xFF, fend},
			[]byte{},
			true,
		},
		{
			"Frame/Leading",
			[]byte{0x01, 0x02, fend, 0x06, 0x01, 0x02, fend},
			[]byte{fend, 0x06, 0x01, 0x02, fend},
			[]byte{},
			true,
		},
		{
			"Frame/Trailing",
			[]byte{fend, 0x06, 0x01, 0x02, fend, fend, 0x0FF, fend},
			[]byte{fend, 0x06, 0x01, 0x02, fend},
			[]byte{fend, 0xFF, fend},
			true,
		},
		{
			"Frame/Tail",
			[]byte{'h', 'e', 'l', 'l', 'o', fend},
			nil,
			[]byte{fend},
			false,
		},
		{
			"Frame/Tail/Double",
			[]byte{'h', 'e', 'l', 'l', 'o', fend, fend},
			nil,
			[]byte{fend},
			false,
		},
		{
			"Frame/Tail/Partial",
			[]byte{'h', 'e', 'l', 'l', 'o', fend, fend, 0xFF},
			nil,
			[]byte{fend, 0xFF},
			false,
		},
		{
			"Frame/Tail/Frame",
			[]byte{'h', 'e', 'l', 'l', 'o', fend, fend, 0xFF, fend, fend},
			[]byte{fend, 0xFF, fend},
			[]byte{fend},
			true,
		},
		{"NoFrame", []byte("hello"), nil, nil, false},
		{
			"NoStopFEND",
			[]byte{0x01, 0x02, fend, 0xFF},
			nil,
			[]byte{fend, 0xFF},
			false,
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			frame, rest, ok := cutFrame(test.raw)

			if !cmp.Equal(test.frame, frame) {
				t.Error("frame", cmp.Diff(test.frame, frame))
			}

			if !cmp.Equal(test.rest, rest) {
				t.Error("rest", cmp.Diff(test.rest, rest))
			}

			if test.ok != ok {
				t.Errorf("expected ok %t got %t", test.ok, ok)
			}
		})
	}
}
