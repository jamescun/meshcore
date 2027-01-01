// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package kiss

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestRequests(t *testing.T) {
	tests := []struct {
		desc     string
		req      Request
		expected []byte
		err      error
	}{
		{
			"GetRandom",
			&GetRandom{Length: 8},
			[]byte{0x08},
			nil,
		},
		{
			"SetRadio",
			&SetRadio{
				Frequency: 869618000,
				Bandwidth: 62500,
				Spread:    5,
				Coding:    8,
			},
			[]byte{
				0x50, 0x51, 0xD5, 0x33, 0x24, 0xF4, 0x00, 0x00, 0x05, 0x08,
			},
			nil,
		},
		{
			"SetRadio/Invalid/Spread",
			&SetRadio{
				Frequency: 869618000,
				Bandwidth: 62500,
				Spread:    128,
				Coding:    8,
			},
			nil,
			errors.New("invalid spread, needed 5 - 12, got 128"),
		},
		{
			"SetRadio/Invalid/Coding",
			&SetRadio{
				Frequency: 869618000,
				Bandwidth: 62500,
				Spread:    5,
				Coding:    128,
			},
			nil,
			errors.New("invalid coding, needed 5 - 8, got 128"),
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			target, err := test.req.MarshalBinary()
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
}
