// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package cli

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestHexDump(t *testing.T) {
	tests := []struct {
		desc     string
		indent   int
		src      []byte
		color    bool
		expected string
	}{
		{"Nil", 4, nil, false, ""},
		{"Empty", 4, []byte{}, false, ""},
		{
			"Minimum",
			4,
			[]byte{'a'},
			false,
			"    00000000  61                                                |a|\n",
		},
		{
			"Line",
			4,
			[]byte("hello world how "),
			false,
			"    00000000  68 65 6c 6c 6f 20 77 6f  72 6c 64 20 68 6f 77 20  |hello world how |\n",
		},
		{
			"Lines",
			4,
			[]byte("hello world how are you?"),
			false,
			`    00000000  68 65 6c 6c 6f 20 77 6f  72 6c 64 20 68 6f 77 20  |hello world how |
    00000010  61 72 65 20 79 6f 75 3f                           |are you?|
`,
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			target, err := hexDump(test.indent, test.src, test.color)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}

			if !cmp.Equal(test.expected, target) {
				t.Error(cmp.Diff(test.expected, target))
			}
		})
	}
}
