// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp/cmpopts"
)

func TestMessage(t *testing.T) {
	t.Run("Checksum", func(t *testing.T) {
		tests := []struct {
			desc     string
			msg      *Message
			expected uint32
		}{
			{
				"Text",
				&Message{
					Timestamp: time.Unix(1798836487, 0),
					Type:      MessageText,
					Content:   "Hello World!",
				},
				0xd9580a84,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := test.msg.Checksum(MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"))

				expect(t, test.expected, target)
			})
		}
	})
}

func TestPath(t *testing.T) {
	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			path     *Path
			expected []byte
			err      error
		}{
			{
				"Extra/Ack",
				&Path{
					Hash: 3,
					Extra: &Ack{
						Checksum: 0x25adcb46,
					},
				},
				[]byte{
					0x80, 0x03, 0x46, 0xcb, 0xad, 0x25,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.path.MarshalBinary()
				if expectError(t, test.err, err) {
					expect(t, test.expected, target, cmpopts.EquateComparable(Hop{}))
				}
			})
		}
	})

	t.Run("UnmarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			raw      []byte
			expected *Path
			err      error
		}{
			{
				"Extra/Ack",
				[]byte{
					0x80, 0x03, 0x46, 0xcb, 0xad, 0x25,
				},
				&Path{
					Hash: 3,
					Extra: &Ack{
						Checksum: 0x25adcb46,
					},
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(Path)
				err := target.UnmarshalBinary(test.raw)
				if expectError(t, test.err, err) {
					expect(t, test.expected, target, cmpopts.EquateComparable(Hop{}))
				}
			})
		}
	})
}
