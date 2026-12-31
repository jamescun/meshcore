// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"testing"
)

func TestHops(t *testing.T) {
	t.Run("Contains", func(t *testing.T) {
		tests := []struct {
			desc     string
			hops     Hops
			hop      Hop
			expected bool
		}{
			{"Nil", nil, MustParseHop("01"), false},
			{"Empty", Hops{}, MustParseHop("01"), false},
			{
				"Equal/Found",
				Hops{
					MustParseHop("010203"),
					MustParseHop("040506"),
				},
				MustParseHop("040506"),
				true,
			},
			{
				"Equal/NotFound",
				Hops{
					MustParseHop("010203"),
					MustParseHop("040506"),
				},
				MustParseHop("070809"),
				false,
			},
			{
				"Short/Found",
				Hops{
					MustParseHop("01"),
					MustParseHop("02"),
					MustParseHop("03"),
				},
				MustParseHop("030405"),
				true,
			},
			{
				"Short/NotFound",
				Hops{
					MustParseHop("01"),
					MustParseHop("02"),
					MustParseHop("03"),
				},
				MustParseHop("040506"),
				false,
			},
			{
				"Long/Found",
				Hops{
					MustParseHop("010203"),
					MustParseHop("040506"),
				},
				MustParseHop("04"),
				true,
			},
			{
				"Long/NotFound",
				Hops{
					MustParseHop("010203"),
					MustParseHop("040506"),
				},
				MustParseHop("07"),
				false,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := test.hops.Contains(test.hop)
				if test.expected != target {
					t.Errorf("expected %t got %t", test.expected, target)
				}
			})
		}
	})

	t.Run("Valid", func(t *testing.T) {
		tests := []struct {
			desc     string
			hops     Hops
			expected bool
		}{
			{"Nil", nil, true},
			{"Empty", Hops{}, true},
			{
				"Valid",
				Hops{
					MustParseHop("010203"),
					MustParseHop("040506"),
				},
				true,
			},
			{
				"Zero/First",
				Hops{
					Hop{},
					MustParseHop("040506"),
				},
				false,
			},
			{
				"Zero/Last",
				Hops{
					MustParseHop("010203"),
					Hop{},
				},
				false,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := test.hops.Valid()
				if test.expected != target {
					t.Errorf("expected %t got %t", test.expected, target)
				}
			})
		}
	})
}
