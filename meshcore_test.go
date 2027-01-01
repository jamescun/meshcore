// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func init() {
	timeNow = func() time.Time {
		return time.Date(2027, 1, 1, 15, 45, 0, 0, time.UTC)
	}
}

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

	t.Run("Count", func(t *testing.T) {
		tests := []struct {
			desc     string
			hops     Hops
			hop      Hop
			expected int
		}{
			{"Nil", nil, MustParseHop("01"), 0},
			{"Empty", Hops{}, MustParseHop("01"), 0},
			{
				"None",
				Hops{
					MustParseHop("01"),
					MustParseHop("02"),
					MustParseHop("03"),
					MustParseHop("04"),
					MustParseHop("05"),
				},
				MustParseHop("06"),
				0,
			},
			{
				"All",
				Hops{
					MustParseHop("01"),
					MustParseHop("01"),
					MustParseHop("01"),
					MustParseHop("01"),
					MustParseHop("01"),
				},
				MustParseHop("01"),
				5,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := test.hops.Count(test.hop)

				expect(t, test.expected, target)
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

// expect asserts that the target value is equal to the expected value.
func expect(t *testing.T, expected, target any, opts ...cmp.Option) bool {
	t.Helper()

	if !cmp.Equal(expected, target, opts...) {
		t.Error(cmp.Diff(expected, target, opts...))
		return false
	}

	return true
}

// expectError asserts that the target error is nil if the expected error is
// nil, returning true; or asserts that the stringified target error is equal
// to the stringified expected error, always returning false.
func expectError(t *testing.T, expected, target error) bool {
	t.Helper()

	if expected == nil {
		if target != nil {
			t.Error("unexpected error:", target)
			return false
		}

		return true
	}

	if target == nil {
		t.Error("expected error")
	} else {
		a := expected.Error()
		b := target.Error()

		if a != b {
			t.Errorf("expected error:\n%s\ngot:\n%s", a, b)
		}
	}

	return false
}
