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

func TestPrivateKey(t *testing.T) {
	t.Run("Sign", func(t *testing.T) {
		tests := []struct {
			desc     string
			priv     PrivateKey
			payload  Signable
			expected Signature
			err      error
		}{
			{
				"Advert",
				MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
				&Advert{
					PublicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					Timestamp: time.Date(2026, 12, 30, 21, 37, 15, 0, time.UTC),
				},
				MustParseSignature("6956f407aaf17153bd1ad8686133ca64c32c04efeef12e73342421ef630695456340094211874905cdae4fd59eeca424598bf92ed9f0ad9a67b4088dee1fbf0d"),
				nil,
			},
			{
				"Advert/AppData",
				MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
				&Advert{
					PublicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					Timestamp: time.Date(2026, 12, 30, 21, 37, 15, 0, time.UTC),
					AppData: AppData{
						Type:      NodeChat,
						Latitude:  55.87194,
						Longitude: -4.43306,
						Name:      "Glasgow Airport",
					},
				},
				MustParseSignature("73fd1de1b18b30e38afa38cba22851adb96feb773817573819087ee48bc01ccc7735f6036348e5e70260c154d18696b079d90408002fe08eba6d8d0eed4c8a0c"),
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.priv.Sign(test.payload)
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

func TestPublicKey(t *testing.T) {
	t.Run("Verify", func(t *testing.T) {
		tests := []struct {
			desc     string
			pub      PublicKey
			payload  Signable
			sig      Signature
			expected bool
			err      error
		}{
			{
				"Advert/AppData",
				MustParsePublicKey("568635a0bc6bc1ed6abc7a571441474c1a41d4e6b0389ff01260caf52ee83e21"),
				&Advert{
					PublicKey: MustParsePublicKey("568635a0bc6bc1ed6abc7a571441474c1a41d4e6b0389ff01260caf52ee83e21"),
					Timestamp: time.Date(2026, 12, 28, 19, 44, 4, 0, time.UTC),
					Signature: MustParseSignature("ce050291ceabd09bbfd9c5b2c5ea8d5e7041a951c6bb655055f24e51fbdd6aba15d5512527aa5c946b806b036d1727a2b374a98974dc7699c6947fca9bc34b09"),
					AppData: AppData{
						Type:      NodeChat,
						Latitude:  58.989069,
						Longitude: -2.939651,
						Name:      "MM0RDD Bob",
					},
				},
				MustParseSignature("ce050291ceabd09bbfd9c5b2c5ea8d5e7041a951c6bb655055f24e51fbdd6aba15d5512527aa5c946b806b036d1727a2b374a98974dc7699c6947fca9bc34b09"),
				true,
				nil,
			},
			{
				"Advert/AppData/Invalid",
				MustParsePublicKey("568635a0bc6bc1ed6abc7a571441474c1a41d4e6b0389ff01260caf52ee83e21"),
				&Advert{
					PublicKey: MustParsePublicKey("568635a0bc6bc1ed6abc7a571441474c1a41d4e6b0389ff01260caf52ee83e21"),
					Timestamp: time.Date(2026, 12, 28, 19, 44, 4, 0, time.UTC),
					Signature: MustParseSignature("ce050291ceabd09bbfd9c5b2c5ea8d5e7041a951c6bb655055f24e51fbdd6aba15d5512527aa5c946b806b036d1727a2b374a98974dc7699c6947fca9bc34b09"),
				},
				MustParseSignature("ce050291ceabd09bbfd9c5b2c5ea8d5e7041a951c6bb655055f24e51fbdd6aba15d5512527aa5c946b806b036d1727a2b374a98974dc7699c6947fca9bc34b09"),
				false,
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.pub.Verify(test.payload, test.sig)
				if test.err == nil {
					if err != nil {
						t.Fatal("unexpected error:", err)
					}

					if test.expected != target {
						t.Errorf("expected %t, got %t", test.expected, target)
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
