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

func TestDeriveSharedSecret(t *testing.T) {
	tests := []struct {
		desc     string
		priv     PrivateKey
		pub      PublicKey
		expected SharedSecret
		err      error
	}{
		{
			"Self",
			MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
			MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
			MustParseSharedSecret("2bfc79da3afb33bb08641a1364b9f4ed78afdc3d4c2a721090a80265b52ea84c"),
			nil,
		},
		{
			"Jamie",
			MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
			MustParsePublicKey("6561e47063b44e94231c2bdd9edd99f98343cc0865bac51d51c64cab8087893f"),
			MustParseSharedSecret("b197538a4273ba2559f3bdc1a24b15e023eb395f3a035309f093be1cd783450e"),
			nil,
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			target, err := DeriveSharedSecret(test.priv, test.pub)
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

func TestSharedSecret(t *testing.T) {
	t.Run("Decrypt", func(t *testing.T) {
		tests := []struct {
			desc     string
			ss       SharedSecret
			pt       PayloadType
			mac      MAC
			data     []byte
			expected Payload
			err      error
		}{
			// source: https://corescope.scotmesh.net/#/packets/ebb185f8389d299f
			{
				"Public/Message",
				Public().secret,
				PayloadGroupMessage,
				MAC{0x10, 0x49},
				[]byte{
					0xE9, 0xC9, 0xA3, 0xAC, 0x9A, 0xDA, 0x39, 0x2A, 0xBE, 0x0C,
					0x63, 0x30, 0x84, 0xC1, 0xC8, 0x81, 0x39, 0xC5, 0xCB, 0x00,
					0xA1, 0x4A, 0x1D, 0xA0, 0x59, 0x3A, 0x83, 0x01, 0xFD, 0x91,
					0xD7, 0x34, 0x59, 0x3C, 0x1D, 0x59, 0xB9, 0x14, 0x5C, 0x14,
					0x36, 0x37, 0xFD, 0xE2, 0xB8, 0x7F, 0xC6, 0x1F, 0x22, 0x0A,
					0x93, 0x18, 0xEF, 0x59, 0x2A, 0x42, 0x2B, 0xB3, 0x80, 0xD0,
					0xC6, 0x46, 0x17, 0x66,
				},
				&Message{
					Group:     true,
					Timestamp: time.Unix(1798722501, 0),
					Type:      MessageText,
					Content:   "rlk4_tdeck: @[Zamo-of-Borg] heard on Ards peninsula",
				},
				nil,
			},

			// source: https://corescope.scotmesh.net/#/packets/bf85ebecfd1a72ea
			{
				"#scotland/Message",
				Hashtag("#scotland").secret,
				PayloadGroupMessage,
				MAC{0xD7, 0xE3},
				[]byte{
					0xC5, 0x71, 0x75, 0xB0, 0xB4, 0x5A, 0xE5, 0xCC, 0x30, 0xCA,
					0x18, 0x56, 0x57, 0x31, 0x73, 0x0F, 0x2D, 0x54, 0x03, 0x7F,
					0xD0, 0x43, 0x4A, 0x12, 0x46, 0xA7, 0xA9, 0xA1, 0xEA, 0xD4,
					0x44, 0xE2, 0x2C, 0x5C, 0x55, 0xF6, 0xDD, 0x4F, 0x0A, 0x86,
					0x13, 0x4A, 0x34, 0x18, 0xB1, 0x15, 0xBA, 0xA2, 0x57, 0xD5,
					0x39, 0xAE, 0xD9, 0x54, 0x5D, 0x8D, 0xC7, 0x73, 0x63, 0xBD,
					0x16, 0x91, 0x16, 0xF1,
				},
				&Message{
					Group:     true,
					Timestamp: time.Unix(1798728818, 0),
					Type:      MessageText,
					Content:   "NSTV-MC01: Hello. Testing from my first meshcore node!",
				},
				nil,
			},

			// source: https://corescope.scotmesh.net/#/packets/b8f05e32f7645d2f
			{
				"Direct/Attempt/0",
				MustDeriveSharedSecret(
					MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					MustParsePublicKey("6561e47063b44e94231c2bdd9edd99f98343cc0865bac51d51c64cab8087893f"),
				),
				PayloadMessage,
				MAC{0x02, 0x19},
				[]byte{
					0x6F, 0x1F, 0x6A, 0xF8, 0xC2, 0x5D, 0x7E, 0x50, 0xA2, 0x02,
					0x7E, 0x3E, 0x93, 0xAA, 0xE2, 0xCC,
				},
				&Message{
					Timestamp: time.Date(2027, 1, 1, 11, 4, 4, 0, time.UTC),
					Type:      MessageText,
					Content:   "Test",
				},
				nil,
			},

			// source: https://corescope.scotmesh.net/#/packets/8da1711ee37f76aa
			{
				"Direct/Attempt/1",
				MustDeriveSharedSecret(
					MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					MustParsePublicKey("6561e47063b44e94231c2bdd9edd99f98343cc0865bac51d51c64cab8087893f"),
				),
				PayloadMessage,
				MAC{0xDC, 0x3D},
				[]byte{
					0x2B, 0x17, 0xDF, 0xDE, 0xCB, 0xE7, 0x56, 0xA4, 0x66, 0xE7,
					0xB8, 0x62, 0xED, 0x8B, 0x94, 0xA5,
				},
				&Message{
					Timestamp: time.Date(2027, 1, 1, 11, 4, 4, 0, time.UTC),
					Type:      MessageText,
					Attempt:   1,
					Content:   "Test",
				},
				nil,
			},

			// source: https://corescope.scotmesh.net/#/packets/63911b3e9f7bcae9
			{
				"Direct/Attempt/2",
				MustDeriveSharedSecret(
					MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					MustParsePublicKey("6561e47063b44e94231c2bdd9edd99f98343cc0865bac51d51c64cab8087893f"),
				),
				PayloadMessage,
				MAC{0x6C, 0xEC},
				[]byte{
					0x14, 0xA3, 0x34, 0x84, 0xB6, 0x01, 0xBE, 0x0C, 0xDA, 0x97,
					0x6D, 0x44, 0x93, 0x8D, 0xDF, 0x0F,
				},
				&Message{
					Timestamp: time.Date(2027, 1, 1, 11, 4, 4, 0, time.UTC),
					Type:      MessageText,
					Attempt:   2,
					Content:   "Test",
				},
				nil,
			},

			// source: https://corescope.scotmesh.net/#/packets/63911b3e9f7bcae9
			{
				"Direct/Attempt/3",
				MustDeriveSharedSecret(
					MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					MustParsePublicKey("6561e47063b44e94231c2bdd9edd99f98343cc0865bac51d51c64cab8087893f"),
				),
				PayloadMessage,
				MAC{0xB7, 0x88},
				[]byte{
					0xAE, 0x92, 0x35, 0xAF, 0x62, 0x46, 0x60, 0x1C, 0x27, 0xD1,
					0xC5, 0x3A, 0xB8, 0xEE, 0xCA, 0xAB,
				},
				&Message{
					Timestamp: time.Date(2027, 1, 1, 11, 4, 4, 0, time.UTC),
					Type:      MessageText,
					Attempt:   3,
					Content:   "Test",
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.ss.Decrypt(test.pt, test.mac, test.data)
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

	t.Run("Encrypt", func(t *testing.T) {
		tests := []struct {
			desc    string
			ss      SharedSecret
			payload Payload
			mac     MAC
			data    []byte
			err     error
		}{
			{
				"Public/Message",
				Public().secret,
				&Message{
					Group:     true,
					Timestamp: time.Unix(1798722501, 0),
					Type:      MessageText,
					Content:   "rlk4_tdeck: @[Zamo-of-Borg] heard on Ards peninsula",
				},
				MAC{0x10, 0x49},
				[]byte{
					0xE9, 0xC9, 0xA3, 0xAC, 0x9A, 0xDA, 0x39, 0x2A, 0xBE, 0x0C,
					0x63, 0x30, 0x84, 0xC1, 0xC8, 0x81, 0x39, 0xC5, 0xCB, 0x00,
					0xA1, 0x4A, 0x1D, 0xA0, 0x59, 0x3A, 0x83, 0x01, 0xFD, 0x91,
					0xD7, 0x34, 0x59, 0x3C, 0x1D, 0x59, 0xB9, 0x14, 0x5C, 0x14,
					0x36, 0x37, 0xFD, 0xE2, 0xB8, 0x7F, 0xC6, 0x1F, 0x22, 0x0A,
					0x93, 0x18, 0xEF, 0x59, 0x2A, 0x42, 0x2B, 0xB3, 0x80, 0xD0,
					0xC6, 0x46, 0x17, 0x66,
				},
				nil,
			},
			{
				"#scotland/Message",
				Hashtag("#scotland").secret,
				&Message{
					Group:     true,
					Timestamp: time.Unix(1798728818, 0),
					Type:      MessageText,
					Content:   "NSTV-MC01: Hello. Testing from my first meshcore node!",
				},
				MAC{0xD7, 0xE3},
				[]byte{
					0xC5, 0x71, 0x75, 0xB0, 0xB4, 0x5A, 0xE5, 0xCC, 0x30, 0xCA,
					0x18, 0x56, 0x57, 0x31, 0x73, 0x0F, 0x2D, 0x54, 0x03, 0x7F,
					0xD0, 0x43, 0x4A, 0x12, 0x46, 0xA7, 0xA9, 0xA1, 0xEA, 0xD4,
					0x44, 0xE2, 0x2C, 0x5C, 0x55, 0xF6, 0xDD, 0x4F, 0x0A, 0x86,
					0x13, 0x4A, 0x34, 0x18, 0xB1, 0x15, 0xBA, 0xA2, 0x57, 0xD5,
					0x39, 0xAE, 0xD9, 0x54, 0x5D, 0x8D, 0xC7, 0x73, 0x63, 0xBD,
					0x16, 0x91, 0x16, 0xF1,
				},
				nil,
			},
			{
				"Encrypted",
				SharedSecret{},
				&Encrypted{},
				MAC{},
				nil,
				ErrPayloadEncrypted,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				mac, data, err := test.ss.Encrypt(test.payload)
				if test.err == nil {
					if err != nil {
						t.Fatal("unexpected error:", err)
					}

					if !cmp.Equal(test.mac, mac) {
						t.Error("mac", cmp.Diff(test.mac, mac))
					}

					if !cmp.Equal(test.data, data) {
						t.Error("data", cmp.Diff(test.data, data))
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

	t.Run("MAC", func(t *testing.T) {
		tests := []struct {
			desc     string
			ss       SharedSecret
			data     []byte
			expected MAC
		}{
			{
				"Nil",
				SharedSecret{},
				nil,
				MAC{0xB6, 0x13},
			},
			{
				"Empty",
				SharedSecret{},
				[]byte{},
				MAC{0xB6, 0x13},
			},
			{
				"Public/Message",
				Public().secret,
				[]byte{
					0xE9, 0xC9, 0xA3, 0xAC, 0x9A, 0xDA, 0x39, 0x2A, 0xBE, 0x0C,
					0x63, 0x30, 0x84, 0xC1, 0xC8, 0x81, 0x39, 0xC5, 0xCB, 0x00,
					0xA1, 0x4A, 0x1D, 0xA0, 0x59, 0x3A, 0x83, 0x01, 0xFD, 0x91,
					0xD7, 0x34, 0x59, 0x3C, 0x1D, 0x59, 0xB9, 0x14, 0x5C, 0x14,
					0x36, 0x37, 0xFD, 0xE2, 0xB8, 0x7F, 0xC6, 0x1F, 0x22, 0x0A,
					0x93, 0x18, 0xEF, 0x59, 0x2A, 0x42, 0x2B, 0xB3, 0x80, 0xD0,
					0xC6, 0x46, 0x17, 0x66,
				},
				MAC{0x10, 0x49},
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := test.ss.MAC(test.data)
				if !cmp.Equal(test.expected, target) {
					t.Error(cmp.Diff(test.expected, target))
				}
			})
		}
	})
}
