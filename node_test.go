// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"errors"
	"slices"
	"testing"
	"time"

	apiv1 "go.jamescun.com/meshcore/api/v1"

	"github.com/google/go-cmp/cmp/cmpopts"
)

func TestNodeFromConfig(t *testing.T) {
	tests := []struct {
		desc     string
		cfg      *apiv1.Node
		expected *Node
		err      error
	}{
		{"Nil", nil, nil, errors.New("node config cannot be nil")},
		{
			"NodeType/None",
			&apiv1.Node{},
			nil,
			errors.New("node type required"),
		},
		{
			"NodeType/Invalid",
			&apiv1.Node{
				Type: "foo",
			},
			nil,
			errors.New("unknown node type foo"),
		},
		{
			"PublicKey/None",
			&apiv1.Node{
				Type: "sensor",
			},
			nil,
			errors.New("public key needed 64 bytes, got 0"),
		},
		{
			"PublicKey/Invalid",
			&apiv1.Node{
				Type:      "room_server",
				PublicKey: "abc123",
			},
			nil,
			errors.New("public key needed 64 bytes, got 6"),
		},
		{
			"PrivateKey/Invalid",
			&apiv1.Node{
				Type:       "chat",
				PublicKey:  "ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e",
				PrivateKey: "abc123",
			},
			nil,
			errors.New("private key needed 128 bytes, got 6"),
		},
		{
			"PrivateKey/Mismatch",
			&apiv1.Node{
				Type:       "chat",
				PublicKey:  "6561e47063b44e94231c2bdd9edd99f98343cc0865bac51d51c64cab8087893f",
				PrivateKey: "ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e",
			},
			nil,
			errors.New("public key mismatch"),
		},
		{
			"PrivateKey/NoPublicKey",
			&apiv1.Node{
				Type:       "repeater",
				Name:       "Glasgow Airport",
				Latitude:   55.87194,
				Longitude:  -4.43306,
				PrivateKey: "ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e",
			},
			&Node{
				node:       NodeRepeater,
				name:       "Glasgow Airport",
				latitude:   55.87194,
				longitude:  -4.43306,
				publicKey:  MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
				privateKey: MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
			},
			nil,
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			target, err := NodeFromConfig(test.cfg)
			if expectError(t, test.err, err) {
				expect(t, test.expected, target, cmpopts.EquateComparable(Node{}))
			}
		})
	}
}

func TestNode(t *testing.T) {
	t.Run("Advert", func(t *testing.T) {
		tests := []struct {
			desc     string
			node     *Node
			expected *Advert
			err      error
		}{
			{
				"Local",
				LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				&Advert{
					PublicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					Timestamp: timeNow(),
					Signature: MustParseSignature("d98740a1f7c47c01cbb608b7adcd263af0d6bfa407e8c1ee2fd3fa254197c979d022a35e9124cc63e7ca78115599535c08443a6484d4dc2e1e059df12c25240f"),
					AppData: AppData{
						Type: NodeChat,
						Name: "Test",
					},
					Verified: true,
				},
				nil,
			},
			{
				"Remote",
				RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				nil,
				errors.New("no private key"),
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.node.Advert()
				if expectError(t, test.err, err) {
					expect(t, test.expected, target)
				}
			})
		}
	})

	t.Run("Hash", func(t *testing.T) {
		tests := []struct {
			desc     string
			node     *Node
			expected byte
		}{
			{
				"Local",
				LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				0xAB,
			},
			{
				"Remote",
				RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				0xAB,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := test.node.Hash()

				expect(t, test.expected, target)
			})
		}
	})

	t.Run("Hop", func(t *testing.T) {
		tests := []struct {
			desc     string
			node     *Node
			expected Hop
		}{
			{
				"Local",
				LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				MustParseHop("ab90e6"),
			},
			{
				"Remote",
				RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				MustParseHop("ab90e6"),
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := test.node.Hop()

				expect(t, test.expected, target, cmpopts.EquateComparable(Hop{}))
			})
		}
	})

	t.Run("SharedSecret", func(t *testing.T) {
		tests := []struct {
			desc     string
			node     *Node
			pub      PublicKey
			expected SharedSecret
			err      error
		}{
			{
				"Local/Self",
				LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
				MustParseSharedSecret("2bfc79da3afb33bb08641a1364b9f4ed78afdc3d4c2a721090a80265b52ea84c"),
				nil,
			},
			{
				"Local/Jamie",
				LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				MustParsePublicKey("6561e47063b44e94231c2bdd9edd99f98343cc0865bac51d51c64cab8087893f"),
				MustParseSharedSecret("b197538a4273ba2559f3bdc1a24b15e023eb395f3a035309f093be1cd783450e"),
				nil,
			},
			{
				"Remote",
				RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
				SharedSecret{},
				errors.New("no private key"),
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.node.SharedSecret(test.pub)
				if expectError(t, test.err, err) {
					expect(t, test.expected, target)
				}
			})
		}
	})

	t.Run("Update", func(t *testing.T) {
		tests := []struct {
			desc     string
			node     *Node
			advert   *Advert
			expected *Node
			updated  bool
		}{
			{
				"Nil",
				RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				nil,
				RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				false,
			},
			{
				"Unverified",
				RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				&Advert{},
				RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				false,
			},
			{
				"PublicKey/Mismatch",
				RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				&Advert{
					PublicKey: MustParsePublicKey("6561e47063b44e94231c2bdd9edd99f98343cc0865bac51d51c64cab8087893f"),
					Verified:  true,
				},
				RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				false,
			},
			{
				"Older",
				&Node{
					node:      NodeChat,
					name:      "Test",
					publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					updated:   timeNow(),
				},
				&Advert{
					PublicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					Timestamp: timeNow().Add(-1 * time.Hour),
					Verified:  true,
				},
				&Node{
					node:      NodeChat,
					name:      "Test",
					publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					updated:   timeNow(),
				},
				false,
			},
			{
				"Newer",
				&Node{
					node:      NodeChat,
					name:      "Test",
					publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					updated:   timeNow().Add(-1 * time.Hour),
				},
				&Advert{
					PublicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					Timestamp: timeNow(),
					AppData: AppData{
						Type:      NodeChat,
						Latitude:  55.87194,
						Longitude: -4.43306,
						Name:      "Glasgow Airport",
					},
					Verified: true,
				},
				&Node{
					node:      NodeChat,
					name:      "Glasgow Airport",
					latitude:  55.87194,
					longitude: -4.43306,
					publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					updated:   timeNow(),
				},
				false,
			},
			{
				"Local",
				LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				nil,
				LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				false,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				updated := test.node.Update(test.advert)
				if expect(t, test.updated, updated) {
					expect(t, test.expected, test.node, cmpopts.EquateComparable(Node{}))
				}
			})
		}
	})
}

func TestNodes(t *testing.T) {
	t.Run("Decrypt", func(t *testing.T) {
		tests := []struct {
			desc      string
			nodes     Nodes
			encrypted *Encrypted
			dst       *Node
			src       *Node
			payload   Payload
			err       error
		}{
			{
				"Nil",
				nil,
				&Encrypted{
					Type: PayloadMessage,
					Dst:  0xAB,
					Src:  0x65,
					MAC:  MAC{0x4B, 0x27},
					Data: []byte{
						0x0d, 0xc8, 0x2f, 0xeb, 0x77, 0xfb, 0xbf, 0xbd, 0x95,
						0x84, 0x62, 0xfd, 0xfb, 0xaf, 0x28, 0x9f,
					},
				},
				&Node{},
				&Node{},
				nil,
				errors.New("unknown node 0xAB"),
			},
			{
				"Empty",
				Nodes{},
				&Encrypted{
					Type: PayloadMessage,
					Dst:  0xAB,
					Src:  0x65,
					MAC:  MAC{0x4B, 0x27},
					Data: []byte{
						0x0d, 0xc8, 0x2f, 0xeb, 0x77, 0xfb, 0xbf, 0xbd, 0x95,
						0x84, 0x62, 0xfd, 0xfb, 0xaf, 0x28, 0x9f,
					},
				},
				&Node{},
				&Node{},
				nil,
				errors.New("unknown node 0xAB"),
			},
			{
				"Found",
				Nodes{
					LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
					RemoteNode(NodeChat, "Jamie", MustParsePublicKey("6561e47063b44e94231c2bdd9edd99f98343cc0865bac51d51c64cab8087893f")),
				},
				&Encrypted{
					Type: PayloadMessage,
					Dst:  0xAB,
					Src:  0x65,
					MAC:  MAC{0x4B, 0x27},
					Data: []byte{
						0x0d, 0xc8, 0x2f, 0xeb, 0x77, 0xfb, 0xbf, 0xbd, 0x95,
						0x84, 0x62, 0xfd, 0xfb, 0xaf, 0x28, 0x9f,
					},
				},
				LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				RemoteNode(NodeChat, "Jamie", MustParsePublicKey("6561e47063b44e94231c2bdd9edd99f98343cc0865bac51d51c64cab8087893f")),
				&Message{
					Timestamp: time.Date(2027, 1, 1, 18, 44, 12, 0, time.UTC),
					Type:      MessageText,
					Content:   "Test",
				},
				nil,
			},
			{
				"NotFound",
				Nodes{
					LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
					RemoteNode(NodeChat, "Test2", MustParsePublicKey("abc123abc123abc123abc123abc123abc123abc123abc123abc123abc123abc1")),
				},
				&Encrypted{
					Type: PayloadMessage,
					Dst:  0xAB,
					Src:  0x65,
					MAC:  MAC{0x4B, 0x27},
					Data: []byte{
						0x0d, 0xc8, 0x2f, 0xeb, 0x77, 0xfb, 0xbf, 0xbd, 0x95,
						0x84, 0x62, 0xfd, 0xfb, 0xaf, 0x28, 0x9f,
					},
				},
				&Node{},
				&Node{},
				nil,
				errors.New("unknown sender 0x65"),
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				dst, src, payload, err := test.nodes.Decrypt(test.encrypted)
				if expectError(t, test.err, err) {
					expect(t, test.dst, dst, cmpopts.EquateComparable(Node{}))
					expect(t, test.src, src, cmpopts.EquateComparable(Node{}))
					expect(t, test.payload, payload)
				}
			})
		}
	})

	t.Run("Update", func(t *testing.T) {
		tests := []struct {
			desc     string
			nodes    Nodes
			advert   *Advert
			expected Nodes
			updated  bool
		}{
			{
				"Nil",
				Nodes{
					RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				},
				nil,
				Nodes{
					RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				},
				false,
			},
			{
				"Unverified",
				Nodes{
					RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				},
				&Advert{},
				Nodes{
					RemoteNode(NodeChat, "Test", MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				},
				false,
			},
			{
				"Older",
				Nodes{
					{
						node:      NodeChat,
						name:      "Test",
						publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:   timeNow(),
					},
				},
				&Advert{
					PublicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					Timestamp: timeNow().Add(-1 * time.Hour),
					Verified:  true,
				},
				Nodes{
					{
						node:      NodeChat,
						name:      "Test",
						publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:   timeNow(),
					},
				},
				false,
			},
			{
				"New",
				Nodes{},
				&Advert{
					PublicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					Timestamp: timeNow(),
					AppData: AppData{
						Type:      NodeChat,
						Latitude:  55.87194,
						Longitude: -4.43306,
						Name:      "Glasgow Airport",
					},
					Verified: true,
				},
				Nodes{
					{
						node:      NodeChat,
						name:      "Glasgow Airport",
						latitude:  55.87194,
						longitude: -4.43306,
						publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:   timeNow(),
					},
				},
				true,
			},
			{
				"Newer",
				Nodes{
					{
						node:      NodeChat,
						name:      "Test",
						publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:   timeNow().Add(-1 * time.Hour),
					},
				},
				&Advert{
					PublicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
					Timestamp: timeNow(),
					AppData: AppData{
						Type:      NodeChat,
						Latitude:  55.87194,
						Longitude: -4.43306,
						Name:      "Glasgow Airport",
					},
					Verified: true,
				},
				Nodes{
					{
						node:      NodeChat,
						name:      "Glasgow Airport",
						latitude:  55.87194,
						longitude: -4.43306,
						publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:   timeNow(),
					},
				},
				false,
			},
			{
				"Local",
				Nodes{
					LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				},
				nil,
				Nodes{
					LocalNode(NodeChat, "Test", 0, 0, MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e")),
				},
				false,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				updated := test.nodes.Update(test.advert)
				if expect(t, test.updated, updated) {
					expect(t, test.expected, test.nodes, cmpopts.EquateComparable(Node{}))
				}
			})
		}
	})

	t.Run("DeleteBefore", func(t *testing.T) {
		tests := []struct {
			desc     string
			nodes    Nodes
			before   time.Time
			expected Nodes
		}{
			{"Nil", nil, timeNow(), nil},
			{"Empty", Nodes{}, timeNow(), Nodes{}},

			{
				"None",
				Nodes{
					{
						node:      NodeChat,
						name:      "Glasgow Airport",
						latitude:  55.87194,
						longitude: -4.43306,
						publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:   timeNow(),
					},
				},
				timeNow().Add(-1 * time.Hour),
				Nodes{
					{
						node:      NodeChat,
						name:      "Glasgow Airport",
						latitude:  55.87194,
						longitude: -4.43306,
						publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:   timeNow(),
					},
				},
			},
			{
				"Local",
				Nodes{
					{
						node:      NodeChat,
						name:      "Glasgow Airport",
						latitude:  55.87194,
						longitude: -4.43306,
						publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:   timeNow().Add(-1 * time.Hour),
					},
					{
						node:       NodeChat,
						name:       "Text",
						publicKey:  MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						privateKey: MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:    timeNow().Add(-1 * time.Hour),
					},
				},
				timeNow(),
				Nodes{
					{
						node:       NodeChat,
						name:       "Text",
						publicKey:  MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						privateKey: MustParsePrivateKey("ac88b1aaba2609af52f053fa481b29248f0c3be1bba7309ceccf20afa3c82840ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:    timeNow().Add(-1 * time.Hour),
					},
				},
			},
			{
				"All",
				Nodes{
					{
						node:      NodeChat,
						name:      "Glasgow Airport",
						latitude:  55.87194,
						longitude: -4.43306,
						publicKey: MustParsePublicKey("ab90e6ecaac6d3ce71f0a221f2a7269c160a81a8ac9c4c3cb2124e0fc958e92e"),
						updated:   timeNow().Add(-1 * time.Hour),
					},
				},
				timeNow(),
				Nodes{},
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := slices.Clone(test.nodes)

				target.DeleteBefore(test.before)

				expect(t, test.expected, target, cmpopts.EquateComparable(Node{}))
			})
		}
	})
}
