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

	"go.jamescun.com/meshcore"

	"github.com/google/go-cmp/cmp"
)

func TestUnmarshalResponse(t *testing.T) {
	tests := []struct {
		desc     string
		raw      []byte
		expected Response
		err      error
	}{
		{
			"Airtime",
			[]byte{0x8F, 0x30, 0x75, 0x00, 0x00},
			&Airtime{Time: 30 * time.Second},
			nil,
		},
		{
			"Airtime/Short",
			[]byte{0x8F, 0x30, 0x75, 0x00},
			nil,
			errors.New("Airtime: invalid response length: needed 4 bytes, got 3"),
		},
		{
			"Battery",
			[]byte{0x93, 0x12, 0x00},
			&Battery{Level: 18},
			nil,
		},
		{
			"Battery/Short",
			[]byte{0x93, 0x12},
			nil,
			errors.New("Battery: invalid response length: needed 2 bytes, got 1"),
		},
		{
			"ChannelBusy",
			[]byte{0x8E, 0x01},
			&ChannelBusy{Busy: true},
			nil,
		},
		{
			"ChannelBusy/Short",
			[]byte{0x8E},
			nil,
			errors.New("ChannelBusy: invalid response length: needed 1 byte, got 0"),
		},
		{
			"CurrentRSSI",
			[]byte{0x8D, 0x34},
			&CurrentRSSI{RSSI: 52},
			nil,
		},
		{
			"CurrentRSSI/Short",
			[]byte{0x8D},
			nil,
			errors.New("CurrentRSSI: invalid response length: needed 1 byte, got 0"),
		},
		{
			"Decrypted",
			[]byte{0x86, 0x12},
			&Decrypted{
				Data: []byte{0x12},
			},
			nil,
		},
		{
			"Decrypted/Short",
			[]byte{0x86},
			nil,
			errors.New("Decrypted: invalid response length: needed at least 1 byte, got 0"),
		},
		{
			"Encrypted",
			[]byte{0x85, 0x12, 0x34, 0x56},
			&Encrypted{
				MAC:  [2]byte{0x12, 0x34},
				Data: []byte{0x56},
			},
			nil,
		},
		{
			"Encrypted/Short",
			[]byte{0x85, 0x12, 0x34},
			nil,
			errors.New("Encrypted: invalid response length: needed at least 3 bytes, got 2"),
		},
		{
			"Error",
			[]byte{0xF1, 0x07},
			&Error{Code: ErrTxBusy},
			nil,
		},
		{
			"Error/Short",
			[]byte{0xF1},
			nil,
			errors.New("Error: invalid response length: needed 1 byte, got 0"),
		},
		{
			"Hash",
			[]byte{
				0x88, 0xba, 0xc9, 0x02, 0xd0, 0x1a, 0xf0, 0xe2, 0xcf, 0x16,
				0xfa, 0x8a, 0x1f, 0x8b, 0x62, 0xda, 0xfc, 0x1e, 0xba, 0xee,
				0x87, 0xcf, 0xcd, 0x8e, 0x05, 0x88, 0x4c, 0x15, 0xe9, 0x41,
				0x66, 0x5f, 0x42,
			},
			&Hash{
				SHA256: [32]byte{
					0xba, 0xc9, 0x02, 0xd0, 0x1a, 0xf0, 0xe2, 0xcf, 0x16, 0xfa,
					0x8a, 0x1f, 0x8b, 0x62, 0xda, 0xfc, 0x1e, 0xba, 0xee, 0x87,
					0xcf, 0xcd, 0x8e, 0x05, 0x88, 0x4c, 0x15, 0xe9, 0x41, 0x66,
					0x5f, 0x42,
				},
			},
			nil,
		},
		{
			"Hash/Short",
			[]byte{
				0x88, 0xba, 0xc9, 0x02, 0xd0, 0x1a, 0xf0, 0xe2, 0xcf, 0x16,
				0xfa, 0x8a, 0x1f, 0x8b,
			},
			nil,
			errors.New("Hash: invalid response length: needed 32 bytes, got 13"),
		},
		{
			"Identity",
			[]byte{
				0x81, 0xba, 0xc9, 0x02, 0xd0, 0x1a, 0xf0, 0xe2, 0xcf, 0x16,
				0xfa, 0x8a, 0x1f, 0x8b, 0x62, 0xda, 0xfc, 0x1e, 0xba, 0xee,
				0x87, 0xcf, 0xcd, 0x8e, 0x05, 0x88, 0x4c, 0x15, 0xe9, 0x41,
				0x66, 0x5f, 0x42,
			},
			&Identity{
				PublicKey: newPublicKey("bac902d01af0e2cf16fa8a1f8b62dafc1ebaee87cfcd8e05884c15e941665f42"),
			},
			nil,
		},
		{
			"Identity/Short",
			[]byte{
				0x81, 0xba, 0xc9, 0x02, 0xd0, 0x1a, 0xf0, 0xe2, 0xcf, 0x16,
				0xfa, 0x8a, 0x1f, 0x8b,
			},
			nil,
			errors.New("Identity: invalid response length: needed 32 bytes, got 13"),
		},
		{
			"MCUTemp",
			[]byte{0x94, 0x12, 0x00},
			&MCUTemp{Temp: 1.8},
			nil,
		},
		{
			"MCUTemp/Short",
			[]byte{0x94, 0x12},
			nil,
			errors.New("MCUTemp: invalid response length: needed 2 bytes, got 1"),
		},
		{
			"NoiseFloor",
			[]byte{0x90, 0x12, 0x00},
			&NoiseFloor{Floor: 18},
			nil,
		},
		{
			"NoiseFloor/Short",
			[]byte{0x90, 0x12},
			nil,
			errors.New("NoiseFloor: invalid response length: needed 2 bytes, got 1"),
		},
		{
			"Radio",
			[]byte{
				0x8B, 0x50, 0x51, 0xD5, 0x33, 0x24, 0xF4, 0x00, 0x00, 0x05,
				0x08,
			},
			&Radio{
				Frequency: 869618000,
				Bandwidth: 62500,
				Spread:    5,
				Coding:    8,
			},
			nil,
		},
		{
			"Radio/Short",
			[]byte{0x8B, 0x50, 0x51, 0xD5, 0x33, 0x24, 0xF4, 0x00, 0x00},
			nil,
			errors.New("Radio: invalid response length: needed 10 bytes, got 8"),
		},
		{
			"Random",
			[]byte{0x82, 0x12, 0x34},
			&Random{Data: []byte{0x12, 0x34}},
			nil,
		},
		{
			"Random/Short",
			[]byte{0x82},
			nil,
			errors.New("Random: invalid response length: needed at least 1 byte, got 0"),
		},
		{
			"RxMeta",
			[]byte{0xF9, 0x12, 0x34},
			&RxMeta{SNR: 4.5, RSSI: 52},
			nil,
		},
		{
			"RxMeta/Short",
			[]byte{0xF9, 0x12},
			nil,
			errors.New("RxMeta: invalid response length: needed 2 bytes, got 1"),
		},
		{
			"SharedSecret",
			[]byte{
				0x87, 0xba, 0xc9, 0x02, 0xd0, 0x1a, 0xf0, 0xe2, 0xcf, 0x16,
				0xfa, 0x8a, 0x1f, 0x8b, 0x62, 0xda, 0xfc, 0x1e, 0xba, 0xee,
				0x87, 0xcf, 0xcd, 0x8e, 0x05, 0x88, 0x4c, 0x15, 0xe9, 0x41,
				0x66, 0x5f, 0x42,
			},
			&SharedSecret{
				Secret: [32]byte{
					0xba, 0xc9, 0x02, 0xd0, 0x1a, 0xf0, 0xe2, 0xcf, 0x16, 0xfa,
					0x8a, 0x1f, 0x8b, 0x62, 0xda, 0xfc, 0x1e, 0xba, 0xee, 0x87,
					0xcf, 0xcd, 0x8e, 0x05, 0x88, 0x4c, 0x15, 0xe9, 0x41, 0x66,
					0x5f, 0x42,
				},
			},
			nil,
		},
		{
			"SharedSecret/Short",
			[]byte{
				0x87, 0xba, 0xc9, 0x02, 0xd0, 0x1a, 0xf0, 0xe2, 0xcf, 0x16,
				0xfa, 0x8a, 0x1f, 0x8b,
			},
			nil,
			errors.New("SharedSecret: invalid response length: needed 32 bytes, got 13"),
		},
		{
			"Signature",
			[]byte{0x84, 0x01},
			&Signature{OK: true},
			nil,
		},
		{
			"Signature/Short",
			[]byte{0x84},
			nil,
			errors.New("Signature: invalid response length: needed 1 byte, got 0"),
		},
		{
			"Stats",
			[]byte{
				0x92, 0x49, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC4,
				0x00, 0x00, 0x00,
			},
			&Stats{
				Rx:     841,
				Errors: 196,
			},
			nil,
		},
		{
			"Stats/Short",
			[]byte{0x92, 0x49, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
			nil,
			errors.New("Stats: invalid response length: needed 12 bytes, got 8"),
		},
		{
			"TxDone",
			[]byte{0xF8, 0x01},
			&TxDone{OK: true},
			nil,
		},
		{
			"TxDone/Short",
			[]byte{0xF8},
			nil,
			errors.New("TxDone: invalid response length: needed 1 byte, got 0"),
		},
		{
			"TxPower",
			[]byte{0x8C, 0x09},
			&TxPower{Power: 9},
			nil,
		},
		{
			"TxPower/Short",
			[]byte{0x8C},
			nil,
			errors.New("TxPower: invalid response length: needed 1 byte, got 0"),
		},
		{
			"Version",
			[]byte{0x91, 0x01, 0x00},
			&Version{Version: 1},
			nil,
		},
		{
			"Version/Short",
			[]byte{0x91, 0x01},
			nil,
			errors.New("Version: invalid response length: needed 2 bytes, got 1"),
		},

		{
			"Raw",
			[]byte{0x12, 0x34},
			&RawResponse{Type: 0x12, Data: []byte{0x34}},
			nil,
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			target, err := UnmarshalResponse(test.raw)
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

func newPublicKey(str string) meshcore.PublicKey {
	key, err := meshcore.NewPublicKey(str)
	if err != nil {
		panic(err)
	}

	return key
}
