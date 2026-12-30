// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

func TestUnmarshalPayload(t *testing.T) {
	tests := []struct {
		desc     string
		pt       PayloadType
		raw      []byte
		expected Payload
		err      error
	}{
		{
			"RawCustom",
			PayloadRawCustom,
			[]byte{'h', 'e', 'l', 'l', 'o'},
			&RawPayload{
				Type: PayloadRawCustom,
				Data: []byte{'h', 'e', 'l', 'l', 'o'},
			},
			nil,
		},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			target, err := UnmarshalPayload(test.pt, true, test.raw)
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

func TestAdvert(t *testing.T) {
	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			advert   *Advert
			expected []byte
			err      error
		}{
			{
				"Advert",
				&Advert{
					PublicKey: MustParsePublicKey("568635a0bc6bc1ed6abc7a571441474c1a41d4e6b0389ff01260caf52ee83e21"),
					Timestamp: time.Date(2026, 12, 28, 19, 44, 4, 0, time.UTC),
					Signature: MustParseSignature("ce050291ceabd09bbfd9c5b2c5ea8d5e7041a951c6bb655055f24e51fbdd6aba15d5512527aa5c946b806b036d1727a2b374a98974dc7699c6947fca9bc34b09"),
				},
				[]byte{
					0x56, 0x86, 0x35, 0xA0, 0xBC, 0x6B, 0xC1, 0xED, 0x6A,
					0xBC, 0x7A, 0x57, 0x14, 0x41, 0x47, 0x4C, 0x1A, 0x41,
					0xD4, 0xE6, 0xB0, 0x38, 0x9F, 0xF0, 0x12, 0x60, 0xCA,
					0xF5, 0x2E, 0xE8, 0x3E, 0x21, 0x04, 0xBC, 0x32, 0x6B,
					0xCE, 0x05, 0x02, 0x91, 0xCE, 0xAB, 0xD0, 0x9B, 0xBF,
					0xD9, 0xC5, 0xB2, 0xC5, 0xEA, 0x8D, 0x5E, 0x70, 0x41,
					0xA9, 0x51, 0xC6, 0xBB, 0x65, 0x50, 0x55, 0xF2, 0x4E,
					0x51, 0xFB, 0xDD, 0x6A, 0xBA, 0x15, 0xD5, 0x51, 0x25,
					0x27, 0xAA, 0x5C, 0x94, 0x6B, 0x80, 0x6B, 0x03, 0x6D,
					0x17, 0x27, 0xA2, 0xB3, 0x74, 0xA9, 0x89, 0x74, 0xDC,
					0x76, 0x99, 0xC6, 0x94, 0x7F, 0xCA, 0x9B, 0xC3, 0x4B,
					0x09,
				},
				nil,
			},

			{
				"Advert/AppData",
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
				[]byte{
					0x56, 0x86, 0x35, 0xA0, 0xBC, 0x6B, 0xC1, 0xED, 0x6A,
					0xBC, 0x7A, 0x57, 0x14, 0x41, 0x47, 0x4C, 0x1A, 0x41,
					0xD4, 0xE6, 0xB0, 0x38, 0x9F, 0xF0, 0x12, 0x60, 0xCA,
					0xF5, 0x2E, 0xE8, 0x3E, 0x21, 0x04, 0xBC, 0x32, 0x6B,
					0xCE, 0x05, 0x02, 0x91, 0xCE, 0xAB, 0xD0, 0x9B, 0xBF,
					0xD9, 0xC5, 0xB2, 0xC5, 0xEA, 0x8D, 0x5E, 0x70, 0x41,
					0xA9, 0x51, 0xC6, 0xBB, 0x65, 0x50, 0x55, 0xF2, 0x4E,
					0x51, 0xFB, 0xDD, 0x6A, 0xBA, 0x15, 0xD5, 0x51, 0x25,
					0x27, 0xAA, 0x5C, 0x94, 0x6B, 0x80, 0x6B, 0x03, 0x6D,
					0x17, 0x27, 0xA2, 0xB3, 0x74, 0xA9, 0x89, 0x74, 0xDC,
					0x76, 0x99, 0xC6, 0x94, 0x7F, 0xCA, 0x9B, 0xC3, 0x4B,
					0x09, 0x91, 0x0D, 0x1A, 0x84, 0x03, 0xFD, 0x24, 0xD3,
					0xFF, 0x4D, 0x4D, 0x30, 0x52, 0x44, 0x44, 0x20, 0x42,
					0x6F, 0x62,
				},

				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.advert.MarshalBinary()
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
			expected *Advert
			err      error
		}{
			{"Nil", nil, nil, errors.New("needed at least 100 bytes, got 0")},
			{"Empty", []byte{}, nil, errors.New("needed at least 100 bytes, got 0")},
			{"Short", []byte{0x56, 0x86}, nil, errors.New("needed at least 100 bytes, got 2")},

			{
				"Advert",
				[]byte{
					0x56, 0x86, 0x35, 0xA0, 0xBC, 0x6B, 0xC1, 0xED, 0x6A,
					0xBC, 0x7A, 0x57, 0x14, 0x41, 0x47, 0x4C, 0x1A, 0x41,
					0xD4, 0xE6, 0xB0, 0x38, 0x9F, 0xF0, 0x12, 0x60, 0xCA,
					0xF5, 0x2E, 0xE8, 0x3E, 0x21, 0x04, 0xBC, 0x32, 0x6B,
					0xCE, 0x05, 0x02, 0x91, 0xCE, 0xAB, 0xD0, 0x9B, 0xBF,
					0xD9, 0xC5, 0xB2, 0xC5, 0xEA, 0x8D, 0x5E, 0x70, 0x41,
					0xA9, 0x51, 0xC6, 0xBB, 0x65, 0x50, 0x55, 0xF2, 0x4E,
					0x51, 0xFB, 0xDD, 0x6A, 0xBA, 0x15, 0xD5, 0x51, 0x25,
					0x27, 0xAA, 0x5C, 0x94, 0x6B, 0x80, 0x6B, 0x03, 0x6D,
					0x17, 0x27, 0xA2, 0xB3, 0x74, 0xA9, 0x89, 0x74, 0xDC,
					0x76, 0x99, 0xC6, 0x94, 0x7F, 0xCA, 0x9B, 0xC3, 0x4B,
					0x09,
				},
				&Advert{
					PublicKey: MustParsePublicKey("568635a0bc6bc1ed6abc7a571441474c1a41d4e6b0389ff01260caf52ee83e21"),
					Timestamp: time.Date(2026, 12, 28, 19, 44, 4, 0, time.UTC),
					Signature: MustParseSignature("ce050291ceabd09bbfd9c5b2c5ea8d5e7041a951c6bb655055f24e51fbdd6aba15d5512527aa5c946b806b036d1727a2b374a98974dc7699c6947fca9bc34b09"),
				},
				nil,
			},

			{
				"Advert/AppData",
				[]byte{
					0x56, 0x86, 0x35, 0xA0, 0xBC, 0x6B, 0xC1, 0xED, 0x6A,
					0xBC, 0x7A, 0x57, 0x14, 0x41, 0x47, 0x4C, 0x1A, 0x41,
					0xD4, 0xE6, 0xB0, 0x38, 0x9F, 0xF0, 0x12, 0x60, 0xCA,
					0xF5, 0x2E, 0xE8, 0x3E, 0x21, 0x04, 0xBC, 0x32, 0x6B,
					0xCE, 0x05, 0x02, 0x91, 0xCE, 0xAB, 0xD0, 0x9B, 0xBF,
					0xD9, 0xC5, 0xB2, 0xC5, 0xEA, 0x8D, 0x5E, 0x70, 0x41,
					0xA9, 0x51, 0xC6, 0xBB, 0x65, 0x50, 0x55, 0xF2, 0x4E,
					0x51, 0xFB, 0xDD, 0x6A, 0xBA, 0x15, 0xD5, 0x51, 0x25,
					0x27, 0xAA, 0x5C, 0x94, 0x6B, 0x80, 0x6B, 0x03, 0x6D,
					0x17, 0x27, 0xA2, 0xB3, 0x74, 0xA9, 0x89, 0x74, 0xDC,
					0x76, 0x99, 0xC6, 0x94, 0x7F, 0xCA, 0x9B, 0xC3, 0x4B,
					0x09, 0x91, 0x0D, 0x1A, 0x84, 0x03, 0xFD, 0x24, 0xD3,
					0xFF, 0x4D, 0x4D, 0x30, 0x52, 0x44, 0x44, 0x20, 0x42,
					0x6F, 0x62,
				},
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
					Verified: true,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(Advert)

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

	t.Run("UnsignedBytes", func(t *testing.T) {
		tests := []struct {
			desc     string
			advert   *Advert
			expected []byte
			err      error
		}{
			{
				"Advert",
				&Advert{
					PublicKey: MustParsePublicKey("568635a0bc6bc1ed6abc7a571441474c1a41d4e6b0389ff01260caf52ee83e21"),
					Timestamp: time.Date(2026, 12, 28, 19, 44, 4, 0, time.UTC),
					Signature: MustParseSignature("ce050291ceabd09bbfd9c5b2c5ea8d5e7041a951c6bb655055f24e51fbdd6aba15d5512527aa5c946b806b036d1727a2b374a98974dc7699c6947fca9bc34b09"),
				},
				[]byte{
					0x56, 0x86, 0x35, 0xA0, 0xBC, 0x6B, 0xC1, 0xED, 0x6A,
					0xBC, 0x7A, 0x57, 0x14, 0x41, 0x47, 0x4C, 0x1A, 0x41,
					0xD4, 0xE6, 0xB0, 0x38, 0x9F, 0xF0, 0x12, 0x60, 0xCA,
					0xF5, 0x2E, 0xE8, 0x3E, 0x21, 0x04, 0xBC, 0x32, 0x6B,
				},
				nil,
			},

			{
				"Advert/AppData",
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
				[]byte{
					0x56, 0x86, 0x35, 0xA0, 0xBC, 0x6B, 0xC1, 0xED, 0x6A,
					0xBC, 0x7A, 0x57, 0x14, 0x41, 0x47, 0x4C, 0x1A, 0x41,
					0xD4, 0xE6, 0xB0, 0x38, 0x9F, 0xF0, 0x12, 0x60, 0xCA,
					0xF5, 0x2E, 0xE8, 0x3E, 0x21, 0x04, 0xBC, 0x32, 0x6B,
					0x91, 0x0D, 0x1A, 0x84, 0x03, 0xFD, 0x24, 0xD3, 0xFF,
					0x4D, 0x4D, 0x30, 0x52, 0x44, 0x44, 0x20, 0x42, 0x6F,
					0x62,
				},

				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.advert.UnsignedBytes()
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

func TestAck(t *testing.T) {
	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			ack      *Ack
			expected []byte
			err      error
		}{
			{
				"Ack",
				&Ack{
					Checksum: 4218003904,
				},
				[]byte{
					0xc0, 0xa1, 0x69, 0xfb,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.ack.MarshalBinary()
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
			expected *Ack
			err      error
		}{
			{"Nil", nil, nil, errors.New("needed 4 bytes, got 0")},
			{"Empty", []byte{}, nil, errors.New("needed 4 bytes, got 0")},
			{"Short", []byte{0x56, 0x86}, nil, errors.New("needed 4 bytes, got 2")},

			{
				"Ack",
				[]byte{
					0xc0, 0xa1, 0x69, 0xfb,
				},
				&Ack{
					Checksum: 4218003904,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(Ack)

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

func TestAnonRequest(t *testing.T) {
	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			request  *AnonRequest
			expected []byte
			err      error
		}{
			{
				"AnonRequest",
				&AnonRequest{
					Dst:       0x52,
					PublicKey: MustParsePublicKey("c76b690d16d9a8a0ca4b75953065a7fb8d8e4890fb4cb93be81120dbc467b51b"),
					MAC:       [2]byte{0x1B, 0x0D},
					Data: []byte{
						0x02, 0x20, 0xD6, 0x0F, 0xDF, 0xB4, 0x7A, 0x50, 0xC9,
						0xA7, 0x2A, 0xF5, 0xE1, 0x1E, 0x74, 0x33,
					},
				},
				[]byte{
					0x52, 0xC7, 0x6B, 0x69, 0x0D, 0x16, 0xD9, 0xA8, 0xA0, 0xCA,
					0x4B, 0x75, 0x95, 0x30, 0x65, 0xA7, 0xFB, 0x8D, 0x8E, 0x48,
					0x90, 0xFB, 0x4C, 0xB9, 0x3B, 0xE8, 0x11, 0x20, 0xDB, 0xC4,
					0x67, 0xB5, 0x1B, 0x1B, 0x0D, 0x02, 0x20, 0xD6, 0x0F, 0xDF,
					0xB4, 0x7A, 0x50, 0xC9, 0xA7, 0x2A, 0xF5, 0xE1, 0x1E, 0x74,
					0x33,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.request.MarshalBinary()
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
			expected *AnonRequest
			err      error
		}{
			{"Nil", nil, nil, errors.New("needed at least 35 bytes, got 0")},
			{"Empty", []byte{}, nil, errors.New("needed at least 35 bytes, got 0")},
			{"Short", []byte{0x56, 0x86}, nil, errors.New("needed at least 35 bytes, got 2")},

			{
				"Request",
				[]byte{
					0x52, 0xC7, 0x6B, 0x69, 0x0D, 0x16, 0xD9, 0xA8, 0xA0, 0xCA,
					0x4B, 0x75, 0x95, 0x30, 0x65, 0xA7, 0xFB, 0x8D, 0x8E, 0x48,
					0x90, 0xFB, 0x4C, 0xB9, 0x3B, 0xE8, 0x11, 0x20, 0xDB, 0xC4,
					0x67, 0xB5, 0x1B, 0x1B, 0x0D, 0x02, 0x20, 0xD6, 0x0F, 0xDF,
					0xB4, 0x7A, 0x50, 0xC9, 0xA7, 0x2A, 0xF5, 0xE1, 0x1E, 0x74,
					0x33,
				},
				&AnonRequest{
					Dst:       0x52,
					PublicKey: MustParsePublicKey("c76b690d16d9a8a0ca4b75953065a7fb8d8e4890fb4cb93be81120dbc467b51b"),
					MAC:       [2]byte{0x1B, 0x0D},
					Data: []byte{
						0x02, 0x20, 0xD6, 0x0F, 0xDF, 0xB4, 0x7A, 0x50, 0xC9,
						0xA7, 0x2A, 0xF5, 0xE1, 0x1E, 0x74, 0x33,
					},
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(AnonRequest)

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

func TestControl(t *testing.T) {
	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			control  *Control
			expected []byte
			err      error
		}{
			{
				"DiscoverResponse",
				&Control{
					Data: &DiscoverResponse{
						Type:      NodeRepeater,
						SNR:       -8.5,
						Tag:       1052472260,
						PublicKey: MustParsePublicKey("ce2ddec0963aeed33dbfcfbffba6202edcac790739de68ef37edc058dc037896"),
					},
				},
				[]byte{
					0x92, 0xDE, 0xC4, 0x73, 0xBB, 0x3E, 0xCE, 0x2D, 0xDE, 0xC0,
					0x96, 0x3A, 0xEE, 0xD3, 0x3D, 0xBF, 0xCF, 0xBF, 0xFB, 0xA6,
					0x20, 0x2E, 0xDC, 0xAC, 0x79, 0x07, 0x39, 0xDE, 0x68, 0xEF,
					0x37, 0xED, 0xC0, 0x58, 0xDC, 0x03, 0x78, 0x96,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.control.MarshalBinary()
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
			expected *Control
			err      error
		}{
			{"Nil", nil, nil, errors.New("needed at least 1 byte, got 0")},
			{"Empty", []byte{}, nil, errors.New("needed at least 1 byte, got 0")},

			{
				"DiscoverResponse",
				[]byte{
					0x92, 0xDE, 0xC4, 0x73, 0xBB, 0x3E, 0xCE, 0x2D, 0xDE, 0xC0,
					0x96, 0x3A, 0xEE, 0xD3, 0x3D, 0xBF, 0xCF, 0xBF, 0xFB, 0xA6,
					0x20, 0x2E, 0xDC, 0xAC, 0x79, 0x07, 0x39, 0xDE, 0x68, 0xEF,
					0x37, 0xED, 0xC0, 0x58, 0xDC, 0x03, 0x78, 0x96,
				},
				&Control{
					Data: &DiscoverResponse{
						Type:      NodeRepeater,
						SNR:       -8.5,
						Tag:       1052472260,
						PublicKey: MustParsePublicKey("ce2ddec0963aeed33dbfcfbffba6202edcac790739de68ef37edc058dc037896"),
					},
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(Control)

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

func TestDiscoverResponse(t *testing.T) {
	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			response *DiscoverResponse
			expected []byte
			err      error
		}{
			{
				"Control",
				&DiscoverResponse{
					Type:      NodeRepeater,
					SNR:       -8.5,
					Tag:       1052472260,
					PublicKey: MustParsePublicKey("ce2ddec0963aeed33dbfcfbffba6202edcac790739de68ef37edc058dc037896"),
				},
				[]byte{
					0x92, 0xDE, 0xC4, 0x73, 0xBB, 0x3E, 0xCE, 0x2D, 0xDE, 0xC0,
					0x96, 0x3A, 0xEE, 0xD3, 0x3D, 0xBF, 0xCF, 0xBF, 0xFB, 0xA6,
					0x20, 0x2E, 0xDC, 0xAC, 0x79, 0x07, 0x39, 0xDE, 0x68, 0xEF,
					0x37, 0xED, 0xC0, 0x58, 0xDC, 0x03, 0x78, 0x96,
				},
				nil,
			},

			{
				"Control/Prefix",
				&DiscoverResponse{
					Type:      NodeRepeater,
					SNR:       -8.5,
					Tag:       1052472260,
					Prefix:    true,
					PublicKey: MustParsePublicKey("ce2ddec0963aeed3000000000000000000000000000000000000000000000000"),
				},
				[]byte{
					0x92, 0xDE, 0xC4, 0x73, 0xBB, 0x3E, 0xCE, 0x2D, 0xDE, 0xC0,
					0x96, 0x3A, 0xEE, 0xD3,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.response.MarshalBinary()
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
			expected *DiscoverResponse
			err      error
		}{
			{"Nil", nil, nil, errors.New("needed at least 14 bytes, got 0")},
			{"Empty", []byte{}, nil, errors.New("needed at least 14 bytes, got 0")},
			{"Short", []byte{0x2E, 0x00}, nil, errors.New("needed at least 14 bytes, got 2")},

			{
				"Data",
				[]byte{
					0x92, 0xDE, 0xC4, 0x73, 0xBB, 0x3E, 0xCE, 0x2D, 0xDE, 0xC0,
					0x96, 0x3A, 0xEE, 0xD3, 0x3D, 0xBF, 0xCF, 0xBF, 0xFB, 0xA6,
					0x20, 0x2E, 0xDC, 0xAC, 0x79, 0x07, 0x39, 0xDE, 0x68, 0xEF,
					0x37, 0xED, 0xC0, 0x58, 0xDC, 0x03, 0x78, 0x96,
				},
				&DiscoverResponse{
					Type:      NodeRepeater,
					SNR:       -8.5,
					Tag:       1052472260,
					PublicKey: MustParsePublicKey("ce2ddec0963aeed33dbfcfbffba6202edcac790739de68ef37edc058dc037896"),
				},
				nil,
			},

			{
				"Data/Prefix",
				[]byte{
					0x92, 0xDE, 0xC4, 0x73, 0xBB, 0x3E, 0xCE, 0x2D, 0xDE, 0xC0,
					0x96, 0x3A, 0xEE, 0xD3,
				},
				&DiscoverResponse{
					Type:      NodeRepeater,
					SNR:       -8.5,
					Tag:       1052472260,
					Prefix:    true,
					PublicKey: MustParsePublicKey("ce2ddec0963aeed3000000000000000000000000000000000000000000000000"),
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(DiscoverResponse)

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

func TestDiscoverRequest(t *testing.T) {
	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			request  *DiscoverRequest
			expected []byte
			err      error
		}{
			{
				"Data",
				&DiscoverRequest{
					TypeFilter: AdvertRepeater | AdvertRoom,
					Tag:        2169216887,
				},
				[]byte{
					0x80, 0x06, 0x77, 0x9F, 0x4B, 0x81,
				},
				nil,
			},
			{
				"Data/Since",
				&DiscoverRequest{
					TypeFilter: AdvertRepeater | AdvertRoom,
					Tag:        2169216887,
					Since:      new(time.Date(2026, 12, 29, 13, 55, 35, 0, time.UTC)),
				},
				[]byte{
					0x80, 0x06, 0x77, 0x9F, 0x4B, 0x81, 0xD7, 0xBB, 0x33, 0x6B,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.request.MarshalBinary()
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
			expected *DiscoverRequest
			err      error
		}{
			{"Nil", nil, nil, errors.New("needed at least 6 bytes, got 0")},
			{"Empty", []byte{}, nil, errors.New("needed at least 6 bytes, got 0")},
			{"Short", []byte{0x2E, 0x00}, nil, errors.New("needed at least 6 bytes, got 2")},

			{
				"Data",
				[]byte{
					0x80, 0x06, 0x77, 0x9F, 0x4B, 0x81,
				},
				&DiscoverRequest{
					TypeFilter: AdvertRepeater | AdvertRoom,
					Tag:        2169216887,
				},
				nil,
			},
			{
				"Data/Since",
				[]byte{
					0x80, 0x06, 0x77, 0x9F, 0x4B, 0x81, 0xD7, 0xBB, 0x33, 0x6B,
				},
				&DiscoverRequest{
					TypeFilter: AdvertRepeater | AdvertRoom,
					Tag:        2169216887,
					Since:      new(time.Date(2026, 12, 29, 13, 55, 35, 0, time.UTC)),
				},
				nil,
			},

			{
				"Data/Since/Zero",
				[]byte{
					0x80, 0x06, 0x77, 0x9F, 0x4B, 0x81, 0x00, 0x00, 0x00, 0x00,
				},
				&DiscoverRequest{
					TypeFilter: AdvertRepeater | AdvertRoom,
					Tag:        2169216887,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(DiscoverRequest)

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

func TestEncrypted(t *testing.T) {
	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc      string
			encrypted *Encrypted
			expected  []byte
			err       error
		}{
			{
				"Message",
				&Encrypted{
					Dst: 0x1E,
					Src: 0x9A,
					MAC: [2]byte{0xA5, 0xCB},
					Data: []byte{
						0xBD, 0x53, 0xCB, 0xAC, 0xDA, 0x66, 0xF1, 0xAA, 0x55,
						0xD7, 0x50, 0x0B, 0x91, 0xA4, 0x91, 0x66, 0xDA, 0xFE,
						0x75, 0x58, 0x0F, 0xCD, 0xB2, 0x44, 0x64, 0x67, 0xCD,
						0x3E, 0x9A, 0x9C, 0x7F, 0x4E,
					},
				},
				[]byte{
					0x1E, 0x9A, 0xA5, 0xCB, 0xBD, 0x53, 0xCB, 0xAC, 0xDA, 0x66,
					0xF1, 0xAA, 0x55, 0xD7, 0x50, 0x0B, 0x91, 0xA4, 0x91, 0x66,
					0xDA, 0xFE, 0x75, 0x58, 0x0F, 0xCD, 0xB2, 0x44, 0x64, 0x67,
					0xCD, 0x3E, 0x9A, 0x9C, 0x7F, 0x4E,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.encrypted.MarshalBinary()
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
			expected *Encrypted
			err      error
		}{
			{"Nil", nil, nil, errors.New("needed at least 4 bytes, got 0")},
			{"Empty", []byte{}, nil, errors.New("needed at least 4 bytes, got 0")},
			{"Short", []byte{0x56, 0x86}, nil, errors.New("needed at least 4 bytes, got 2")},

			{
				"Message",
				[]byte{
					0x1E, 0x9A, 0xA5, 0xCB, 0xBD, 0x53, 0xCB, 0xAC, 0xDA, 0x66,
					0xF1, 0xAA, 0x55, 0xD7, 0x50, 0x0B, 0x91, 0xA4, 0x91, 0x66,
					0xDA, 0xFE, 0x75, 0x58, 0x0F, 0xCD, 0xB2, 0x44, 0x64, 0x67,
					0xCD, 0x3E, 0x9A, 0x9C, 0x7F, 0x4E,
				},
				&Encrypted{
					Dst: 0x1E,
					Src: 0x9A,
					MAC: [2]byte{0xA5, 0xCB},
					Data: []byte{
						0xBD, 0x53, 0xCB, 0xAC, 0xDA, 0x66, 0xF1, 0xAA, 0x55,
						0xD7, 0x50, 0x0B, 0x91, 0xA4, 0x91, 0x66, 0xDA, 0xFE,
						0x75, 0x58, 0x0F, 0xCD, 0xB2, 0x44, 0x64, 0x67, 0xCD,
						0x3E, 0x9A, 0x9C, 0x7F, 0x4E,
					},
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(Encrypted)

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

func TestGroupData(t *testing.T) {
	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			data     *GroupData
			expected []byte
			err      error
		}{
			{
				"Data",
				&GroupData{
					Channel: 0xB7,
					MAC:     [2]byte{0x28, 0xCE},
					Data: []byte{
						0x77, 0xB2, 0xFB, 0xE7, 0x5A, 0x70, 0xCC, 0xDE, 0xE0,
						0xD7, 0x43, 0xC9, 0x38, 0x46, 0x2C, 0xFF,
					},
				},
				[]byte{
					0xB7, 0x28, 0xCE, 0x77, 0xB2, 0xFB, 0xE7, 0x5A, 0x70, 0xCC,
					0xDE, 0xE0, 0xD7, 0x43, 0xC9, 0x38, 0x46, 0x2C, 0xFF,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.data.MarshalBinary()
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
			expected *GroupData
			err      error
		}{
			{"Nil", nil, nil, errors.New("needed at least 3 bytes, got 0")},
			{"Empty", []byte{}, nil, errors.New("needed at least 3 bytes, got 0")},
			{"Short", []byte{0x56, 0x86}, nil, errors.New("needed at least 3 bytes, got 2")},

			{
				"Data",
				[]byte{
					0xB7, 0x28, 0xCE, 0x77, 0xB2, 0xFB, 0xE7, 0x5A, 0x70, 0xCC,
					0xDE, 0xE0, 0xD7, 0x43, 0xC9, 0x38, 0x46, 0x2C, 0xFF,
				},
				&GroupData{
					Channel: 0xB7,
					MAC:     [2]byte{0x28, 0xCE},
					Data: []byte{
						0x77, 0xB2, 0xFB, 0xE7, 0x5A, 0x70, 0xCC, 0xDE, 0xE0,
						0xD7, 0x43, 0xC9, 0x38, 0x46, 0x2C, 0xFF,
					},
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(GroupData)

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

func TestGroupMessage(t *testing.T) {
	t.Run("MarshalBinary", func(t *testing.T) {
		tests := []struct {
			desc     string
			message  *GroupMessage
			expected []byte
			err      error
		}{
			{
				"Message",
				&GroupMessage{
					Channel: 0xA2,
					MAC:     [2]byte{0xC9, 0x3A},
					Data: []byte{
						0xC7, 0xAF, 0x0B, 0xA3, 0x6A, 0x5A, 0x46, 0x25, 0xB7,
						0xF9, 0x3B, 0x8A, 0xC1, 0xFD, 0x56, 0xAF, 0xAC, 0xFC,
						0xC7, 0x84, 0xA8, 0xDC, 0xB0, 0xF8, 0xD2, 0x65, 0xB0,
						0xF5, 0x63, 0x36, 0xAB, 0xB6, 0xEF, 0x95, 0xBE, 0x23,
						0x58, 0x73, 0x59, 0x6D, 0x58, 0x37, 0x0F, 0xB6, 0x94,
						0x41, 0xEC, 0x86, 0x81, 0xBC, 0xD8, 0x8A, 0x8C, 0xBC,
						0x08, 0xEA, 0xC2, 0xA7, 0xA3, 0x20, 0xE0, 0x2E, 0xB9,
						0x1A, 0x78, 0xF7, 0x0D, 0xB8, 0x97, 0x24, 0x92, 0x83,
						0x84, 0xE0, 0x58, 0x77, 0x5B, 0x7B, 0x7F, 0x81, 0xD5,
						0x96, 0x93, 0xF6, 0x67, 0x19, 0x2C, 0xBC, 0x7B, 0x10,
						0x74, 0x43, 0x71, 0x28, 0xBC, 0x0E,
					},
				},
				[]byte{
					0xA2, 0xC9, 0x3A, 0xC7, 0xAF, 0x0B, 0xA3, 0x6A, 0x5A, 0x46,
					0x25, 0xB7, 0xF9, 0x3B, 0x8A, 0xC1, 0xFD, 0x56, 0xAF, 0xAC,
					0xFC, 0xC7, 0x84, 0xA8, 0xDC, 0xB0, 0xF8, 0xD2, 0x65, 0xB0,
					0xF5, 0x63, 0x36, 0xAB, 0xB6, 0xEF, 0x95, 0xBE, 0x23, 0x58,
					0x73, 0x59, 0x6D, 0x58, 0x37, 0x0F, 0xB6, 0x94, 0x41, 0xEC,
					0x86, 0x81, 0xBC, 0xD8, 0x8A, 0x8C, 0xBC, 0x08, 0xEA, 0xC2,
					0xA7, 0xA3, 0x20, 0xE0, 0x2E, 0xB9, 0x1A, 0x78, 0xF7, 0x0D,
					0xB8, 0x97, 0x24, 0x92, 0x83, 0x84, 0xE0, 0x58, 0x77, 0x5B,
					0x7B, 0x7F, 0x81, 0xD5, 0x96, 0x93, 0xF6, 0x67, 0x19, 0x2C,
					0xBC, 0x7B, 0x10, 0x74, 0x43, 0x71, 0x28, 0xBC, 0x0E,
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target, err := test.message.MarshalBinary()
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
			expected *GroupMessage
			err      error
		}{
			{"Nil", nil, nil, errors.New("needed at least 3 bytes, got 0")},
			{"Empty", []byte{}, nil, errors.New("needed at least 3 bytes, got 0")},
			{"Short", []byte{0x56, 0x86}, nil, errors.New("needed at least 3 bytes, got 2")},

			{
				"Message",
				[]byte{
					0xA2, 0xC9, 0x3A, 0xC7, 0xAF, 0x0B, 0xA3, 0x6A, 0x5A, 0x46,
					0x25, 0xB7, 0xF9, 0x3B, 0x8A, 0xC1, 0xFD, 0x56, 0xAF, 0xAC,
					0xFC, 0xC7, 0x84, 0xA8, 0xDC, 0xB0, 0xF8, 0xD2, 0x65, 0xB0,
					0xF5, 0x63, 0x36, 0xAB, 0xB6, 0xEF, 0x95, 0xBE, 0x23, 0x58,
					0x73, 0x59, 0x6D, 0x58, 0x37, 0x0F, 0xB6, 0x94, 0x41, 0xEC,
					0x86, 0x81, 0xBC, 0xD8, 0x8A, 0x8C, 0xBC, 0x08, 0xEA, 0xC2,
					0xA7, 0xA3, 0x20, 0xE0, 0x2E, 0xB9, 0x1A, 0x78, 0xF7, 0x0D,
					0xB8, 0x97, 0x24, 0x92, 0x83, 0x84, 0xE0, 0x58, 0x77, 0x5B,
					0x7B, 0x7F, 0x81, 0xD5, 0x96, 0x93, 0xF6, 0x67, 0x19, 0x2C,
					0xBC, 0x7B, 0x10, 0x74, 0x43, 0x71, 0x28, 0xBC, 0x0E,
				},
				&GroupMessage{
					Channel: 0xA2,
					MAC:     [2]byte{0xC9, 0x3A},
					Data: []byte{
						0xC7, 0xAF, 0x0B, 0xA3, 0x6A, 0x5A, 0x46, 0x25, 0xB7,
						0xF9, 0x3B, 0x8A, 0xC1, 0xFD, 0x56, 0xAF, 0xAC, 0xFC,
						0xC7, 0x84, 0xA8, 0xDC, 0xB0, 0xF8, 0xD2, 0x65, 0xB0,
						0xF5, 0x63, 0x36, 0xAB, 0xB6, 0xEF, 0x95, 0xBE, 0x23,
						0x58, 0x73, 0x59, 0x6D, 0x58, 0x37, 0x0F, 0xB6, 0x94,
						0x41, 0xEC, 0x86, 0x81, 0xBC, 0xD8, 0x8A, 0x8C, 0xBC,
						0x08, 0xEA, 0xC2, 0xA7, 0xA3, 0x20, 0xE0, 0x2E, 0xB9,
						0x1A, 0x78, 0xF7, 0x0D, 0xB8, 0x97, 0x24, 0x92, 0x83,
						0x84, 0xE0, 0x58, 0x77, 0x5B, 0x7B, 0x7F, 0x81, 0xD5,
						0x96, 0x93, 0xF6, 0x67, 0x19, 0x2C, 0xBC, 0x7B, 0x10,
						0x74, 0x43, 0x71, 0x28, 0xBC, 0x0E,
					},
				},
				nil,
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := new(GroupMessage)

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
