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
)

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
				if expectError(t, test.err, err) {
					expect(t, test.expected, target)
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
				if expectError(t, test.err, err) {
					expect(t, test.expected, target)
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
				if expectError(t, test.err, err) {
					expect(t, test.expected, target)
				}
			})
		}
	})
}

func TestAdverts(t *testing.T) {
	t.Run("Add", func(t *testing.T) {
		tests := []struct {
			desc     string
			adverts  Adverts
			advert   *Advert
			expected Adverts
		}{
			{"Nil", Adverts{}, nil, Adverts{}},
			{"Unverified", Adverts{}, &Advert{}, Adverts{}},
			{
				"Added",
				Adverts{},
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
				Adverts{
					{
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
				},
			},
			{
				"Repeat",
				Adverts{
					{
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
				Adverts{
					{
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
				},
			},
			{
				"Older",
				Adverts{
					{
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
				},
				&Advert{
					PublicKey: MustParsePublicKey("568635a0bc6bc1ed6abc7a571441474c1a41d4e6b0389ff01260caf52ee83e21"),
					Timestamp: time.Date(2000, 1, 1, 1, 1, 1, 0, time.UTC),
					Signature: MustParseSignature("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
					AppData: AppData{
						Type:      NodeChat,
						Latitude:  58.989069,
						Longitude: -2.939651,
						Name:      "MM0RDD Bob",
					},
					Verified: true,
				},
				Adverts{
					{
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
				},
			},
			{
				"Newer",
				Adverts{
					{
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
				},
				&Advert{
					PublicKey: MustParsePublicKey("568635a0bc6bc1ed6abc7a571441474c1a41d4e6b0389ff01260caf52ee83e21"),
					Timestamp: time.Date(2027, 1, 1, 1, 1, 1, 0, time.UTC),
					Signature: MustParseSignature("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
					AppData: AppData{
						Type:      NodeChat,
						Latitude:  58.989069,
						Longitude: -2.939651,
						Name:      "MM0RDD Bob",
					},
					Verified: true,
				},
				Adverts{
					{
						PublicKey: MustParsePublicKey("568635a0bc6bc1ed6abc7a571441474c1a41d4e6b0389ff01260caf52ee83e21"),
						Timestamp: time.Date(2027, 1, 1, 1, 1, 1, 0, time.UTC),
						Signature: MustParseSignature("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
						AppData: AppData{
							Type:      NodeChat,
							Latitude:  58.989069,
							Longitude: -2.939651,
							Name:      "MM0RDD Bob",
						},
						Verified: true,
					},
				},
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := slices.Clone(test.adverts)

				target.Add(test.advert)

				expect(t, test.expected, target)
			})
		}
	})

	t.Run("DeleteBefore", func(t *testing.T) {
		tests := []struct {
			desc     string
			adverts  Adverts
			before   time.Time
			expected Adverts
		}{
			{"Nil", nil, time.Now(), nil},
			{"Empty", Adverts{}, time.Now(), Adverts{}},

			{
				"None",
				Adverts{
					{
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
				},
				time.Date(2026, 12, 27, 1, 1, 1, 0, time.UTC),
				Adverts{
					{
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
				},
			},

			{
				"All",
				Adverts{
					{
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
				},
				time.Date(2027, 1, 1, 1, 1, 1, 0, time.UTC),
				Adverts{},
			},
		}

		for _, test := range tests {
			t.Run(test.desc, func(t *testing.T) {
				target := slices.Clone(test.adverts)

				target.DeleteBefore(test.before)

				expect(t, test.expected, target)
			})
		}
	})
}
