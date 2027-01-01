// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"bytes"
	"encoding/binary"
	"encoding/json/v2"
	"fmt"
	"slices"
	"time"

	apiv1 "go.jamescun.com/meshcore/api/v1"
)

// Advert is a [Payload] containing an advertisement for a node.
//
// References:
//   - https://docs.meshcore.io/payloads/#node-advertisement
type Advert struct {
	// PublicKey is the Ed25519 public key that identifies the node.
	PublicKey PublicKey

	// Timestamp is the time of the advertisement relative to the node's clock.
	Timestamp time.Time

	// Signature is the Ed25519 signature of the public key, timestamp and app
	// data.
	Signature Signature

	// AppData contains optional information about the node.
	AppData AppData

	// Verified is true if the if [Advert.Signature] can be verified using
	// [Advert.PublicKey].
	//
	// Note: only set during unmarshaling, ignored during marshaling.
	Verified bool
}

// AppendBinary appends the advert to bytes.
//
// Note: this will always include [AppData], even if empty.
func (a *Advert) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, a.PublicKey[:]...)
	b = binary.LittleEndian.AppendUint32(b, uint32(a.Timestamp.Unix())) //nolint
	b = append(b, a.Signature[:]...)

	if a.AppData.Type != 0 {
		var err error
		b, err = a.AppData.AppendBinary(b)
		if err != nil {
			return nil, fmt.Errorf("appdata: %w", err)
		}
	}

	return b, nil
}

// Encrypted returns false.
func (a *Advert) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the payload.
func (a *Advert) Length() int {
	length := 100
	if a.AppData.Type != 0 {
		length += a.AppData.Length()
	}

	return length
}

// MarshalBinary marshals the advert to bytes.
//
// Note: this will always include [AppData], even if empty.
func (a *Advert) MarshalBinary() ([]byte, error) {
	return a.AppendBinary(make([]byte, 0, a.Length()))
}

// MarshalJSON serializes the advert to an [apiv1.Advert] structure for storage
// or transmission over the network.
func (a *Advert) MarshalJSON() ([]byte, error) {
	return json.Marshal(a.ToAPI())
}

// PayloadType returns the [PayloadType] for this payload.
func (a *Advert) PayloadType() PayloadType {
	return PayloadAdvert
}

// ToAPI converts the advert to an [apiv1.Advert] for serialization to storage
// or transmission over the network.
func (a *Advert) ToAPI() *apiv1.Advert {
	res := &apiv1.Advert{
		PublicKey: a.PublicKey.String(),
		Timestamp: a.Timestamp,
		Signature: a.Signature.String(),
		Verified:  a.Verified,
	}

	if a.AppData.Type != 0 {
		res.Type = a.AppData.Type.String()
		res.Latitude = a.AppData.Latitude
		res.Longitude = a.AppData.Longitude
		res.Name = a.AppData.Name
	}

	return res
}

// UnmarshalBinary unmarshals the advertisement from a node.
//
// It must be given at least 100 bytes.
func (a *Advert) UnmarshalBinary(raw []byte) error {
	if len(raw) < 100 {
		return fmt.Errorf("needed at least 100 bytes, got %d", len(raw))
	}

	copy(a.PublicKey[:], raw)

	a.Timestamp = time.Unix(int64(binary.LittleEndian.Uint32(raw[32:])), 0)

	copy(a.Signature[:], raw[36:])

	if len(raw) > 100 {
		err := a.AppData.UnmarshalBinary(raw[100:])
		if err != nil {
			return fmt.Errorf("appdata: %w", err)
		}
	}

	// trim the signature from the raw payload, and use the existing payload to
	// verify the signature.
	copy(raw[36:], raw[100:])
	raw = raw[:len(raw)-64]

	a.Verified = a.PublicKey.verify(raw, a.Signature)

	return nil
}

// UnsignedBytes returns the contents of the [Advert] relevant to signing for
// generating the [Signature] or verifying [Advert.Signature].
func (a *Advert) UnsignedBytes() ([]byte, error) {
	unsigned := make([]byte, 0, a.Length()-64)

	unsigned = append(unsigned, a.PublicKey[:]...)
	unsigned = binary.LittleEndian.AppendUint32(unsigned, uint32(a.Timestamp.Unix())) //nolint

	if a.AppData.Type != 0 {
		var err error
		unsigned, err = a.AppData.AppendBinary(unsigned)
		if err != nil {
			return nil, fmt.Errorf("appdata: %w", err)
		}
	}

	return unsigned, nil
}

// AppData is contained within an [Advert] containing optional information
// about a node.
//
// References:
//   - https://docs.meshcore.io/payloads/#node-advertisement
type AppData struct {
	// Type is the type of node that send the advertisement.
	Type NodeType

	// Latitude is the geographic latitude of the node, zero if not set.
	Latitude float64

	// Longitude is the geographic longitude of the node, zero if not set.
	Longitude float64

	// Name is the user-defined name of the node, empty if not set.
	Name string
}

// AppendBinary appends the app data to bytes.
func (ad *AppData) AppendBinary(b []byte) ([]byte, error) {
	// offset to find flags byte.
	offset := len(b)

	// append node type, will be updated with flags as marshaled.
	b = append(b, uint8(ad.Type)&0x0F)

	if ad.Latitude != 0 || ad.Longitude != 0 {
		b[offset] |= 0x10

		b = binary.LittleEndian.AppendUint32(b, uint32(int32(ad.Latitude*1000000)))  //nolint
		b = binary.LittleEndian.AppendUint32(b, uint32(int32(ad.Longitude*1000000))) //nolint
	}

	if ad.Name != "" {
		b[offset] |= 0x80

		b = append(b, ad.Name...)
	}

	return b, nil
}

// Length returns the marshaled length of the app data.
func (ad *AppData) Length() int {
	length := 1 + len(ad.Name)

	if ad.Latitude != 0 || ad.Longitude != 0 {
		length += 8
	}

	return length
}

// MarshalBinary marshals the app data to bytes.
func (ad *AppData) MarshalBinary() ([]byte, error) {
	return ad.AppendBinary(make([]byte, 0, ad.Length()))
}

// UnmarshalBinary unmarshals the nodes app data from bytes.
//
// It must be given at least 1 byte.
func (ad *AppData) UnmarshalBinary(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("needed at least 1 byte, got 0")
	}

	flags := raw[0]
	raw = raw[1:]

	ad.Type = NodeType(flags & 0x0F)

	if flags&0x10 != 0 {
		// has latitude and longitude.
		if len(raw) < 8 {
			return fmt.Errorf("location needed 8 bytes, got %d", len(raw))
		}

		lat := int32(binary.LittleEndian.Uint32(raw))     //nolint
		lon := int32(binary.LittleEndian.Uint32(raw[4:])) //nolint

		ad.Latitude = float64(lat) / 1000000
		ad.Longitude = float64(lon) / 1000000

		raw = raw[8:]
	}

	if flags&0x80 != 0 {
		// has node name, rest of app data.
		ad.Name = string(bytes.TrimSpace(raw))
	}

	return nil
}

// Adverts is a sorted collection of [Advert] that have been observed by a node
// for lookup by (partial) public key.
//
// It is not safe for concurrent use.
type Adverts []*Advert

// Add appends an [Advert] to [Adverts], or replaces an existing entry if it
// already exists.
//
// This method will disregard adverts whose signature could not be verified,
// and adverts whose timestamp is after the existing value.
func (as *Adverts) Add(advert *Advert) {
	if advert == nil || !advert.Verified {
		return
	}

	// check if a previous advert exists with the same public key, replace.
	for i, a := range *as {
		if a.PublicKey == advert.PublicKey {
			if a.Signature == advert.Signature {
				// signature equal to previous advert, repeat.
				return
			} else if advert.Timestamp.Before(a.Timestamp) {
				// received an older advert than one already received.
				return
			}

			(*as)[i] = advert
			return
		}
	}

	// no previous advert, append.
	*as = append(*as, advert)

	// sort by public key.
	slices.SortFunc(*as, func(a, b *Advert) int {
		return bytes.Compare(a.PublicKey[:], b.PublicKey[:])
	})
}

// GetByHop returns all the [Advert] in [Adverts] whose [PublicKey] is a
// partial for a [Hop] hash, if any.
func (as Adverts) GetByHop(hop Hop) (adverts Adverts) {
	for _, a := range as {
		if bytes.Equal(a.PublicKey[:hop.len], hop.hash[:hop.len]) {
			adverts = append(adverts, a)
		}
	}

	return
}

// GetByPublicKey returns the first [Advert] in [Adverts] identified by the
// given [PublicKey], or nil if not found.
func (as Adverts) GetByPublicKey(pub PublicKey) *Advert {
	for _, a := range as {
		if a.PublicKey == pub {
			return a
		}
	}

	return nil
}

// DeleteBefore removes all [Advert] from [Adverts] whose timestamp is before
// the given timestamp.
func (as *Adverts) DeleteBefore(before time.Time) {
	for i, a := range *as {
		if a.Timestamp.Before(before) {
			*as = slices.Delete(*as, i, i+1)
		}
	}
}
