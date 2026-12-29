// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"encoding"
	"encoding/binary"
	"fmt"
	"time"
)

// Payload is implemented by the known payloads contained within a [Packet].
type Payload interface {
	encoding.BinaryAppender
	encoding.BinaryMarshaler
	encoding.BinaryUnmarshaler

	// Length returns the marshaled length of the payload.
	Length() int

	// PayloadType returns the [PayloadType] for the payload.
	PayloadType() PayloadType
}

// UnmarshalPayload unmarshals a [Payload] from raw bytes, configured by the
// given [PayloadType] contained within the outer [Packet].
func UnmarshalPayload(pt PayloadType, raw []byte) (Payload, error) {
	var payload Payload

	switch pt {
	case PayloadAdvert:
		payload = new(Advert)
	case PayloadAck:
		payload = new(Ack)

	default:
		payload = &RawPayload{Type: pt}
	}

	err := payload.UnmarshalBinary(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pt, err)
	}

	return payload, nil
}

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
	Signature [64]byte

	// AppData contains optional information about the node.
	AppData AppData
}

// AppendBinary appends the advert to bytes.
//
// Note: this will always include [AppData], even if empty.
func (a *Advert) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, a.PublicKey[:]...)
	b = binary.LittleEndian.AppendUint32(b, uint32(a.Timestamp.Unix())) //nolint
	b = append(b, a.Signature[:]...)

	var err error
	b, err = a.AppData.AppendBinary(b)
	if err != nil {
		return nil, fmt.Errorf("appdata: %w", err)
	}

	return b, nil
}

// Length returns the marshaled length of the payload.
func (a *Advert) Length() int {
	return 100 + a.AppData.Length()
}

// MarshalBinary marshals the advert to bytes.
//
// Note: this will always include [AppData], even if empty.
func (a *Advert) MarshalBinary() ([]byte, error) {
	return a.AppendBinary(make([]byte, 0, a.Length()))
}

// PayloadType returns the [PayloadType] for this payload.
func (a *Advert) PayloadType() PayloadType {
	return PayloadAdvert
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

	return nil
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
		ad.Name = string(raw)
	}

	return nil
}

// Ack is a [Payload] sent to acknowledge the receipt of a message.
//
// References:
//   - https://docs.meshcore.io/payloads/#acknowledgement
type Ack struct {
	// Checksum is a CRC calculation of the message timestamp, text and sender
	// public key.
	Checksum uint32
}

// AppendBinary appends the acknowledgement to bytes.
func (a *Ack) AppendBinary(b []byte) ([]byte, error) {
	b = binary.LittleEndian.AppendUint32(b, a.Checksum)
	return b, nil
}

// Length returns the marshaled length of the payload.
func (a *Ack) Length() int {
	return 4
}

// MarshalBinary marshals the acknowledgement to bytes.
func (a *Ack) MarshalBinary() ([]byte, error) {
	return a.AppendBinary(make([]byte, 0, 4))
}

// PayloadType returns the [PayloadType] for this payload.
func (a *Ack) PayloadType() PayloadType {
	return PayloadAck
}

// UnmarshalBinary unmarshals the acknowledgement from bytes.
//
// It must be given 4 bytes.
func (a *Ack) UnmarshalBinary(raw []byte) error {
	if len(raw) < 4 {
		return fmt.Errorf("needed 4 bytes, got %d", len(raw))
	}

	a.Checksum = binary.LittleEndian.Uint32(raw)
	return nil
}

// RawPayload is a [Payload] containing raw payload data or a payload type not
// implemented or understood by this package.
type RawPayload struct {
	// Type is the type of the raw payload.
	Type PayloadType

	// Data is the raw data of the payload.
	Data []byte
}

// AppendBinary appends the raw payload to bytes.
func (rp *RawPayload) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, rp.Data...)
	return b, nil
}

// Length returns the marshaled length of the payload.
func (rp *RawPayload) Length() int {
	return len(rp.Data)
}

// MarshalBinary returns the raw payload as bytes.
func (rp *RawPayload) MarshalBinary() ([]byte, error) {
	return rp.Data, nil
}

// PayloadType returns the raw payload type.
func (rp *RawPayload) PayloadType() PayloadType {
	return rp.Type
}

// UnmarshalBinary sets the raw payload data to bytes.
func (rp *RawPayload) UnmarshalBinary(b []byte) error {
	rp.Data = b
	return nil
}
