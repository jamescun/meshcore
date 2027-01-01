// Copyright 2026-2027 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"encoding/json/v2"
	"errors"
	"fmt"

	apiv1 "go.jamescun.com/meshcore/api/v1"
)

const (
	// MaxHops is the maximum number of hops a [Packet] can contain.
	MaxHops = 64

	// MaxPayload is the maximum size of a [Packet] payload, in bytes.
	MaxPayload = 184
)

var (
	// ErrInvalidHash is returned when marshaling a [Packet] that contains a
	// hash size other than 1, 2 or 3.
	ErrInvalidHash = errors.New("invalid hash size")

	// ErrTooManyHops is returned when marshaling a [Packet] that contains more
	// than 64 hops.
	ErrTooManyHops = errors.New("too many hops")

	// ErrInvalidHop is returned when marshaling a [Packet] that contains a
	// zero-value hop or a hop with a hash shorter than configured for the
	// packet.
	ErrInvalidHop = errors.New("invalid hop")

	// ErrNoPayload is returned when marshaling a [Packet] that does not have
	// a [Payload] configured.
	ErrNoPayload = errors.New("no payload")

	// ErrPayloadTooLong is returned when marshaling a [Packet] that contains a
	// payload larger than 184 bytes.
	ErrPayloadTooLong = errors.New("payload too long")
)

// Packet contains the raw MeshCore packet format exchanged between nodes,
// containing version, path and payload information, as well as the payload
// itself.
//
// References:
//   - https://docs.meshcore.io/packet_format/
type Packet struct {
	// Version is the version of the MeshCore protocol contained within the
	// packet.
	//
	// As of writing, only version 1 is defined.
	Version uint8

	// Route is the type of mesh routing required by the packet.
	Route RouteType

	// Scope is set on [RouteTransportFlood] and [RouteTransportDirect]
	// packets and calculated from the region scope. Other route types, this is
	// not set.
	Scope Scope

	// Hash is the size of the path hash, either 1, 2 or 3, in bytes.
	Hash uint8

	// Hops are the nodes this packet has traversed, up to 64.
	Hops Hops

	// Payload is the contents of the packet, automatically marshaled and
	// unmarshaled from/to a [Payload].
	//
	// During marshaling, [RawPayload] may be used to marshal payload types
	// that are unsupported or not yet implemented.
	//
	// During unmarshaling, the [Payload] type will automatically be
	// initialized. To get the raw payload, initialize a [RawPayload] before
	// unmarshaling which will be used instead.
	Payload Payload

	// Decrypted is optionally set when an encrypted [Packet.Payload] was able
	// to be decrypted.
	//
	// Note: this will not be done automatically during marshaling or
	// unmarshaling, as those methods do not have the keys necessary to do so.
	Decrypted Payload
}

// AppendBinary marshals and appends the contents of [Packet] to bytes.
//
// The payload may be set to [RawPayload] marshal payload types that are
// unsupported or not yet implemented.
//
// Errors:
//   - [ErrInvalidHash]: a hash size other than 1, 2 or 3 is set.
//   - [ErrTooManyHops]: more than 64 hops are configured.
//   - [ErrInvalidHop]: zero value hop or hop hash shorter than packet hash.
//   - [ErrNoPayload]: no payload was configured.
//   - [ErrPayloadTooLong]: payload is larger than 184 bytes.
func (p *Packet) AppendBinary(b []byte) ([]byte, error) {
	hops := len(p.Hops)
	if p.Hash == 0 || p.Hash > 3 {
		return nil, fmt.Errorf("%w, expected 1, 2 or 3, got %d", ErrInvalidHash, p.Hash)
	} else if hops > MaxHops {
		return nil, fmt.Errorf("%w, maximum %d, got %d", ErrTooManyHops, MaxHops, len(p.Hops))
	}

	if p.Payload == nil {
		return nil, ErrNoPayload
	} else if p.Payload.Length() > MaxPayload {
		return nil, fmt.Errorf("%w, maximum %d, got %d", ErrPayloadTooLong, MaxPayload, p.Payload.Length())
	}

	version := p.Version
	if version != 0 {
		version--
	}

	pt := p.Payload.PayloadType()
	b = append(b, (version<<6)|(uint8(pt&0x0F)<<2)|uint8(p.Route&0x03))

	if p.Route == RouteTransportFlood || p.Route == RouteTransportDirect {
		b = append(b, p.Scope[0], p.Scope[1])
		b = append(b, 0x00, 0x00)
	}

	hash := p.Hash
	if hash != 0 {
		hash--
	}

	b = append(b, (hash<<6)|(uint8(hops)&0x3F))

	for i, hop := range p.Hops {
		if hop.len == 0 {
			return nil, fmt.Errorf("%w %d: zero hop", ErrInvalidHop, i)
		} else if hop.len < p.Hash {
			return nil, fmt.Errorf("%w %d: needed %d byte hash, got %d", ErrInvalidHop, i, p.Hash, hop.len)
		}

		b = append(b, hop.hash[:p.Hash]...)
	}

	var err error
	b, err = p.Payload.AppendBinary(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pt, err)
	}

	return b, nil
}

// Length returns the marshaled length of the packet.
func (p *Packet) Length() int {
	length := 2 + (int(p.Hash) * len(p.Hops))

	if p.Payload != nil {
		length += p.Payload.Length()
	}

	if p.Route == RouteTransportFlood || p.Route == RouteTransportDirect {
		length += 4
	}

	return length
}

// MarshalBinary marshals the contents of [Packet] to bytes.
//
// The payload may be set to [RawPayload] marshal payload types that are
// unsupported or not yet implemented.
//
// Errors:
//   - [ErrInvalidHash]: a hash size other than 1, 2 or 3 is set.
//   - [ErrTooManyHops]: more than 64 hops are configured.
//   - [ErrPayloadTooLong]: payload is larger than 184 bytes.
func (p *Packet) MarshalBinary() ([]byte, error) {
	return p.AppendBinary(make([]byte, 0, p.Length()))
}

// MarshalJSON serializes the packet to an [apiv1.Packet] structure for storage
// or transmission over the network.
func (p *Packet) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.ToAPI())
}

// ToAPI converts the packet to an [apiv1.Packet] for serialization to storage
// or transmission over the network.
func (p *Packet) ToAPI() *apiv1.Packet {
	res := &apiv1.Packet{
		Version: int(p.Version),
		Route:   p.Route.String(),
		Hash:    int(p.Hash),
	}

	if !p.Scope.IsZero() {
		res.Scope = p.Scope.String()
	}

	for _, hop := range p.Hops {
		if !hop.IsZero() {
			res.Hops = append(res.Hops, hop.String())
		}
	}

	if p.Payload != nil {
		res.Type = p.Payload.PayloadType().String()
		res.Encrypted = p.Payload.Encrypted()

		res.Payload = payloadToAPI(p.Payload)
	}

	return res
}

func payloadToAPI(payload Payload) *apiv1.Payload {
	res := &apiv1.Payload{}

	switch payload := payload.(type) {
	case *Ack:
		res.Ack = payload.ToAPI()
	case *Advert:
		res.Advert = payload.ToAPI()
	case *AnonRequest:
		res.AnonRequest = payload.ToAPI()
	case *Control:
		res.Control = payload.ToAPI()
	case *Datagram:
		res.Datagram = payload.ToAPI()
	case *Encrypted:
		res.Encrypted = payload.ToAPI()
	case *GroupData:
		res.GroupData = payload.ToAPI()
	case *GroupMessage:
		res.GroupMessage = payload.ToAPI()
	case *Message:
		res.Message = payload.ToAPI()
	case *Multipart:
		res.Multipart = payload.ToAPI()
	case *Path:
		res.Path = payload.ToAPI()
	case *RawPayload:
		res.Raw = payload.Data
	case *Request:
		res.Request = payload.ToAPI()
	case *Response:
		res.Response = payload.ToAPI()

	default:
		return nil
	}

	return res
}

// UnmarshalBinary unmarshals a raw MeshCore packet from bytes.
//
// The payload type will automatically be initialized. To get the raw payload,
// initialize a [RawPayload] before unmarshaling which will be used instead.
//
// It must be given at least 2 bytes, and contain exactly one packet, with no
// additional bytes.
func (p *Packet) UnmarshalBinary(raw []byte) error {
	if len(raw) < 2 {
		return fmt.Errorf("needed at least 2 bytes, got %d", len(raw))
	}

	p.Version = (raw[0] >> 6) + 1
	pt := PayloadType(raw[0]&0x3C) >> 2
	p.Route = RouteType(raw[0] & 0x03)

	if p.Route == RouteTransportFlood || p.Route == RouteTransportDirect {
		if len(raw) < 6 {
			return fmt.Errorf("needed at least 6 bytes, got %d", len(raw))
		}

		p.Scope = Scope{raw[1], raw[2]}

		// trim header and 4-byte transport codes for further unmarshaling.
		raw = raw[5:]
	} else {
		// trim header for further unmarshaling.
		raw = raw[1:]
	}

	hops := raw[0] & 0x3F
	p.Hash = ((raw[0] & 0xC0) >> 6) + 1
	raw = raw[1:]

	hopLength := p.Hash * hops
	if len(raw) < int(hopLength) {
		return fmt.Errorf("%w: needed %d bytes, got %d", ErrInvalidHop, hopLength, len(raw))
	}

	if hops != 0 {
		p.Hops = make(Hops, 0, hops)

		for range hops {
			hop := Hop{len: p.Hash}
			copy(hop.hash[:], raw[:p.Hash])

			p.Hops = append(p.Hops, hop)

			// trim hop for further unmarshaling.
			raw = raw[p.Hash:]
		}
	}

	var err error

	if rp, ok := p.Payload.(*RawPayload); ok {
		rp.Type = pt
		err = rp.UnmarshalBinary(raw)
	} else {
		p.Payload, err = UnmarshalPayload(pt, true, raw)
	}

	if err != nil {
		return fmt.Errorf("%s: %w", pt, err)
	}

	return nil
}
