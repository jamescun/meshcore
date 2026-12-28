// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

// Package meshcore implements the packet and payload packets for MeshCore, as
// well as sub-packages containing clients for interacting with MeshCore
// radios.
//
// References:
//   - https://docs.meshcore.io/packet_format
//   - https://docs.meshcore.io/payloads/
package meshcore

import (
	"encoding/hex"
	"fmt"
)

// Hop contains the 1, 2 or 3 byte partial hash of the nodes a [Packet] has
// traversed.
//
// A hop is directly comparable with another using the == operator.
type Hop struct {
	len  uint8
	hash [3]byte
}

// NewHop initializes a new [Hop] from bytes, truncated to 3 bytes if given
// more.
//
// This will panic if not given at least 1 byte.
func NewHop(hash []byte) Hop {
	hop := Hop{}
	err := hop.UnmarshalBinary(hash)
	if err != nil {
		panic(err)
	}

	return hop
}

// NewHopString initializes a new [Hop] from a hex-encoded string, truncated to
// 3 bytes if given more.
func NewHopString(hash string) (Hop, error) {
	if len(hash) > 6 {
		hash = hash[:6]
	}

	raw, err := hex.DecodeString(hash)
	if err != nil {
		return Hop{}, err
	}

	hop := Hop{}
	err = hop.UnmarshalBinary(raw)
	if err != nil {
		return hop, err
	}

	return hop, nil
}

// AppendBinary appends the 1, 2, or 3 byte hop hash to bytes.
//
// Nothing will be appended if the hop is a zero value.
func (h Hop) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, h.hash[:h.len]...)
	return b, nil
}

// IsZero returns true if the hop is the zero value.
func (h Hop) IsZero() bool {
	return h.len == 0
}

// MarshalBinary marshals the 1, 2 or 3 byte hop hash to bytes.
//
// An empty byte slice will be returned if the hop is a zero value.
func (h Hop) MarshalBinary() ([]byte, error) {
	return h.AppendBinary(make([]byte, 0, h.len))
}

func (h Hop) String() string {
	return hex.EncodeToString(h.hash[:h.len])
}

// UnmarshalBinary unmarshals the 1, 2 or 3 byte hop has from bytes.
//
// It must be given at least 1 byte. If given more than 3 bytes, it will be
// truncated.
func (h *Hop) UnmarshalBinary(b []byte) error {
	length := len(b)
	if length == 0 {
		return fmt.Errorf("needed at least 1 byte, got %d", len(b))
	} else if length > 3 {
		length = 3
	}

	h.len = uint8(length)
	copy(h.hash[:], b)

	return nil
}

// PayloadType is the type of payload contained within a [Packet].
//
// References:
//   - https://docs.meshcore.io/packet_format/#payload-types
type PayloadType uint8

// Constants for [PayloadType].
const (
	PayloadRequest PayloadType = iota
	PayloadResponse
	PayloadMessage
	PayloadAck
	PayloadAdvert
	PayloadGroupMessage
	PayloadGroupData
	PayloadAnonRequest
	PayloadPath
	PayloadTrace
	PayloadMultipart
	PayloadControl
	PayloadRawCustom PayloadType = 0x0F
)

func (pt PayloadType) String() string {
	switch pt {
	case PayloadRequest:
		return "request"
	case PayloadResponse:
		return "response"
	case PayloadMessage:
		return "message"
	case PayloadAck:
		return "ack"
	case PayloadAdvert:
		return "advert"
	case PayloadGroupMessage:
		return "group_message"
	case PayloadGroupData:
		return "group_data"
	case PayloadAnonRequest:
		return "anon_request"
	case PayloadPath:
		return "path"
	case PayloadTrace:
		return "trace"
	case PayloadMultipart:
		return "multipart"
	case PayloadControl:
		return "control"
	case PayloadRawCustom:
		return "raw_custom"

	default:
		return "reserved"
	}
}

// RouteType is the type of mesh routing required by a packet.
//
// References:
//   - https://docs.meshcore.io/packet_format/#route-types
type RouteType uint8

// Constants for [RouteType].
const (
	RouteTransportFlood RouteType = iota
	RouteFlood
	RouteDirect
	RouteTransportDirect
)

func (rt RouteType) String() string {
	switch rt {
	case RouteTransportFlood:
		return "transport_flood"
	case RouteFlood:
		return "flood"
	case RouteDirect:
		return "direct"
	case RouteTransportDirect:
		return "transport_direct"

	default:
		return "unknown"
	}
}
