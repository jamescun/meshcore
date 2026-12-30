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
//   - https://github.com/meshcore-dev/MeshCore
package meshcore

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// AdvertType is the type of advert filtered by a Discover [Control] payload.
//
// References:
//   - meshcore-dev/MeshCore/src/helpers/AdvertDataHelpers.h
type AdvertType uint8

// Constants for [AdvertType].
const (
	AdvertChat AdvertType = 1 << iota
	AdvertRepeater
	AdvertRoom
	AdvertSensor
)

var advertTypeNames = []string{
	"chat",
	"repeater",
	"room",
	"sensor",
}

func (at AdvertType) String() string {
	if at == 0 {
		return "none"
	}

	var s strings.Builder

	for i, name := range advertTypeNames {
		if at&(1<<i) != 0 {
			if s.Len() != 0 {
				s.WriteString(", ")
			}

			s.WriteString(name)
		}
	}

	return s.String()
}

// ControlType is the type of data contained within a [Control] payload.
type ControlType uint8

// Constants for [ControlType].
const (
	ControlDiscoverRequest ControlType = 8 + iota
	ControlDiscoverResponse
)

func (ct ControlType) String() string {
	switch ct {
	case ControlDiscoverRequest:
		return "discover_request"
	case ControlDiscoverResponse:
		return "discover_response"

	default:
		return "unknown"
	}
}

// GroupDataType is a unique identifier assigned to structured payloads
// contained within [GroupData].
//
// References:
//   - https://docs.meshcore.io/number_allocations/
type GroupDataType uint16

func (gdt GroupDataType) String() string {
	// allocated numbers.
	switch gdt {
	case 0x0100:
		return "MeshCore Open"
	case 0x0120:
		return "MCO Advanced"
	case 0x0140:
		return "Nelos"
	case 0x0150:
		return "Road Events"
	case 0x0160:
		return "Knit"
	case 0x0170:
		return "MeshTrax"
	case 0x0180:
		return "meshseq"
	case 0x0190:
		return "Meshage"
	}

	// allocated number ranges.
	switch {
	case gdt < 0x0FF:
		return "internal"
	case gdt >= 0x0110 && gdt <= 0x011F:
		return "Ripple"
	case gdt >= 0x0130 && gdt <= 0x013F:
		return "StreamSensor"
	case gdt >= 0xFF00:
		return "reserved"
	}

	return "unallocated"
}

// Hop contains the 1, 2 or 3 byte partial hash of the nodes a [Packet] has
// traversed.
//
// A hop is directly comparable with another using the == operator.
type Hop struct {
	len  uint8
	hash [3]byte
}

// NewHop initializes a new 1, 2 or 3 byte [Hop] hash from a hex-encoded
// string, it must be given at least 2 bytes, but may be given 4 or 6 bytes.
//
// If given more than 6 bytes, the string will be truncated.
func NewHop(hash string) (Hop, error) {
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

// MessageType is the type of plaintext message contained within a [Message].
//
// References:
//   - https://docs.meshcore.io/payloads/#plain-text-message
type MessageType uint8

// Constants for [MessageType].
const (
	MessageText MessageType = iota
	MessageCommandData
	MessageSignedText
	MessageCommand
)

func (mt MessageType) String() string {
	switch mt {
	case MessageText:
		return "text"
	case MessageCommandData:
		return "command_data"
	case MessageSignedText:
		return "signed_text"
	case MessageCommand:
		return "command"

	default:
		return "unknown"
	}
}

// NodeType is the type of node connected to the network.
type NodeType uint8

// Constants for [NodeType].
const (
	NodeChat NodeType = 1 + iota
	NodeRepeater
	NodeRoomServer
	NodeSensor
)

func (nt NodeType) String() string {
	switch nt {
	case NodeChat:
		return "chat"
	case NodeRepeater:
		return "repeater"
	case NodeRoomServer:
		return "room_server"
	case NodeSensor:
		return "sensor"

	default:
		return "unknown"
	}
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

// RequestType is the type of plaintext request contained within a [Request].
//
// References:
//   - https://docs.meshcore.io/payloads/#request
type RequestType uint8

// Constants for [RequestType].
const (
	RequestGetStats RequestType = 1 + iota
	RequestKeepAlive
	RequestGetTelemetry
	RequestGetSensor
	RequestGetACL
	RequestGetNeighbors
	RequestSubscribe
	RequestUnsubscribe
)

func (rt RequestType) String() string {
	switch rt {
	case RequestGetStats:
		return "get_stats"
	case RequestKeepAlive:
		return "keep_alive"
	case RequestGetTelemetry:
		return "get_telemetry"
	case RequestGetSensor:
		return "get_sensor"
	case RequestGetACL:
		return "get_acl"
	case RequestGetNeighbors:
		return "get_neighbors"
	case RequestSubscribe:
		return "subscribe"
	case RequestUnsubscribe:
		return "unsubscribe"

	default:
		return fmt.Sprintf("request(%d)", rt)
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
