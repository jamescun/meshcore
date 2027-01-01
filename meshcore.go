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
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// timeNow returns the current timestamp, pluggable for testing.
var timeNow = time.Now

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

// MustParseHop parses a 1, 2 or 3 byte [Hop] hash from a hex-encoded string,
// it must be given at least 2 bytes, but may be given 4 or 6 bytes, panicking
// if the hop is invalid.
//
// If given more than 6 bytes, the string will be truncated. If the hash has
// the 0x prefix, it will be trimmed.
func MustParseHop(hash string) Hop {
	hop, err := ParseHop(hash)
	if err != nil {
		panic(err)
	}

	return hop
}

// ParseHop parses a 1, 2 or 3 byte [Hop] hash from a hex-encoded string, it
// must be given at least 2 bytes, but may be given 4 or 6 bytes.
//
// If given more than 6 bytes, the string will be truncated. If the hash has
// the 0x prefix, it will be trimmed.
func ParseHop(hash string) (Hop, error) {
	hash = strings.TrimPrefix(hash, "0x")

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

// Match returns true if Hop h is a possible match for Hop x, comparing the
// shortest hash of each.
//
// Zero-value hops are not considered equal.
func (h Hop) Match(x Hop) bool {
	if h.len == 0 || x.len == 0 {
		return false
	}

	length := min(h.len, x.len)

	return bytes.Equal(h.hash[:length], x.hash[:length])
}

// IsZero returns true if the hop is the zero value.
func (h Hop) IsZero() bool {
	return h.len == 0
}

// Len returns the length of the hop hash, 1, 2 or 3 bytes.
func (h Hop) Len() uint8 {
	return h.len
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

// Hops are a collection of [Hop] contained within [Packet] and [Path] to
// describe the path a [Packet] took for tracing and loop detection.
type Hops []Hop

// appendHops appends the raw path byte followed by the given hops to bytes.
func appendHops(b []byte, hash uint8, hops Hops) ([]byte, error) {
	count := len(hops)
	if hash == 0 || hash > 3 {
		return nil, fmt.Errorf("%w, expected 1, 2 or 3, got %d", ErrInvalidHash, hash)
	} else if count > MaxHops {
		return nil, fmt.Errorf("%w, maximum %d, got %d", ErrTooManyHops, MaxHops, count)
	}

	if hash != 0 {
		hash--
	}

	b = append(b, (hash<<6)|(uint8(count)&0x3F))

	for i, hop := range hops {
		if hop.len == 0 {
			return nil, fmt.Errorf("%w %d: zero hop", ErrInvalidHop, i)
		} else if hop.len < hash+1 {
			return nil, fmt.Errorf("%w %d: needed %d byte hash, got %d", ErrInvalidHop, i, hash+1, hop.len)
		}

		b = append(b, hop.hash[:hash+1]...)
	}

	return b, nil
}

// parseHops unmarshals the raw path byte and following hops, returning the
// hash size, the hops and the rest of the packet/payload.
func parseHops(raw []byte) (hash uint8, hops Hops, rest []byte, err error) {
	if len(raw) == 0 {
		err = fmt.Errorf("hops needed at least 1 byte, got 0")
		return
	}

	count := raw[0] & 0x3F
	hash = (raw[0] >> 6) + 1
	raw = raw[1:]

	length := hash * count
	if len(raw) < int(length) {
		err = fmt.Errorf("%w: needed %d bytes, got %d", ErrInvalidHop, length, len(raw))
		return
	}

	for range count {
		hop := Hop{len: hash}
		copy(hop.hash[:], raw[:hash])

		hops = append(hops, hop)

		// trim hop from raw for further unmarshaling.
		raw = raw[hash:]
	}

	rest = raw
	return
}

// Contains returns true if [Hops] contains the given [Hop], comparing the
// minimal equivalent hash length.
func (hs Hops) Contains(hop Hop) bool {
	for _, h := range hs {
		if h.Match(hop) {
			return true
		}
	}

	return false
}

// Count returns the number of instances in [Hops] of the given [Hop],
// comparing the minimal equivalent hash length.
func (hs Hops) Count(hop Hop) (count int) {
	for _, h := range hs {
		if h.Match(hop) {
			count++
		}
	}

	return
}

// Valid returns true if all [Hop] in [Hops] are of the same length, and
// contains no zero-value hops.
//
// No hops are considered valid.
func (hs Hops) Valid() bool {
	if len(hs) == 0 {
		return true
	} else if hs[0].IsZero() {
		return false
	}

	// iterate remaining hops, if any.
	for _, hop := range hs[1:] {
		if hop.IsZero() {
			return false
		} else if hop.len != hs[0].len {
			// compare hop to first hop length.
			return false
		}
	}

	return true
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

// ParseNodeType parses a [NodeType] from string, supported values:
//
//   - chat or companion
//   - repeater
//   - room or room_server
//   - sensor
//
// any other values will return an error.
func ParseNodeType(str string) (NodeType, error) {
	switch str {
	case "":
		return 0, fmt.Errorf("node type required")

	case "chat", "companion":
		return NodeChat, nil
	case "repeater":
		return NodeRepeater, nil
	case "room", "room_server":
		return NodeRoomServer, nil
	case "sensor":
		return NodeSensor, nil

	default:
		return 0, fmt.Errorf("unknown node type %s", str)
	}
}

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
