// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
)

var (
	// ErrScopeUnsupported is returned by [GenerateScope] when given a raw
	// packet that is not of the [RouteTransportFlood] or
	// [RouteTransportDirect] route type.
	ErrScopeUnsupported = errors.New("packet scope unsupported")

	// ErrUnknownRegion is returned when attempting to identify the [Region] a
	// [Packet] originated using [Regions] but none of the configured [Region]
	// were a match.
	ErrUnknownRegion = errors.New("payload from unknown region")
)

// Region is used to scope [RouteTransportFlood] and [RouteTransportDirect]
// route types to a geographic area.
type Region struct {
	name string
	hash [16]byte
}

// NewRegion initializes a new [Region] from name, used to generate and match
// the [Scope] contained in some [Packet] types.
//
// If the name does not have the # or $ prefix, it will be prepended. This will
// panic if given an empty channel name.
func NewRegion(name string) (r Region) {
	if len(name) == 0 {
		panic("region name cannot be empty")
	} else if name[0] != '#' && name[0] != '$' {
		name = "#" + name
	}

	r.name = name

	// generate SHA-256 sum of region name for hash.
	sum := sha256.Sum256([]byte(name))
	copy(r.hash[:], sum[:])

	return
}

// Name returns the name of the region.
func (r Region) Name() string {
	return r.name
}

// Hash returns the hash used as the SHA-256 HMAC key for [Scope].
func (r Region) Hash() [16]byte {
	return r.hash
}

// IsScope calculates the [Scope] configured by [Region] on the given raw
// packet, returning true if the packet likely originated in this region.
//
// Invalid packets are ignored, and false is returned.
//
// Note: only two bytes of the scope are included in a packet, so this is a
// probabilistic match.
func (r Region) IsScope(raw []byte) bool {
	scope, err := generateScope(raw, r.hash[:])
	if errors.Is(err, ErrScopeUnsupported) {
		return false
	} else if err != nil {
		return false
	}

	return raw[1] == scope[0] && raw[2] == scope[1]
}

// SetScope applies the [Scope] configured by [Region] on the given raw packet,
// taking the raw packet as the payload has to be marshaled before it can be
// calculated.
//
// The packet will be updated in place, it is assumed to have been marshaled
// with a zero value scope, if not, it will be overwritten.
//
// Packets not of the [RouteTransportFlood] or [RouteTransportDirect] route
// type will be ignored.
func (r Region) SetScope(raw []byte) error {
	scope, err := generateScope(raw, r.hash[:])
	if errors.Is(err, ErrScopeUnsupported) {
		return nil
	} else if err != nil {
		return err
	}

	raw[1] = scope[0]
	raw[2] = scope[1]

	return nil
}

func (r Region) String() string {
	var s strings.Builder

	s.WriteString("Region(")
	s.WriteString(r.name)
	s.WriteString(", 0x")
	s.WriteString(hex.EncodeToString(r.hash[:]))
	s.WriteString(")")

	return s.String()
}

// Regions is a collection of [Region] known to the client to attempt to
// determine the transport scope configured for the original [Packet].
type Regions []Region

// Match attempts to find the [Region] a raw [Packet] originated from with a
// matching [Scope] code, returning the first match.
//
// If nothing could be matched, [ErrUnknownRegion] is returned.
func (rs Regions) Match(raw []byte) (Region, error) {
	for _, r := range rs {
		if r.IsScope(raw) {
			return r, nil
		}
	}

	return Region{}, ErrUnknownRegion
}

// GetByName returns the first [Region] with the given region name, or false if
// not found.
func (rs Regions) GetByName(name string) (Region, bool) {
	if len(name) == 0 {
		return Region{}, false
	} else if name[0] != '#' && name[0] != '$' {
		name = "#" + name
	}

	for _, r := range rs {
		if r.name == name {
			return r, true
		}
	}

	return Region{}, false
}

// Scope is the first two bytes of the SHA-256 HMAC hash of the payload, where
// the key is the regional identifier for scoping flood packets.
type Scope [2]byte

// GenerateScope calculates the [Scope] for a raw packet for the given name.
// The scope is the first two bytes of the SHA-256 HMAC hash, where the key is
// the first 16 bytes of the SHA-256 hash of the name.
//
// Packets not of the [RouteTransportFlood] or [RouteTransportDirect] route
// type, [ErrScopeUnsupported] is returned.
func GenerateScope(raw []byte, name string) (Scope, error) {
	// calculate SHA-256 hash of scope node for HMAC secret.
	key := sha256.Sum256([]byte(name))

	return generateScope(raw, key[:16])
}

func generateScope(raw []byte, key []byte) (scope Scope, err error) {
	pt, payload, err := cutPayload(raw)
	if err != nil {
		return
	}

	route := RouteType(raw[0] & 0x03)
	if route != RouteTransportFlood && route != RouteTransportDirect {
		// not a packet that contains transport codes.
		err = ErrScopeUnsupported
		return
	}

	// calculate SHA-256 HMAC for scope name.
	hash := hmac.New(sha256.New, key)
	hash.Write([]byte{uint8(pt)})
	hash.Write(payload)

	sum := hash.Sum(nil)
	copy(scope[:], sum)

	// scope codes 0x0000 and 0xFFFF are reserved.
	if scope[0] == 0x00 && scope[1] == 0x00 {
		return Scope{0x00, 0x01}, nil
	} else if scope[0] == 0xFF && scope[1] == 0xFF {
		return Scope{0xFF, 0xFE}, nil
	}

	return
}

// IsZero returns true if the Scope is the zero value.
func (s Scope) IsZero() bool {
	return s[0] == 0x00 && s[1] == 0x00
}

// String returns the hex-encoded string representation of the scope.
func (s Scope) String() string {
	return hex.EncodeToString(s[:])
}
