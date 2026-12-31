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
	"fmt"
	"strings"
)

var (
	// ErrScopeUnsupported is returned by [GenerateScope] when given a raw
	// packet that is not of the [RouteTransportFlood] or
	// [RouteTransportDirect] route type.
	ErrScopeUnsupported = errors.New("packet scope unsupported")

	// ErrInvalidRegion is returned when attempting to use a region name that
	// is empty or contains invalid characters.
	ErrInvalidRegion = errors.New("invalid region")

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
	}

	r.name = regionName(name)

	// generate SHA-256 sum of region name for hash.
	sum := sha256.Sum256([]byte(r.name))
	copy(r.hash[:], sum[:])

	return
}

// regionName normalizes the name of a region, prepending # if neither # nor $
// are set.
func regionName(name string) string {
	if len(name) == 0 {
		return ""
	} else if name[0] != '#' && name[0] != '$' {
		name = "#" + name
	}

	return name
}

// Name returns the name of the region.
func (r Region) Name() string {
	return r.name
}

// Hash returns the hash used as the SHA-256 HMAC key for [Scope].
func (r Region) Hash() [16]byte {
	return r.hash
}

// GenerateScope calculates the [Scope] for the given [Payload] and the
// configured [Region].
//
// The [Payload] will be marshaled to calculate it's SHA-256 HMAC signature for
// the region name, it may be given a [RawPayload] to avoid doubling marshaling
// for transmitted packets.
func (r Region) GenerateScope(payload Payload) (Scope, error) {
	return generateScope(payload, r.hash[:])
}

// MatchScope calculates the [Scope] for the given [Payload] for the configured
// [Region], returning nil if given [Scope] is a likely match for this region.
//
// Note: only two bytes of the scope are included in a packet, so this is a
// probabilistic match.
func (r Region) MatchScope(scope Scope, payload Payload) error {
	target, err := generateScope(payload, r.hash[:])
	if err != nil {
		return err
	}

	if scope != target {
		return ErrUnknownRegion
	}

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

// MatchScope attempts to find the [Region] a [Payload] originated from with a
// matching [Scope] code, returning the first match.
//
// The [Payload] will be marshaled to calculate it's SHA-256 HMAC signature for
// the region name, it may be given a [RawPayload] to avoid doubling
// marshaling.
//
// If nothing could be matched, [ErrUnknownRegion] is returned.
func (rs Regions) MatchScope(scope Scope, payload Payload) (Region, error) {
	if _, ok := payload.(*RawPayload); !ok {
		// marshal payload once to avoid marshaling for each check, if not
		// already a RawPayload.
		data, err := payload.MarshalBinary()
		if err != nil {
			return Region{}, fmt.Errorf("marshal: %w", err)
		}

		payload = &RawPayload{Type: payload.PayloadType(), Data: data}
	}

	for _, r := range rs {
		err := r.MatchScope(scope, payload)
		if err == nil {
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
	}

	name = regionName(name)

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

// GenerateScope calculates the [Scope] for a [Payload] and the given region
// name.
//
// The [Payload] will be marshaled to calculate it's SHA-256 HMAC signature for
// the region name, it may be given a [RawPayload] to avoid doubling marshaling
// for transmitted packets.
func GenerateScope(payload Payload, name string) (Scope, error) {
	if len(name) == 0 {
		return Scope{}, ErrInvalidRegion
	}

	name = regionName(name)

	// calculate SHA-256 hash of scope node for HMAC secret.
	key := sha256.Sum256([]byte(name))

	return generateScope(payload, key[:16])
}

func generateScope(payload Payload, key []byte) (scope Scope, err error) {
	var pt PayloadType
	var data []byte

	if rp, ok := payload.(*RawPayload); ok {
		pt = rp.Type
		data = rp.Data
	} else {
		pt = payload.PayloadType()
		data, err = payload.MarshalBinary()
		if err != nil {
			err = fmt.Errorf("marshal: %w", err)
			return
		}
	}

	// calculate SHA-256 HMAC signature of payload.
	hash := hmac.New(sha256.New, key)
	hash.Write([]byte{uint8(pt)})
	hash.Write(data)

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
