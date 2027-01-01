// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package kiss

import (
	"encoding"
	"encoding/binary"
	"fmt"
)

// Request is implemented by the extended SetHardware command request body.
type Request interface {
	encoding.BinaryAppender
	encoding.BinaryMarshaler

	// RequestType returns the [RequestType] contained in the request.
	RequestType() RequestType
}

// GetRandom is the [Request] to get up to 64 bytes of random data.
type GetRandom struct {
	// Length of the random data to get, up to 64 bytes.
	Length uint8
}

// AppendBinary appends GetRandom to bytes.
func (gr *GetRandom) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, gr.Length)
	return b, nil
}

// MarshalBinary marshals GetRandom to bytes.
func (gr *GetRandom) MarshalBinary() ([]byte, error) {
	return []byte{gr.Length}, nil
}

// RequestType returns the [RequestType] contained in the request.
func (gr *GetRandom) RequestType() RequestType {
	return RequestGetRandom
}

// RawRequest is a [Request] for executing arbitrary commands.
type RawRequest struct {
	// Type is the type of request to execute.
	Type RequestType

	// Body is the raw command request, excluding the type byte.
	Body []byte
}

// AppendBinary appends the raw request to bytes.
func (rr *RawRequest) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, rr.Body...)
	return b, nil
}

// MarshalBinary returns the raw request body.
func (rr *RawRequest) MarshalBinary() ([]byte, error) {
	return rr.Body, nil
}

// RequestType returns the [RequestType] contained in the request.
func (rr *RawRequest) RequestType() RequestType {
	return rr.Type
}

// SetRadio is used to configure the radio of the device.
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#radio-parameters-setradio-radio-response
type SetRadio struct {
	// Frequency of the radio in hertz.
	Frequency uint32

	// Bandwidth of the radio in hertz.
	Bandwidth uint32

	// Spread is the spreading factor, between 5 - 12.
	Spread uint8

	// Coding is the coding rate, between 5 - 8.
	Coding uint8
}

// AppendBinary appends the SetRadio request to bytes.
func (sr *SetRadio) AppendBinary(b []byte) ([]byte, error) {
	if sr.Spread < 5 || sr.Spread > 12 {
		return nil, fmt.Errorf("invalid spread, needed 5 - 12, got %d", sr.Spread)
	} else if sr.Coding < 5 || sr.Coding > 8 {
		return nil, fmt.Errorf("invalid coding, needed 5 - 8, got %d", sr.Coding)
	}

	b = binary.LittleEndian.AppendUint32(b, sr.Frequency)
	b = binary.LittleEndian.AppendUint32(b, sr.Bandwidth)
	b = append(b, sr.Spread, sr.Coding)

	return b, nil
}

// MarshalBinary marshals the SetRadio request to bytes.
func (sr *SetRadio) MarshalBinary() ([]byte, error) {
	return sr.AppendBinary(make([]byte, 0, 10))
}

// RequestType returns the [RequestType] contained in the request.
func (sr *SetRadio) RequestType() RequestType {
	return RequestSetRadio
}
