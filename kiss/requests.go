// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package kiss

import (
	"encoding"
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
