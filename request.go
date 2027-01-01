// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"encoding"
	"encoding/binary"
	"encoding/json/v2"
	"fmt"
	"slices"
	"time"

	apiv1 "go.jamescun.com/meshcore/api/v1"
)

// Request contains a plaintext request sent from one node to another, after
// which a [Response] is expected.
//
// References:
//   - https://docs.meshcore.io/payloads/#request
type Request struct {
	// Timestamp is the time the request was sent at, relative to the sending
	// node's clock.
	Timestamp time.Time

	// Type is the type of plaintext request.
	Type RequestType

	// Data is the plaintext contents of the request.
	Data RequestData
}

// AppendBinary appends the plaintext request to bytes.
func (r *Request) AppendBinary(b []byte) ([]byte, error) {
	b = binary.LittleEndian.AppendUint32(b, uint32(r.Timestamp.Unix())) //nolint
	b = append(b, uint8(r.Type))

	b, err := r.Data.AppendBinary(b)
	if err != nil {
		return nil, err
	}

	return b, nil
}

// Encrypted returns false.
func (r *Request) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the plaintext request.
func (r *Request) Length() int {
	return 5 + r.Data.Length()
}

// MarshalBinary marshals the plaintext request to bytes.
func (r *Request) MarshalBinary() ([]byte, error) {
	return r.AppendBinary(make([]byte, 0, r.Length()))
}

// MarshalJSON serializes the request to an [apiv1.Request] structure for
// storage or transmission over the network.
func (r *Request) MarshalJSON() ([]byte, error) {
	return json.Marshal(r.ToAPI())
}

// PayloadType is the [PayloadType] of the outer [Payload] that carries this
// message.
func (r *Request) PayloadType() PayloadType {
	return PayloadRequest
}

// ToAPI converts the request to an [apiv1.Request] for serialization to
// storage or transmission over the network.
func (r *Request) ToAPI() *apiv1.Request {
	res := &apiv1.Request{
		Timestamp: r.Timestamp,
		Type:      r.Type.String(),
	}

	switch data := r.Data.(type) {
	case *RawRequest:
		res.Type = data.Type.String()
		res.Data = &apiv1.RequestData{Raw: data.Data}
	}

	return res
}

// UnmarshalBinary unmarshals the plaintext request path from bytes.
//
// It must be given at least 5 bytes.
func (r *Request) UnmarshalBinary(raw []byte) error {
	if len(raw) < 5 {
		return fmt.Errorf("needed at least 5 bytes, got %d", len(raw))
	}

	r.Timestamp = time.Unix(int64(binary.LittleEndian.Uint32(raw)), 0)
	r.Type = RequestType(raw[4])

	var err error
	r.Data, err = UnmarshalRequest(r.Type, raw[5:])
	if err != nil {
		return err
	}

	return nil
}

// RequestData is the application-specific contents of a [Request].
type RequestData interface {
	encoding.BinaryAppender
	encoding.BinaryMarshaler
	encoding.BinaryUnmarshaler

	// Length returns the marshaled length of the request data.
	Length() int

	// RequestType returns the [RequestType] of the data.
	RequestType() RequestType
}

// UnmarshalRequest unmarshals the plaintext contents of a [Request] from raw
// bytes, configured by the [RequestType].
//
// If the request type is unsupported or not implemented yet, [RawRequest] will
// be returned.
func UnmarshalRequest(rt RequestType, raw []byte) (RequestData, error) {
	var data RequestData

	switch rt {
	default:
		data = &RawRequest{Type: rt}
	}

	err := data.UnmarshalBinary(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rt, err)
	}

	return data, nil
}

// RawRequest contains the plaintext data of a [Request] where the request is
// unsupported or not implemented yet.
type RawRequest struct {
	// Type is the type of request.
	//
	// Note: only used during marshaling.
	Type RequestType

	// Data is the plaintext data contained in the request.
	Data []byte
}

// AppendBinary appends the raw request to bytes.
func (rr *RawRequest) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, rr.Data...)
	return b, nil
}

// Length returns the marshaled length of the request data.
func (rr *RawRequest) Length() int {
	return len(rr.Data)
}

// MarshalBinary returns the contents of the raw request.
func (rr *RawRequest) MarshalBinary() ([]byte, error) {
	return slices.Clone(rr.Data), nil
}

// RequestType returns the [RequestType] of the data.
func (rr *RawRequest) RequestType() RequestType {
	return rr.Type
}

// UnmarshalBinary copies the raw request data, it does not perform any
// validation.
func (rr *RawRequest) UnmarshalBinary(raw []byte) error {
	rr.Data = slices.Clone(raw)
	return nil
}
