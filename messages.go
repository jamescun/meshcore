// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"bytes"
	"encoding/binary"
	"encoding/json/v2"
	"fmt"
	"math"
	"slices"
	"time"

	apiv1 "go.jamescun.com/meshcore/api/v1"
)

// Datagram contains the plaintext contents of a [GroupData] payload.
//
// References:
//   - https://docs.meshcore.io/payloads/#group-datagram
type Datagram struct {
	// Type is type of datagram.
	Type GroupDataType

	// Data is the plaintext contents of the database.
	Data []byte
}

// AppendBinary appends the plaintext group datagram to bytes.
//
// An error is returned if the length of data exceeds a uint8.
func (d *Datagram) AppendBinary(b []byte) ([]byte, error) {
	b = binary.LittleEndian.AppendUint16(b, uint16(d.Type))

	length := len(d.Data)
	if length > math.MaxUint8 {
		return nil, fmt.Errorf("data length exceeds uint8, got %d", length)
	}

	b = append(b, uint8(length))
	b = append(b, d.Data...)

	return b, nil
}

// Encrypted returns false.
func (d *Datagram) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the plaintext group datagram.
func (d *Datagram) Length() int {
	return 3 + len(d.Data)
}

// MarshalBinary marshals the plaintext group datagram to bytes.
//
// An error is returned if the length of the data exceeds a uint8.
func (d *Datagram) MarshalBinary() ([]byte, error) {
	return d.AppendBinary(make([]byte, 0, d.Length()))
}

// MarshalJSON serializes the datagram to an [apiv1.Datagram] structure for
// storage or transmission over the network.
func (d *Datagram) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.ToAPI())
}

// PayloadType is the [PayloadType] of the outer [Payload] that carries this
// message.
func (d *Datagram) PayloadType() PayloadType {
	return PayloadGroupData
}

// ToAPI converts the datagram to an [apiv1.Datagram] for serialization to
// storage or transmission over the network.
func (d *Datagram) ToAPI() *apiv1.Datagram {
	return &apiv1.Datagram{
		Type: d.Type.String(),
		Data: d.Data,
	}
}

// UnmarshalBinary unmarshals the plaintext group datagram from bytes.
//
// It must be given at least 3 bytes.
func (d *Datagram) UnmarshalBinary(raw []byte) error {
	if len(raw) < 3 {
		return fmt.Errorf("needed at least 3 bytes, got %d", len(raw))
	}

	d.Type = GroupDataType(binary.LittleEndian.Uint16(raw))

	length := int(raw[2])
	raw = raw[3:]
	if len(raw) < length {
		return fmt.Errorf("data needed %d bytes, got %d", length, len(raw))
	}

	d.Data = slices.Clone(raw[:length])
	return nil
}

// Message contains a plaintext message exchanged between two nodes, or from
// one node to a group identified by the first byte of the channels hash.
//
// References:
//   - https://docs.meshcore.io/payloads/#plain-text-message
//   - https://docs.meshcore.io/payloads/#group-text-message
type Message struct {
	// Group configures if this message was sent to a single node or a channel.
	//
	// Note: this is only used during marshaling.
	Group bool

	// Timestamp is the time the message was sent at, relative to the sending
	// node's clock.
	Timestamp time.Time

	// Type is the type of plaintext message.
	//
	// Note: for group messages, this is almost always [MessageText].
	Type MessageType

	// Attempt is the number of attempts to send this message, up to 4.
	Attempt uint8

	// Content is the plaintext message itself.
	//
	// Note: for group messages, the content is usually formatted:
	//
	//	<sender name>: <message>
	//
	// although be aware the sender name is unauthenticated.
	Content string
}

// AppendBinary appends the plaintext message to bytes.
func (m *Message) AppendBinary(b []byte) ([]byte, error) {
	b = binary.LittleEndian.AppendUint32(b, uint32(m.Timestamp.Unix())) //nolint
	b = append(b, uint8(m.Type<<2)|m.Attempt&0x03)
	b = append(b, m.Content...)

	return b, nil
}

// Encrypted returns false.
func (m *Message) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the plaintext message.
func (m *Message) Length() int {
	return 5 + len(m.Content)
}

// MarshalBinary marshals the plaintext message to bytes.
func (m *Message) MarshalBinary() ([]byte, error) {
	return m.AppendBinary(make([]byte, 0, m.Length()))
}

// MarshalJSON serializes the message to an [apiv1.Message] structure for
// storage or transmission over the network.
func (m *Message) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.ToAPI())
}

// PayloadType is the [PayloadType] of the outer [Payload] that carries this
// message.
func (m *Message) PayloadType() PayloadType {
	if m.Group {
		return PayloadGroupMessage
	}

	return PayloadMessage
}

// ToAPI converts the message to an [apiv1.Message] for serialization to
// storage or transmission over the network.
func (m *Message) ToAPI() *apiv1.Message {
	return &apiv1.Message{
		Group:     m.Group,
		Timestamp: m.Timestamp,
		Type:      m.Type.String(),
		Attempt:   m.Attempt,
		Content:   m.Content,
	}
}

// UnmarshalBinary unmarshals the plaintext message from bytes.
//
// It must be given at least 5 bytes.
func (m *Message) UnmarshalBinary(raw []byte) error {
	if len(raw) < 5 {
		return fmt.Errorf("needed at least 5 bytes, got %d", len(raw))
	}

	m.Timestamp = time.Unix(int64(binary.LittleEndian.Uint32(raw)), 0)
	m.Type = MessageType(raw[4] >> 2)
	m.Attempt = raw[4] & 0x03
	m.Content = string(trimNull(raw[5:]))

	return nil
}

// Path contains a plaintext returned path, describing the route the original
// path request took.
//
// References:
//   - https://docs.meshcore.io/payloads/#returned-path
type Path struct {
	// Hops are the 1-byte hashes of each hop the original path request took.
	Hops Hops

	// Extra optionally contains a bundled payload included with the returned
	// path.
	Extra Payload
}

// AppendBinary appends the plaintext path to bytes.
func (p *Path) AppendBinary(b []byte) ([]byte, error) {
	hops := len(p.Hops)
	if hops > MaxHops {
		return nil, fmt.Errorf("%w, maximum %d, got %d", ErrTooManyHops, MaxHops, len(p.Hops))
	}

	b = append(b, uint8(hops))

	for i, hop := range p.Hops {
		if hop.len == 0 {
			return nil, fmt.Errorf("%w %d: zero hop", ErrInvalidHop, i)
		}

		b = append(b, hop.hash[0])
	}

	if p.Extra != nil {
		b = append(b, uint8(p.Extra.PayloadType()))

		var err error
		b, err = p.Extra.AppendBinary(b)
		if err != nil {
			return nil, fmt.Errorf("extra: %w", err)
		}
	}

	return b, nil
}

// Encrypted returns false.
func (p *Path) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the plaintext returned path.
func (p *Path) Length() int {
	length := 1 + len(p.Hops)
	if p.Extra != nil {
		length += 1 + p.Extra.Length()
	}

	return length
}

// MarshalBinary marshals the plaintext returned path to bytes.
func (p *Path) MarshalBinary() ([]byte, error) {
	return p.AppendBinary(make([]byte, 0, p.Length()))
}

// MarshalJSON serializes the path to an [apiv1.Path] structure for storage or
// transmission over the network.
func (p *Path) MarshalJSON() ([]byte, error) {
	return json.Marshal(p.ToAPI())
}

// PayloadType is the [PayloadType] of the outer [Payload] that carries this
// message.
func (p *Path) PayloadType() PayloadType {
	return PayloadPath
}

// ToAPI converts the path to an [apiv1.Path] for serialization to storage or
// transmission over the network.
func (p *Path) ToAPI() *apiv1.Path {
	res := &apiv1.Path{}

	for _, hop := range p.Hops {
		res.Hops = append(res.Hops, hop.String())
	}

	if p.Extra != nil {
		res.Extra = payloadToAPI(p.Extra)
	}

	return res
}

// UnmarshalBinary unmarshals the plaintext returned path from bytes.
//
// It must be given at least 1 byte.
func (p *Path) UnmarshalBinary(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("needed at least 1 byte, got 0")
	}

	hops := raw[0]
	raw = raw[1:]

	if len(raw) < int(hops) {
		return fmt.Errorf("hops needed %d bytes, got %d", hops, len(raw))
	}

	p.Hops = make([]Hop, 0, hops)
	for range hops {
		p.Hops = append(p.Hops, Hop{len: 1, hash: [3]byte{raw[0]}})
		raw = raw[1:]
	}

	if len(raw) != 0 {
		var err error
		p.Extra, err = UnmarshalPayload(PayloadType(raw[0]), false, raw[1:])
		if err != nil {
			return fmt.Errorf("extra: %w", err)
		}
	}

	return nil
}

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

	// Data is the plaintext body of the request.
	Data []byte
}

// AppendBinary appends the plaintext request to bytes.
func (r *Request) AppendBinary(b []byte) ([]byte, error) {
	b = binary.LittleEndian.AppendUint32(b, uint32(r.Timestamp.Unix())) //nolint
	b = append(b, uint8(r.Type))
	b = append(b, r.Data...)

	return b, nil
}

// Encrypted returns false.
func (r *Request) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the plaintext request.
func (r *Request) Length() int {
	return 5 + len(r.Data)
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
	return &apiv1.Request{
		Timestamp: r.Timestamp,
		Type:      r.Type.String(),
		Data:      r.Data,
	}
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
	r.Data = slices.Clone(raw[5:])

	return nil
}

// Response contains a plaintext response sent in response to a [Request] from
// one node to another.
//
// References:
//   - https://docs.meshcore.io/payloads/#response
type Response struct {
	// Data is the plaintext body of the response.
	Data []byte
}

// AppendBinary appends the plaintext response to bytes.
func (r *Response) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, r.Data...)
	return b, nil
}

// Encrypted returns false.
func (r *Response) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the plaintext response.
func (r *Response) Length() int {
	return len(r.Data)
}

// MarshalBinary marshals the plaintext response to bytes.
func (r *Response) MarshalBinary() ([]byte, error) {
	return slices.Clone(r.Data), nil
}

// MarshalJSON serializes the response to an [apiv1.Response] structure for
// storage or transmission over the network.
func (r *Response) MarshalJSON() ([]byte, error) {
	return json.Marshal(r.ToAPI())
}

// PayloadType is the [PayloadType] of the outer [Payload] that carries this
// message.
func (r *Response) PayloadType() PayloadType {
	return PayloadResponse
}

// ToAPI converts the response to an [apiv1.Response] for serialization to
// storage or transmission over the network.
func (r *Response) ToAPI() *apiv1.Response {
	return &apiv1.Response{
		Data: r.Data,
	}
}

// UnmarshalBinary unmarshals the plaintext response path from bytes.
//
// It must be given at least 1 byte.
func (r *Response) UnmarshalBinary(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("needed at least 1 byte, got 0")
	}

	r.Data = slices.Clone(raw)
	return nil
}

// trimNull trims the rightmost null bytes.
func trimNull(b []byte) []byte {
	return bytes.TrimRight(b, "\x00")
}
