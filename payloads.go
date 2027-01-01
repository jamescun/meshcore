// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"encoding"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"

	apiv1 "go.jamescun.com/meshcore/api/v1"
)

// Payload is implemented by the known payloads contained within a [Packet].
type Payload interface {
	encoding.BinaryAppender
	encoding.BinaryMarshaler
	encoding.BinaryUnmarshaler

	// Encrypted returns true if the payload contains an encrypted body.
	Encrypted() bool

	// Length returns the marshaled length of the payload.
	Length() int

	// PayloadType returns the [PayloadType] for the payload.
	PayloadType() PayloadType
}

// UnmarshalPayload unmarshals a [Payload] from raw bytes, configured by the
// given [PayloadType] contained within the outer [Packet].
//
// If the payload is the [PayloadRequest], [PayloadResponse], [PayloadPath] or
// [PayloadMessage] type, the encrypted or unencrypted payload type can be
// returned.
func UnmarshalPayload(pt PayloadType, encrypted bool, raw []byte) (Payload, error) {
	var payload Payload

	switch pt {
	case PayloadAdvert:
		payload = new(Advert)
	case PayloadAck:
		payload = new(Ack)
	case PayloadAnonRequest:
		payload = new(AnonRequest)
	case PayloadControl:
		payload = new(Control)
	case PayloadGroupData:
		if encrypted {
			payload = new(GroupData)
		} else {
			payload = new(Datagram)
		}

	case PayloadGroupMessage:
		if encrypted {
			payload = new(GroupMessage)
		} else {
			payload = &Message{Group: true}
		}

	case PayloadMultipart:
		payload = new(Multipart)

	case PayloadRequest, PayloadResponse, PayloadPath, PayloadMessage:
		if encrypted {
			payload = &Encrypted{Type: pt}
		} else {
			switch pt {
			case PayloadRequest:
				payload = &Request{}
			case PayloadResponse:
				payload = &Response{}
			case PayloadPath:
				payload = &Path{}
			case PayloadMessage:
				payload = &Message{}

			default:
				payload = &RawPayload{Type: pt}
			}
		}

	default:
		payload = &RawPayload{Type: pt}
	}

	err := payload.UnmarshalBinary(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pt, err)
	}

	return payload, nil
}

// Ack is a [Payload] sent to acknowledge the receipt of a message.
//
// References:
//   - https://docs.meshcore.io/payloads/#acknowledgement
type Ack struct {
	// Checksum is a CRC calculation of the message timestamp, text and sender
	// public key.
	Checksum uint32
}

// AppendBinary appends the acknowledgement to bytes.
func (a *Ack) AppendBinary(b []byte) ([]byte, error) {
	b = binary.LittleEndian.AppendUint32(b, a.Checksum)
	return b, nil
}

// Encrypted returns false.
func (a *Ack) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the payload.
func (a *Ack) Length() int {
	return 4
}

// MarshalBinary marshals the acknowledgement to bytes.
func (a *Ack) MarshalBinary() ([]byte, error) {
	return a.AppendBinary(make([]byte, 0, 4))
}

// MarshalJSON serializes the ack to an [apiv1.Ack] structure for storage or
// transmission over the network.
func (a *Ack) MarshalJSON() ([]byte, error) {
	return json.Marshal(a.ToAPI())
}

// PayloadType returns the [PayloadType] for this payload.
func (a *Ack) PayloadType() PayloadType {
	return PayloadAck
}

// ToAPI converts the ack to an [apiv1.Ack] for serialization to storage or
// transmission over the network.
func (a *Ack) ToAPI() *apiv1.Ack {
	return &apiv1.Ack{Checksum: int(a.Checksum)}
}

// UnmarshalBinary unmarshals the acknowledgement from bytes.
//
// It must be given 4 bytes.
func (a *Ack) UnmarshalBinary(raw []byte) error {
	if len(raw) < 4 {
		return fmt.Errorf("needed 4 bytes, got %d", len(raw))
	}

	a.Checksum = binary.LittleEndian.Uint32(raw)
	return nil
}

// AnonRequest is a [Payload] is an encrypted ad-hoc request used to retrieve
// information from another node.
//
// References:
//   - https://docs.meshcore.io/payloads/#anonymous-request
type AnonRequest struct {
	// Dst is the first byte of the destination node's public key.
	Dst byte

	// PublicKey is the full public key of the sender node.
	PublicKey PublicKey

	// MAC is the Message Authentication Code (MAC) for the encrypted data.
	MAC MAC

	// Data is the encrypted message contents.
	Data []byte
}

// AppendBinary appends the anonymous request to bytes.
func (ar *AnonRequest) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, ar.Dst)
	b = append(b, ar.PublicKey[:]...)
	b = append(b, ar.MAC[:]...)
	b = append(b, ar.Data...)

	return b, nil
}

// Encrypted returns true.
func (ar *AnonRequest) Encrypted() bool {
	return true
}

// Length returns the marshaled length of the payload.
func (ar *AnonRequest) Length() int {
	return 35 + len(ar.Data)
}

// MarshalBinary marshals the anonymous request to bytes.
func (ar *AnonRequest) MarshalBinary() ([]byte, error) {
	return ar.AppendBinary(make([]byte, 0, ar.Length()))
}

// MarshalJSON serializes the anon request to an [apiv1.AnonRequest] structure
// for storage or transmission over the network.
func (ar *AnonRequest) MarshalJSON() ([]byte, error) {
	return json.Marshal(ar.ToAPI())
}

// PayloadType returns the [PayloadType] for this payload.
func (ar *AnonRequest) PayloadType() PayloadType {
	return PayloadAnonRequest
}

// ToAPI converts the anon request to an [apiv1.AnonRequest] for serialization
// to storage or transmission over the network.
func (ar *AnonRequest) ToAPI() *apiv1.AnonRequest {
	return &apiv1.AnonRequest{
		Dst:       hex.EncodeToString([]byte{ar.Dst}),
		PublicKey: ar.PublicKey.String(),
		MAC:       ar.MAC.String(),
		Data:      ar.Data,
	}
}

// UnmarshalBinary unmarshals the anonymous request from bytes.
//
// It must be given at least 35 bytes.
func (ar *AnonRequest) UnmarshalBinary(raw []byte) error {
	if len(raw) < 35 {
		return fmt.Errorf("needed at least 35 bytes, got %d", len(raw))
	}

	ar.Dst = raw[0]
	copy(ar.PublicKey[:], raw[1:])
	copy(ar.MAC[:], raw[33:])
	ar.Data = slices.Clone(raw[35:])

	return nil
}

// Control is a [Payload] containing control information exchanged between
// nodes.
//
// References:
//   - https://docs.meshcore.io/payloads/#control-data
type Control struct {
	// Data is the unmarshaled control data, including the data type and flags.
	//
	// If the data type is unknown, [RawControlData] is used.
	Data ControlData
}

// AppendBinary appends the control payload to bytes.
func (c *Control) AppendBinary(b []byte) ([]byte, error) {
	if c.Data == nil {
		b = append(b, 0x00)
		return b, nil
	}

	var err error
	b, err = c.Data.AppendBinary(b)
	if err != nil {
		return nil, fmt.Errorf("data: %w", err)
	}

	return b, nil
}

// Encrypted returns false.
func (c *Control) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the payload.
func (c *Control) Length() int {
	if c.Data == nil {
		return 1
	}

	return c.Data.Length()
}

// MarshalBinary marshals the control payload to bytes.
func (c *Control) MarshalBinary() ([]byte, error) {
	return c.AppendBinary(make([]byte, 0, c.Length()))
}

// MarshalJSON serializes the control to an [apiv1.Control] structure for
// storage or transmission over the network.
func (c *Control) MarshalJSON() ([]byte, error) {
	return json.Marshal(c.ToAPI())
}

// PayloadType returns the [PayloadType] for this payload.
func (c *Control) PayloadType() PayloadType {
	return PayloadControl
}

// ToAPI converts the control to an [apiv1.Control] for serialization to
// storage or transmission over the network.
func (c *Control) ToAPI() *apiv1.Control {
	res := &apiv1.Control{}

	switch data := c.Data.(type) {
	case *DiscoverRequest:
		res.Type = data.ControlType().String()
		res.DiscoverRequest = data.ToAPI()

	case *DiscoverResponse:
		res.Type = data.ControlType().String()
		res.DiscoverResponse = data.ToAPI()

	case *RawControlData:
		res.Type = strconv.FormatUint(uint64(data.ControlType()), 10)
		res.Data = *data

	default:
		res.Type = "unknown"
	}

	return res
}

// UnmarshalBinary unmarshals the control data from bytes.
//
// It must be given at least 1 byte.
func (c *Control) UnmarshalBinary(raw []byte) error {
	var err error
	c.Data, err = UnmarshalControlData(raw)
	if err != nil {
		return err
	}

	return nil
}

// ControlData is the data portion of a [Control] payload.
type ControlData interface {
	encoding.BinaryAppender
	encoding.BinaryMarshaler
	encoding.BinaryUnmarshaler

	// ControlType returns the [ControlType] of the data.
	ControlType() ControlType

	// Length is the marshaled length of of the data, including the flag byte.
	Length() int
}

// UnmarshalControlData unmarshals a [ControlData] from raw bytes, configured
// by the initial flag byte.
//
// If an unknown data type is encountered, [RawControlData] will be returned.
//
// It must be given at least 1 byte.
func UnmarshalControlData(raw []byte) (ControlData, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("needed at least 1 byte, got 0")
	}

	dt := ControlType(raw[0]) >> 4

	var data ControlData

	switch dt {
	case ControlDiscoverRequest:
		data = new(DiscoverRequest)
	case ControlDiscoverResponse:
		data = new(DiscoverResponse)

	default:
		return new(RawControlData(raw)), nil
	}

	err := data.UnmarshalBinary(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dt, err)
	}

	return data, nil
}

// DiscoverResponse is a [ControlData] type contained within a [Control]
// payload.
//
// References:
//   - https://docs.meshcore.io/payloads/#discover_resp-sub_type
type DiscoverResponse struct {
	// Type is the type of node that replied to the advertisement.
	Type NodeType

	// SNR is the observed signal-to-noise ratio.
	SNR float64

	// Tag is the randomly generated value from the request.
	Tag uint32

	// Prefix is true if the public key contains only the 8-byte prefix.
	Prefix bool

	// PublicKey is the responding node's public key (or prefix).
	PublicKey PublicKey
}

// AppendBinary appends the discover response control data to bytes, including
// the flag byte.
func (dr *DiscoverResponse) AppendBinary(b []byte) ([]byte, error) {
	snr := dr.SNR * 4
	if snr < math.MinInt8 || snr > math.MaxInt8 {
		return nil, fmt.Errorf("snr exceeds int8, got %.2f", snr)
	}

	b = append(b, uint8(ControlDiscoverResponse<<4)|uint8(dr.Type&0x0F), uint8(snr)) //nolint
	b = binary.LittleEndian.AppendUint32(b, dr.Tag)

	if dr.Prefix {
		b = append(b, dr.PublicKey[:8]...)
	} else {
		b = append(b, dr.PublicKey[:]...)
	}

	return b, nil
}

// ControlType returns the [ControlType] of the data.
func (dr *DiscoverResponse) ControlType() ControlType {
	return ControlDiscoverResponse
}

// Length is the marshaled length of of the data, including the flag byte.
func (dr *DiscoverResponse) Length() int {
	length := 6
	if dr.Prefix {
		length += 8
	} else {
		length += 32
	}

	return length
}

// MarshalBinary marshals the discover response control data to bytes,
// including the flag byte.
func (dr *DiscoverResponse) MarshalBinary() ([]byte, error) {
	return dr.AppendBinary(make([]byte, 0, dr.Length()))
}

// MarshalJSON serializes the discover response to an [apiv1.DiscoverResponse]
// structure for storage or transmission over the network.
func (dr *DiscoverResponse) MarshalJSON() ([]byte, error) {
	return json.Marshal(dr.ToAPI())
}

// ToAPI converts the discover response to an [apiv1.DiscoverResponse] for
// serialization to storage or transmission over the network.
func (dr *DiscoverResponse) ToAPI() *apiv1.DiscoverResponse {
	res := &apiv1.DiscoverResponse{
		Type:   dr.Type.String(),
		SNR:    dr.SNR,
		Tag:    int(dr.Tag),
		Prefix: dr.Prefix,
	}

	key := dr.PublicKey.String()

	if dr.Prefix {
		res.PublicKey = key[:16]
	} else {
		res.PublicKey = key
	}

	return res
}

// UnmarshalBinary unmarshals the discover response control data from bytes,
// including the flag byte.
//
// It must be given at least 14 bytes.
func (dr *DiscoverResponse) UnmarshalBinary(raw []byte) error {
	if len(raw) < 14 {
		return fmt.Errorf("needed at least 14 bytes, got %d", len(raw))
	}

	dr.Type = NodeType(raw[0] & 0x0F)
	dr.SNR = float64(int8(raw[1])) / 4 //nolint
	dr.Tag = binary.LittleEndian.Uint32(raw[2:])
	dr.Prefix = len(raw) == 14
	copy(dr.PublicKey[:], raw[6:])

	return nil
}

// DiscoverRequest is a [ControlData] type contained within a [Control]
// payload.
//
// References:
//   - https://docs.meshcore.io/payloads/#discover_req-sub_type
type DiscoverRequest struct {
	// PrefixOnly is the only flag defined for this data type.
	PrefixOnly bool

	// TypeFilter filters the advertisement type of the request.
	TypeFilter AdvertType

	// Tag is a randomly generated value to correlate the response.
	Tag uint32

	// Since is an optional timestamp relative to the sender.
	Since *time.Time
}

// AppendBinary appends the discover request control data to bytes, including
// the flag byte.
func (dr *DiscoverRequest) AppendBinary(b []byte) ([]byte, error) {
	flags := uint8(ControlDiscoverRequest) << 4
	if dr.PrefixOnly {
		flags |= 0x01
	}

	b = append(b, flags, uint8(dr.TypeFilter))
	b = binary.LittleEndian.AppendUint32(b, dr.Tag)

	if dr.Since != nil {
		b = binary.LittleEndian.AppendUint32(b, uint32(dr.Since.Unix())) //nolint
	}

	return b, nil
}

// ControlType returns the [ControlType] of the data.
func (dr *DiscoverRequest) ControlType() ControlType {
	return ControlDiscoverRequest
}

// Length is the marshaled length of of the data, including the flag byte.
func (dr *DiscoverRequest) Length() int {
	length := 6
	if dr.Since != nil {
		length += 4
	}

	return length
}

// MarshalBinary marshals the discover request control data to bytes, including
// the flag byte.
func (dr *DiscoverRequest) MarshalBinary() ([]byte, error) {
	return dr.AppendBinary(make([]byte, 0, dr.Length()))
}

// MarshalJSON serializes the discover request to an [apiv1.DiscoverRequest]
// structure for storage or transmission over the network.
func (dr *DiscoverRequest) MarshalJSON() ([]byte, error) {
	return json.Marshal(dr.ToAPI())
}

// ToAPI converts the discover request to an [apiv1.DiscoverRequest] for
// serialization to storage or transmission over the network.
func (dr *DiscoverRequest) ToAPI() *apiv1.DiscoverRequest {
	return &apiv1.DiscoverRequest{
		PrefixOnly: dr.PrefixOnly,
		TypeFilter: dr.TypeFilter.String(),
		Tag:        int(dr.Tag),
		Since:      dr.Since,
	}
}

// UnmarshalBinary unmarshals the discover request control data from bytes,
// including the flag byte.
//
// It must be given at least 6 bytes.
func (dr *DiscoverRequest) UnmarshalBinary(raw []byte) error {
	if len(raw) < 6 {
		return fmt.Errorf("needed at least 6 bytes, got %d", len(raw))
	}

	if raw[0]&0x01 != 0 {
		dr.PrefixOnly = true
	}

	dr.TypeFilter = AdvertType(raw[1]) & 0x0F
	dr.Tag = binary.LittleEndian.Uint32(raw[2:])

	if len(raw) >= 10 {
		ts := binary.LittleEndian.Uint32(raw[6:])
		if ts != 0 {
			dr.Since = new(time.Unix(int64(ts), 0))
		}
	}

	return nil
}

// RawControlData is a [ControlData] implementation for unknown or unsupported
// data types, including the flag byte.
type RawControlData []byte

// AppendBinary appends the raw control data to bytes.
func (r RawControlData) AppendBinary(b []byte) ([]byte, error) {
	if len(r) == 0 {
		b = append(b, 0x00)
	} else {
		b = append(b, r...)
	}

	return b, nil
}

// ControlType returns the [ControlType] of the data.
func (r RawControlData) ControlType() ControlType {
	if len(r) == 0 {
		return 0
	}

	return ControlType(r[0] >> 4)
}

// Length is the marshaled length of of the data, including the flag byte.
func (r RawControlData) Length() int {
	if len(r) == 0 {
		return 1
	}

	return len(r)
}

// MarshalBinary marshals the raw control data to bytes.
func (r RawControlData) MarshalBinary() ([]byte, error) {
	if len(r) == 0 {
		return []byte{0x00}, nil
	}

	return slices.Clone(r), nil
}

// UnmarshalBinary unmarshals the raw control data from bytes, including the
// flag byte.
//
// It must be given at least 1 byte.
func (r *RawControlData) UnmarshalBinary(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("needed at least 1 byte, got 0")
	}

	*r = slices.Clone(raw)
	return nil
}

// Encrypted is the common [Payload] for encrypted payload types; returned
// path, request, response and plain text messages.
//
// References:
//   - https://docs.meshcore.io/payloads/#returned-path-request-response-and-plain-text-message
type Encrypted struct {
	// Type is the type of encrypted payload.
	//
	// Note: only used for marshaling.
	Type PayloadType

	// Dst is the first byte of the destination node's public key.
	Dst byte

	// Src is the first byte of the source node's public key.
	Src byte

	// MAC is the Message Authentication Code (MAC) for the encrypted data.
	MAC MAC

	// Data is the encrypted message contents.
	Data []byte
}

// AppendBinary appends the encrypted payload to bytes.
func (e *Encrypted) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, e.Dst, e.Src)
	b = append(b, e.MAC[:]...)
	b = append(b, e.Data...)

	return b, nil
}

// Encrypted returns true.
func (e *Encrypted) Encrypted() bool {
	return true
}

// Length returns the marshaled length of the payload.
func (e *Encrypted) Length() int {
	return 4 + len(e.Data)
}

// MarshalBinary marshals the encrypted payload to bytes.
func (e *Encrypted) MarshalBinary() ([]byte, error) {
	return e.AppendBinary(make([]byte, 0, e.Length()))
}

// MarshalJSON serializes the encrypted to an [apiv1.Encrypted] structure for
// storage or transmission over the network.
func (e *Encrypted) MarshalJSON() ([]byte, error) {
	return json.Marshal(e.ToAPI())
}

// PayloadType returns the [PayloadType] for this payload.
func (e *Encrypted) PayloadType() PayloadType {
	return e.Type
}

// ToAPI converts the encrypted to an [apiv1.Encrypted] for serialization to
// storage or transmission over the network.
func (e *Encrypted) ToAPI() *apiv1.Encrypted {
	return &apiv1.Encrypted{
		Type: e.Type.String(),
		Dst:  hex.EncodeToString([]byte{e.Dst}),
		Src:  hex.EncodeToString([]byte{e.Src}),
		MAC:  e.MAC.String(),
		Data: e.Data,
	}
}

// UnmarshalBinary unmarshals the encrypted payload from bytes.
//
// It must be given at least 4 bytes.
func (e *Encrypted) UnmarshalBinary(raw []byte) error {
	if len(raw) < 4 {
		return fmt.Errorf("needed at least 4 bytes, got %d", len(raw))
	}

	e.Dst = raw[0]
	e.Src = raw[1]
	copy(e.MAC[:], raw[2:])
	e.Data = slices.Clone(raw[4:])

	return nil
}

// GroupData is a [Payload] containing encrypted structured data exchanged
// within a group.
//
// References:
//   - https://docs.meshcore.io/payloads/#group-datagram
type GroupData struct {
	// Channel is the first byte of the channels SHA256 shared key.
	Channel byte

	// MAC is the Message Authentication Code (MAC) for the encrypted data.
	MAC MAC

	// Data is the encrypted datagram contents.
	Data []byte
}

// AppendBinary appends the encrypted group datagram to bytes.
func (gd *GroupData) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, gd.Channel)
	b = append(b, gd.MAC[:]...)
	b = append(b, gd.Data...)

	return b, nil
}

// Encrypted returns true.
func (gd *GroupData) Encrypted() bool {
	return true
}

// Length returns the marshaled length of the payload.
func (gd *GroupData) Length() int {
	return 3 + len(gd.Data)
}

// MarshalBinary marshals the encrypted group datagram to bytes.
func (gd *GroupData) MarshalBinary() ([]byte, error) {
	return gd.AppendBinary(make([]byte, 0, gd.Length()))
}

// MarshalJSON serializes the group data to an [apiv1.GroupData] structure for
// storage or transmission over the network.
func (gd *GroupData) MarshalJSON() ([]byte, error) {
	return json.Marshal(gd.ToAPI())
}

// PayloadType returns the [PayloadType] for this payload.
func (gd *GroupData) PayloadType() PayloadType {
	return PayloadGroupData
}

// ToAPI converts the group data to an [apiv1.GroupData] for serialization to
// storage or transmission over the network.
func (gd *GroupData) ToAPI() *apiv1.GroupData {
	return &apiv1.GroupData{
		Channel: hex.EncodeToString([]byte{gd.Channel}),
		MAC:     gd.MAC.String(),
		Data:    gd.Data,
	}
}

// UnmarshalBinary unmarshals the encrypted group datagram from bytes.
//
// It must be given at least 3 bytes.
func (gd *GroupData) UnmarshalBinary(raw []byte) error {
	if len(raw) < 3 {
		return fmt.Errorf("needed at least 3 bytes, got %d", len(raw))
	}

	gd.Channel = raw[0]
	copy(gd.MAC[:], raw[1:])
	gd.Data = slices.Clone(raw[3:])

	return nil
}

// GroupMessage is a [Payload] containing an encrypted message sent to group
// identified by a shared key.
//
// References:
//   - https://docs.meshcore.io/payloads/#group-text-message
type GroupMessage struct {
	// Channel is the first byte of the channels SHA256 shared key.
	Channel byte

	// MAC is the Message Authentication Code (MAC) for the encrypted data.
	MAC MAC

	// Data is the encrypted message contents.
	Data []byte
}

// AppendBinary appends the encrypted group message to bytes.
func (gm *GroupMessage) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, gm.Channel)
	b = append(b, gm.MAC[:]...)
	b = append(b, gm.Data...)

	return b, nil
}

// Encrypted returns true.
func (gm *GroupMessage) Encrypted() bool {
	return true
}

// Length returns the marshaled length of the payload.
func (gm *GroupMessage) Length() int {
	return 3 + len(gm.Data)
}

// MarshalBinary marshals the encrypted group message to bytes.
func (gm *GroupMessage) MarshalBinary() ([]byte, error) {
	return gm.AppendBinary(make([]byte, 0, gm.Length()))
}

// MarshalJSON serializes the group message to an [apiv1.GroupMessage]
// structure for storage or transmission over the network.
func (gm *GroupMessage) MarshalJSON() ([]byte, error) {
	return json.Marshal(gm.ToAPI())
}

// PayloadType returns the [PayloadType] for this payload.
func (gm *GroupMessage) PayloadType() PayloadType {
	return PayloadGroupMessage
}

// ToAPI converts the group message to an [apiv1.GroupMessage] for
// serialization to storage or transmission over the network.
func (gm *GroupMessage) ToAPI() *apiv1.GroupMessage {
	return &apiv1.GroupMessage{
		Channel: hex.EncodeToString([]byte{gm.Channel}),
		MAC:     gm.MAC.String(),
		Data:    gm.Data,
	}
}

// UnmarshalBinary unmarshals the encrypted group message from bytes.
//
// It must be given at least 3 bytes.
func (gm *GroupMessage) UnmarshalBinary(raw []byte) error {
	if len(raw) < 3 {
		return fmt.Errorf("needed at least 3 bytes, got %d", len(raw))
	}

	gm.Channel = raw[0]
	copy(gm.MAC[:], raw[1:])
	gm.Data = slices.Clone(raw[3:])

	return nil
}

// Multipart is a [Payload] that has been broken down into multiple parts as it
// could not fit within a single [Packet].
type Multipart struct {
	// Remaining is the number of parts of the original payload left to
	// receive, up to a maximum of 64.
	Remaining uint8

	// Type is the type of the original payload being broken down.
	Type PayloadType

	// Data is the partial of the original payload.
	Data []byte
}

// AppendBinary appends the multipart payload to bytes.
func (m *Multipart) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, (m.Remaining<<4)|uint8(m.Type&0x0F))
	b = append(b, m.Data...)

	return b, nil
}

// Encrypted returns false.
func (m *Multipart) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the payload.
func (m *Multipart) Length() int {
	return 1 + len(m.Data)
}

// MarshalBinary marshals the multipart payload to bytes.
func (m *Multipart) MarshalBinary() ([]byte, error) {
	return m.AppendBinary(make([]byte, 0, m.Length()))
}

// MarshalJSON serializes the multipart to an [apiv1.Multipart] structure for
// storage or transmission over the network.
func (m *Multipart) MarshalJSON() ([]byte, error) {
	return json.Marshal(m.ToAPI())
}

// PayloadType returns the [PayloadType] for this payload.
func (m *Multipart) PayloadType() PayloadType {
	return PayloadMultipart
}

// ToAPI converts the multipart to an [apiv1.Multipart] for serialization to
// storage or transmission over the network.
func (m *Multipart) ToAPI() *apiv1.Multipart {
	return &apiv1.Multipart{
		Remaining: int(m.Remaining),
		Type:      m.Type.String(),
		Data:      m.Data,
	}
}

// UnmarshalBinary unmarshals the multipart payload from bytes.
//
// It must be given at least 1 byte.
func (m *Multipart) UnmarshalBinary(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("needed at least 1 byte, got 0")
	}

	m.Remaining = raw[0] >> 4
	m.Type = PayloadType(raw[0] & 0x0F)
	m.Data = slices.Clone(raw[1:])

	return nil
}

// RawPayload is a [Payload] containing raw payload data or a payload type not
// implemented or understood by this package.
type RawPayload struct {
	// Type is the type of the raw payload.
	Type PayloadType

	// Data is the raw data of the payload. If the payload requires encryption,
	// this must be performed manually.
	Data []byte
}

// AppendBinary appends the raw payload to bytes.
func (rp *RawPayload) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, rp.Data...)
	return b, nil
}

// Encrypted returns false.
func (rp *RawPayload) Encrypted() bool {
	return false
}

// Length returns the marshaled length of the payload.
func (rp *RawPayload) Length() int {
	return len(rp.Data)
}

// MarshalBinary returns the raw payload as bytes.
func (rp *RawPayload) MarshalBinary() ([]byte, error) {
	return slices.Clone(rp.Data), nil
}

// PayloadType returns the raw payload type.
func (rp *RawPayload) PayloadType() PayloadType {
	return rp.Type
}

// UnmarshalBinary sets the raw payload data to bytes.
func (rp *RawPayload) UnmarshalBinary(b []byte) error {
	rp.Data = slices.Clone(b)
	return nil
}
