// Copyright 2027 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

// Package apiv1 contains structures for MeshCore packets and payloads to be
// serialized for storage and transmission over the network.
package apiv1

import (
	"time"
)

// Packet contains the serializable version of a [meshcore.Packet].
type Packet struct {
	// Version is the version of the MeshCore protocol contained within the
	// packet.
	//
	// As of writing, only version 1 is defined.
	Version int `json:"version"`

	// Type is the type of payload contained in the packet.
	Type string `json:"type,omitempty"`

	// Route is the type of mesh routing required by the packet.
	Route string `json:"route"`

	// Scope is set for transport flood and transport direct packets and
	// calculated from the region scope.
	Scope string `json:"scope,omitempty"`

	// Hash is the size of the path hash, either 1, 2 or 3, in bytes.
	Hash int `json:"hash"`

	// Hops are the nodes this packet has traversed, up to 64.
	Hops []string `json:"hops,omitempty"`

	// Encrypted is set to true when the packet contains an encrypted payload.
	Encrypted bool `json:"encrypted"`

	// Payload is the contents of the packet, which may be omitted if the
	// packet was empty or invalid.
	Payload *Payload `json:"payload,omitempty"`

	// Decrypted is the contents of the packet if it was able to be decrypted.
	Decrypted *Payload `json:"decrypted,omitempty"`

	// SNR is the Signal to Noise Ratio observed while receiving the packet,
	// where available.
	SNR float64 `json:"snr,omitzero"`

	// RSSI is the Received Signal Strength Indication observed while receiving
	// this packet, where available.
	RSSI int `json:"rssi,omitzero"`
}

// Payload is a union of all the serializable payload structures in this
// package, only one field should ever be present.
type Payload struct {
	// Ack is set when the packet contains an Ack payload.
	Ack *Ack `json:"ack,omitempty"`

	// Advert is set when the packet contains an Advert payload.
	Advert *Advert `json:"advert,omitempty"`

	// AnonRequest is set when the packet contains an AnonRequest payload.
	AnonRequest *AnonRequest `json:"anon_request,omitempty"`

	// Control is set when the packet contains a Control payload.
	Control *Control `json:"control,omitempty"`

	// Datagram is set when the packet contains a decrypted GroupData payload.
	Datagram *Datagram `json:"datagram,omitempty"`

	// Encrypted is set when the packet contains an encrypted Request,
	// Response, Message or Returned Path payload.
	Encrypted *Encrypted `json:"encrypted,omitempty"`

	// GroupData is set when the packet contains a GroupData payload.
	GroupData *GroupData `json:"group_data,omitempty"`

	// GroupMessage is set when the packet contains a GroupMessage payload.
	GroupMessage *GroupMessage `json:"group_message,omitempty"`

	// Message is set when the packet contains a decrypted Message payload.
	Message *Message `json:"message,omitempty"`

	// Multipart is set when the packet contains a Multipart payload.
	Multipart *Multipart `json:"multipart,omitempty"`

	// Path is set when the packet contains a decrypted Returned Path payload.
	Path *Path `json:"path,omitempty"`

	// Raw is set when the packet contains a payload that is not supported or
	// not implemented yet.
	Raw []byte `json:"raw,omitempty"`

	// Request is set when the packet contains a decrypted Request payload.
	Request *Request `json:"request,omitempty"`

	// Response is set when the packet contains a decrypted Response payload.
	Response *Response `json:"response,omitempty"`
}

// Ack contains the serializable version of a [meshcore.Ack].
type Ack struct {
	// Checksum is a CRC calculation of the message timestamp, text and sender
	// public key.
	Checksum int `json:"checksum"`
}

// Advert contains the serializable version of a [meshcore.Advert].
type Advert struct {
	// PublicKey is the Ed25519 public key that identifies the node.
	PublicKey string `json:"public_key"`

	// Timestamp is the time of the advertisement relative to the node's clock.
	Timestamp time.Time `json:"timestamp"`

	// Signature is the Ed25519 signature of the public key, timestamp and app
	// data.
	Signature string `json:"signature"`

	// Type is the type of node that send the advertisement.
	Type string `json:"type,omitempty"`

	// Latitude is the geographic latitude of the node, zero if not set.
	Latitude float64 `json:"latitude,omitempty"`

	// Longitude is the geographic longitude of the node, zero if not set.
	Longitude float64 `json:"longitude,omitempty"`

	// Name is the user-defined name of the node, empty if not set.
	Name string `json:"name,omitempty"`

	// Verified is true if the if signature can be verified using the public
	// key.
	Verified bool `json:"verified"`
}

// AnonRequest contains the serializable version of a [meshcore.AnonRequest].
type AnonRequest struct {
	// Dst is the first byte of the destination node's public key.
	Dst string `json:"dst"`

	// PublicKey is the full public key of the sender node.
	PublicKey string `json:"public_key"`

	// MAC is the Message Authentication Code (MAC) for the encrypted data.
	MAC string `json:"mac"`

	// Data is the encrypted message contents.
	Data []byte `json:"data"`
}

// Control contains the serializable version of a [meshcore.Control].
//
// Note: only one data-specific field will be present in the serialized
// structure.
type Control struct {
	// Type is the type of control data in the payload.
	Type string `json:"type,omitempty"`

	// DiscoverRequest is set when the control payload contains a
	// [meshcore.DiscoverRequest].
	DiscoverRequest *DiscoverRequest `json:"discover_request,omitempty"`

	// DiscoverResponse is set when the control payload contains a
	// [meshcore.DiscoverResponse].
	DiscoverResponse *DiscoverResponse `json:"discover_response,omitempty"`

	// Data contains the raw control data if it is an unknown type.
	Data []byte `json:"data,omitempty"`
}

// Datagram contains the serializable version of a [meshcore.Datagram].
type Datagram struct {
	// Type is type of datagram.
	Type string `json:"type"`

	// Data is the plaintext contents of the database.
	Data []byte `json:"data"`
}

// DiscoverRequest contains the serializable version of a
// [meshcore.DiscoverRequest].
type DiscoverRequest struct {
	// PrefixOnly is the only flag defined for this data type.
	PrefixOnly bool `json:"prefix_only"`

	// TypeFilter filters the advertisement type of the request.
	TypeFilter string `json:"type_filter"`

	// Tag is a randomly generated value to correlate the response.
	Tag int `json:"tag"`

	// Since is an optional timestamp relative to the sender.
	Since *time.Time `json:"since,omitempty"`
}

// DiscoverResponse contains the serializable version of a
// [meshcore.DiscoverResponse].
type DiscoverResponse struct {
	// Type is the type of node that replied to the advertisement.
	Type string `json:"type"`

	// SNR is the observed signal-to-noise ratio.
	SNR float64 `json:"snr"`

	// Tag is the randomly generated value from the request.
	Tag int `json:"tag"`

	// Prefix is true if the public key contains only the 8-byte prefix.
	Prefix bool `json:"prefix"`

	// PublicKey is the responding node's public key (or prefix).
	PublicKey string `json:"public_key"`
}

// Encrypted contains the serializable version of a [meshcore.Encrypted].
type Encrypted struct {
	// Type is the type of encrypted payload.
	Type string `json:"type"`

	// Dst is the first byte of the destination node's public key.
	Dst string `json:"dst"`

	// Src is the first byte of the source node's public key.
	Src string `json:"src"`

	// MAC is the Message Authentication Code (MAC) for the encrypted data.
	MAC string `json:"mac"`

	// Data is the encrypted message contents.
	Data []byte `json:"data"`
}

// GroupData contains the serializable version of a [meshcore.GroupData].
type GroupData struct {
	// Channel is the first byte of the channels SHA256 shared key.
	Channel string `json:"channel"`

	// MAC is the Message Authentication Code (MAC) for the encrypted data.
	MAC string `json:"mac"`

	// Data is the encrypted datagram contents.
	Data []byte `json:"data"`
}

// GroupMessage contains the serializable version of a [meshcore.GroupMessage].
type GroupMessage struct {
	// Channel is the first byte of the channels SHA256 shared key.
	Channel string `json:"channel"`

	// MAC is the Message Authentication Code (MAC) for the encrypted data.
	MAC string `json:"mac"`

	// Data is the encrypted message contents.
	Data []byte `json:"data"`
}

// Message contains the serializable version of a [meshcore.Message].
type Message struct {
	// Group configures if this message was sent to a single node or a channel.
	Group bool `json:"group"`

	// Timestamp is the time the message was sent at, relative to the sending
	// node's clock.
	Timestamp time.Time `json:"timestamp"`

	// Type is the type of plaintext message.
	Type string `json:"type"`

	// Attempt is the number of attempts to send this message, up to 4.
	Attempt uint8 `json:"attempt"`

	// Content is the plaintext message itself.
	//
	// Note: for group messages, the content is usually formatted:
	//
	//	<sender name>: <message>
	//
	// although be aware the sender name is unauthenticated.
	Content string `json:"content"`
}

// Multipart is the serializable version of a [meshcore.Multipart].
type Multipart struct {
	// Remaining is the number of parts of the original payload left to
	// receive, up to a maximum of 64.
	Remaining int `json:"remaining"`

	// Type is the type of the original payload being broken down.
	Type string `json:"type"`

	// Data is the partial of the original payload.
	Data []byte `json:"data"`
}

// Path is the serializable version of [meshcore.Path].
type Path struct {
	// Hops are the 1-byte hashes of each hop the original path request took.
	Hops []string `json:"hops"`

	// Extra optionally contains a bundled payload included with the returned
	// path.
	Extra *Payload `json:"extra,omitempty"`
}

// Request is the serializable version of [meshcore.Request].
type Request struct {
	// Timestamp is the time the request was sent at, relative to the sending
	// node's clock.
	Timestamp time.Time `json:"timestamp"`

	// Type is the type of plaintext request.
	Type string `json:"type"`

	// Data is the plaintext contents of the request.
	Data *RequestData `json:"data,omitempty"`
}

// RequestData is a union of all the serializable request structures in this
// package, only one field should ever be present.
type RequestData struct {
	// Raw is set when the request contains a data type that is not supported
	// or not implemented yet.
	Raw []byte `json:"raw,omitempty"`
}

// Response is the serializable version of [meshcore.Response].
type Response struct {
	// Data is the plaintext body of the response.
	Data []byte `json:"data"`
}
