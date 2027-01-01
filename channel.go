// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
)

var (
	// ErrChannelMismatch is returned when attempting to decrypt a [GroupData]
	// or [GroupMessage] payload with a [Channel] but the channel hash bytes
	// do not match.
	ErrChannelMismatch = errors.New("mismatched channel hash")

	// ErrUnknownChannel is returned when attempting to decrypt a [GroupData]
	// or [GroupMessage] payload using [Channels] but none of the configured
	// [Channel] could decrypt it.
	ErrUnknownChannel = errors.New("payload from unknown channel")
)

// Channel contains the configuration for a public, hashtag or private group
// messaging channel.
//
// A channel is directly comparable with another using the == operator.
type Channel struct {
	name   string
	hash   byte
	secret SharedSecret
}

// Hashtag initializes a new hashtag [Channel] with the channel hash and
// shared secret derived from the name of the channel.
//
// If the name does not have the # prefix, it will be prepended. This will
// panic if given an empty channel name.
func Hashtag(name string) (ch Channel) {
	if len(name) == 0 {
		panic("hashtag channel name cannot be empty")
	} else if name[0] != '#' {
		name = "#" + name
	}

	ch.name = name

	// generate initial SHA-256 sum for pre-shared key.
	sum := sha256.Sum256([]byte(name))
	copy(ch.secret[:], sum[:16])

	// generate SHA-256 sum of pre-shared key for channel hash.
	sum = sha256.Sum256(sum[:16])
	ch.hash = sum[0]

	return
}

// Private initializes a new private [Channel] with the channel hash derived
// from the name of the channel and given [SharedSecret].
//
// This will panic if given an empty channel name.
func Private(name string, secret SharedSecret) (ch Channel) {
	if len(name) == 0 {
		panic("hashtag channel name cannot be empty")
	}

	ch.name = name
	copy(ch.secret[:], secret[:16])

	// generate SHA-256 sum of pre-shared key for channel hash.
	sum := sha256.Sum256(secret[:16])
	ch.hash = sum[0]

	return
}

// Public returns a [Channel] configured for the default public channel, with a
// well-known pre-shared key, which is known to all nodes on the network.
func Public() Channel {
	return Channel{
		name: "Public",
		hash: 0x11,
		secret: SharedSecret{
			0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed,
			0xba, 0xa1, 0x15, 0xcd, 0x72,
		},
	}
}

// Name returns the name of the channel.
func (c Channel) Name() string {
	return c.name
}

// Hash returns the hash byte used for matching packets to a channel
// configuration.
func (c Channel) Hash() byte {
	return c.hash
}

// IsZero returns true if channel is the zero value.
func (c Channel) IsZero() bool {
	return c.name == "" && c.hash == 0x00 && c.secret.IsZero()
}

// DecryptDatagram is used to decrypt an encrypted [GroupData] using the
// configured channel shared secret, returning the decrypted [Datagram], or an
// error.
//
// If the channel hashes do not match, [ErrChannelMismatch] is returned. This
// may occur when two configured channels share the same hash, and the other
// should be attempted.
func (c Channel) DecryptDatagram(gd *GroupData) (*Datagram, error) {
	if c.hash != gd.Channel {
		return nil, fmt.Errorf("%w, expected channel 0x%02X, got 0x%02X", ErrChannelMismatch, c.hash, gd.Channel)
	}

	payload, err := c.secret.Decrypt(PayloadGroupData, gd.MAC, gd.Data)
	if err != nil {
		return nil, err
	}

	msg, ok := payload.(*Datagram)
	if !ok {
		return nil, fmt.Errorf("expected Datagram payload, got %T", payload)
	}

	return msg, nil
}

// DecryptMessage is used to decrypt an encrypted [GroupMessage] using the
// configured channel shared secret, returning the decrypted [Message], or an
// error.
//
// If the channel hashes do not match, [ErrChannelMismatch] is returned. This
// may occur when two configured channels share the same hash, and the other
// should be attempted.
func (c Channel) DecryptMessage(gm *GroupMessage) (*Message, error) {
	if c.hash != gm.Channel {
		return nil, fmt.Errorf("%w, expected channel 0x%02X, got 0x%02X", ErrChannelMismatch, c.hash, gm.Channel)
	}

	payload, err := c.secret.Decrypt(PayloadGroupMessage, gm.MAC, gm.Data)
	if err != nil {
		return nil, err
	}

	msg, ok := payload.(*Message)
	if !ok {
		return nil, fmt.Errorf("expected Message payload, got %T", payload)
	}

	return msg, nil
}

// EncryptDatagram is used to encrypt a plaintext [Datagram] using the
// configured channel hash and shared secret.
func (c Channel) EncryptDatagram(msg *Datagram) (*GroupData, error) {
	mac, data, err := c.secret.Encrypt(msg)
	if err != nil {
		return nil, err
	}

	return &GroupData{
		Channel: c.hash,
		MAC:     mac,
		Data:    data,
	}, nil
}

// EncryptMessage is used to encrypt a plaintext [Message] using the configured
// channel hash and shared secret.
func (c Channel) EncryptMessage(msg *Message) (*GroupMessage, error) {
	mac, data, err := c.secret.Encrypt(msg)
	if err != nil {
		return nil, err
	}

	return &GroupMessage{
		Channel: c.hash,
		MAC:     mac,
		Data:    data,
	}, nil
}

func (c Channel) String() string {
	const charset = "0123456789abcdef"

	var s strings.Builder

	s.WriteString("Channel(0x")
	s.WriteByte(charset[c.hash>>4])
	s.WriteByte(charset[c.hash&0x0F])
	s.WriteString(", ")
	s.WriteString(c.name)
	s.WriteString(")")

	return s.String()
}

// Channels is a collection of [Channel] known to the client to be retrieved
// by channel hash and attempt decryption of encrypted group payloads.
type Channels []Channel

// DecryptDatagram attempts to decrypt a [GroupData] using all [Channel]
// configured in [Channels] with a matching hash, returning the first
// successfully decrypted payload and the [Channel] it came from.
//
// If decryption was unsuccessful, [ErrUnknownChannel] is returned.
func (cs Channels) DecryptDatagram(gd *GroupData) (Channel, *Datagram, error) {
	for _, c := range cs {
		if c.hash == gd.Channel {
			msg, err := c.DecryptDatagram(gd)
			if err != nil {
				// error during decryption, attempt another channel.
				continue
			}

			return c, msg, nil
		}
	}

	return Channel{}, nil, ErrUnknownChannel
}

// DecryptMessage attempts to decrypt a [GroupMessage] using all [Channel]
// configured in [Channels] with a matching hash, returning the first
// successfully decrypted payload and the [Channel] it came from.
//
// If decryption was unsuccessful, [ErrUnknownChannel] is returned.
func (cs Channels) DecryptMessage(gm *GroupMessage) (Channel, *Message, error) {
	for _, c := range cs {
		if c.hash == gm.Channel {
			msg, err := c.DecryptMessage(gm)
			if err != nil {
				// error during decryption, attempt another channel.
				continue
			}

			return c, msg, nil
		}
	}

	return Channel{}, nil, ErrUnknownChannel
}

// GetByHash retrieves all [Channel] with a matching channel hash, or nil if
// there are no matches.
func (cs Channels) GetByHash(hash byte) (result []Channel) {
	for _, c := range cs {
		if c.hash == hash {
			result = append(result, c)
		}
	}

	return
}

// GetByName returns the first [Channel] with the given channel name, or false
// if not found.
func (cs Channels) GetByName(name string) (Channel, bool) {
	if len(name) == 0 {
		return Channel{}, false
	} else if name[0] != '#' {
		name = "#" + name
	}

	for _, c := range cs {
		if c.name == name {
			return c, true
		}
	}

	return Channel{}, false
}
