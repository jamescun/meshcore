// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package meshcore

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	apiv1 "go.jamescun.com/meshcore/api/v1"
)

var (
	// ErrNoPrivateKey is returned when attempting a signing or encryption
	// method on a [Node] which has no [PrivateKey] configured.
	ErrNoPrivateKey = errors.New("no private key")

	// ErrPublicKeyMismatch is returned when initializing a [Node] with public
	// and private key, but they are not matched to each other.
	ErrPublicKeyMismatch = errors.New("public key mismatch")

	// ErrUnknownNode is returned when attempting to decrypt an [Encrypted]
	// payload using [Nodes], but there was no local [Node] configured for the
	// destination hash.
	ErrUnknownNode = errors.New("unknown node")

	// ErrUnknownSender is returned when attempting to decrypt an [Encrypted]
	// payload using [Nodes], but there was no remote [Node] configured for the
	// source hash.
	ErrUnknownSender = errors.New("unknown sender")

	// ErrUnknownEncryptionKey is returned when attempting to decrypt an
	// [Encrypted] using [Nodes], but not pair of local to remote [Node] could
	// successfully decrypt it.
	ErrUnknownEncryptionKey = errors.New("unknown encryption key")
)

// Node contains the configuration for a node on the MeshCore network, either a
// local node containing a private key for signing and decryption, or only a
// public key for verification and encryption.
type Node struct {
	node       NodeType
	name       string
	latitude   float64
	longitude  float64
	publicKey  PublicKey
	privateKey PrivateKey
	updated    time.Time
}

// LocalNode initializes a new local [Node] containing it's [NodeType], name,
// optional latitude and longitude, and [PrivateKey].
//
// This will panic if given a zero value private key.
func LocalNode(nt NodeType, name string, lat, lon float64, key PrivateKey) *Node {
	if key.IsZero() {
		panic("local node private key cannot be zero")
	}

	return &Node{
		node:       nt,
		name:       name,
		latitude:   lat,
		longitude:  lon,
		privateKey: key,
		publicKey:  key.PublicKey(),
	}
}

// NodeFromConfig initializes a new local or remove [Node] configured by the
// [apiv1.Node] configuration structure.
func NodeFromConfig(cfg *apiv1.Node) (*Node, error) {
	if cfg == nil {
		return nil, fmt.Errorf("node config cannot be nil")
	}

	n := &Node{
		name:      cfg.Name,
		latitude:  cfg.Latitude,
		longitude: cfg.Longitude,
	}

	var err error
	n.node, err = ParseNodeType(cfg.Type)
	if err != nil {
		return nil, err
	}

	if cfg.PrivateKey != "" {
		n.privateKey, err = ParsePrivateKey(cfg.PrivateKey)
		if err != nil {
			return nil, err
		}
	}

	if cfg.PublicKey == "" && cfg.PrivateKey != "" {
		// no public key given, derive from private key if parsed.
		n.publicKey = n.privateKey.PublicKey()
	} else {
		n.publicKey, err = ParsePublicKey(cfg.PublicKey)
		if err != nil {
			return nil, err
		}
	}

	if cfg.PrivateKey != "" {
		if n.privateKey.PublicKey() != n.publicKey {
			return nil, ErrPublicKeyMismatch
		}
	}

	return n, nil
}

// RemoteNode initializes a new remote [Node] containing it's [NodeType], name
// and [PublicKey]. The name, latitude and longitude may be updated laster
// after an [Advert] for it is received.
//
// This will panic if given a zero value public key.
func RemoteNode(nt NodeType, name string, key PublicKey) *Node {
	if key.IsZero() {
		panic("remote node public key cannot be zero")
	}

	return &Node{
		node:      nt,
		name:      name,
		publicKey: key,
	}
}

// Advert is used to generate a signed [Advert] to be broadcast to the MeshCore
// network to advertise the nodes existence.
//
// [ErrNoPrivateKey] is returned if this is not a local node.
func (n *Node) Advert() (*Advert, error) {
	if n.privateKey.IsZero() {
		return nil, ErrNoPrivateKey
	}

	advert := &Advert{
		PublicKey: n.publicKey,
		Timestamp: timeNow(),
		AppData: AppData{
			Type:      n.node,
			Latitude:  n.latitude,
			Longitude: n.longitude,
			Name:      n.name,
		},
		Verified: true,
	}

	var err error
	advert.Signature, err = n.privateKey.Sign(advert)
	if err != nil {
		return nil, err
	}

	return advert, nil
}

// Decrypt a [Request], [Response], [Message] or [Path] for the configured
// [Node] from the given [PublicKey], returning the decrypted [Payload].
//
// Note: this method will generate the derived [SharedSecret] each invocation,
// consider generating this separately and caching it.
func (n *Node) Decrypt(pub PublicKey, enc *Encrypted) (Payload, error) {
	secret, err := DeriveSharedSecret(n.privateKey, pub)
	if err != nil {
		return nil, fmt.Errorf("could not derive secret between 0x%02X and 0x%02X: %w", n.publicKey[0], pub[0], err)
	}

	return secret.Decrypt(enc.Type, enc.MAC, enc.Data)
}

// Encrypt a [Request], [Response], [Message] or [Path] for the configured
// [Node] to the given [PublicKey], returning an [Encrypted] payload.
//
// An error is returned if the payload is not one of the above types.
func (n *Node) Encrypt(pub PublicKey, payload Payload) (*Encrypted, error) {
	enc := &Encrypted{
		Dst: pub[0],
		Src: n.publicKey[0],
	}

	switch payload := payload.(type) {
	case *Message:
		enc.Type = PayloadMessage
	case *Path:
		enc.Type = PayloadPath
	case *Request:
		enc.Type = PayloadRequest
	case *Response:
		enc.Type = PayloadResponse

	default:
		return nil, fmt.Errorf("cannot encrypt %T for node", payload)
	}

	secret, err := DeriveSharedSecret(n.privateKey, pub)
	if err != nil {
		return nil, err
	}

	enc.MAC, enc.Data, err = secret.Encrypt(payload)
	if err != nil {
		return nil, err
	}

	return enc, nil
}

// Hash returns the 1-byte hash used to identify this node in messages.
func (n *Node) Hash() byte {
	return n.publicKey[0]
}

// Hop returns the 3-byte [Hop] associated with the node.
func (n *Node) Hop() Hop {
	hop := Hop{len: 3}
	copy(hop.hash[:], n.publicKey[:])

	return hop
}

// Local returns true if this is a locally operated node containing a private
// key for signing and decryption.
func (n *Node) Local() bool {
	return !n.privateKey.IsZero()
}

// Location returns the latitude and longitude of the node, or false if not
// configured.
func (n *Node) Location() (lat, lon float64, ok bool) {
	if n.latitude != 0 && n.longitude != 0 {
		return n.latitude, n.longitude, true
	}

	return
}

// Name returns the name configured for this node.
func (n *Node) Name() string {
	return n.name
}

// PublicKey returns the [PublicKey] associated with the node.
func (n *Node) PublicKey() PublicKey {
	return n.publicKey
}

// Type returns the [NodeType] configured for the node.
func (n *Node) Type() NodeType {
	return n.node
}

// SharedSecret is used to derive a [SharedSecret] from the nodes private key
// and a recipients [PublicKey].
//
// [ErrNoPrivateKey] is returned if this is not a local node.
func (n *Node) SharedSecret(pub PublicKey) (SharedSecret, error) {
	if n.privateKey.IsZero() {
		return SharedSecret{}, ErrNoPrivateKey
	}

	return DeriveSharedSecret(n.privateKey, pub)
}

// Sign cryptographically signs the given [Signable] [Payload] with the nodes
// private key, returning the resulting [Signature].
//
// [ErrNoPrivateKey] is returned if this is not a local node.
func (n *Node) Sign(payload Signable) (Signature, error) {
	if n.privateKey.IsZero() {
		return Signature{}, ErrNoPrivateKey
	}

	return n.privateKey.Sign(payload)
}

func (n *Node) String() string {
	var s strings.Builder

	s.WriteString("Node(")

	if n.privateKey.IsZero() {
		s.WriteString("remote ")
	} else {
		s.WriteString("local ")
	}

	s.WriteString(n.Type().String())
	s.WriteString(": ")
	s.WriteString(n.name)
	s.WriteString(", 0x")
	s.WriteString(n.PublicKey().String())
	s.WriteString(")")

	return s.String()
}

// Update updates the node based on a received advertisement, returning if the
// update was applied.
//
// This method may only be used to update remote nodes, and will disregard
// adverts whose signature could not be verified, and adverts whose timestamp
// is after the existing value.
func (n *Node) Update(advert *Advert) bool {
	if !n.privateKey.IsZero() {
		// cannot update the local node through advert.
		return false
	} else if advert == nil || !advert.Verified {
		// advert nil or signature was not verified.
		return false
	} else if n.publicKey != advert.PublicKey {
		// mismatched node public key to advert public key.
		return false
	}

	if advert.Timestamp.After(n.updated) {
		if advert.AppData.Type != 0 {
			n.node = advert.AppData.Type

			if advert.AppData.Name != "" {
				n.name = advert.AppData.Name
			}

			n.latitude = advert.AppData.Latitude
			n.longitude = advert.AppData.Longitude
		}

		n.updated = advert.Timestamp
	}

	return false
}

// Verify returns true if the given [Signature] is valid for the given
// [Signable] [Payload] using the nodes public key.
func (n *Node) Verify(payload Signable, sig Signature) (bool, error) {
	return n.publicKey.Verify(payload, sig)
}

// Nodes is a collection of [Node] known to the system, either configured
// locally, or built through contacts and advertisements.
//
// It is not safe for concurrent use.
type Nodes []*Node

// Decrypt is used to attempt to decrypt an [Encrypted] payload using the local
// [Node] configured in [Nodes], returning the destination and source [Node]
// that successfully decrypted the payload and the payload itself.
//
// If the source hash does not match any configured [Node], [ErrUnknownSender]
// is returned; if the destination hash does not match any local [Node],
// [ErrUnknownNode] is returned.
func (ns Nodes) Decrypt(encrypted *Encrypted) (dst, src *Node, payload Payload, err error) {
	dstList := ns.getLocalByHash(encrypted.Dst)
	if len(dstList) == 0 {
		err = fmt.Errorf("%w 0x%02X", ErrUnknownNode, encrypted.Dst)
		return
	}

	srcList := ns.GetByHash(encrypted.Src)
	if len(srcList) == 0 {
		err = fmt.Errorf("%w 0x%02X", ErrUnknownSender, encrypted.Src)
		return
	}

	for _, dst = range dstList {
		for _, src = range srcList {
			payload, err = dst.Decrypt(src.publicKey, encrypted)
			if err != nil {
				// payload was not encrypted between these peers, ignore
				continue
			}

			return
		}
	}

	err = fmt.Errorf(
		"could not decrypt payload between local 0x%02X and remote 0x%02X: %w",
		encrypted.Dst, encrypted.Src, ErrUnknownEncryptionKey,
	)
	return
}

// GetByHash returns all the [Node] in [Nodes] whose [PublicKey] is a partial
// for a hash byte, if any.
func (ns Nodes) GetByHash(hash byte) (nodes Nodes) {
	for _, n := range ns {
		if n.publicKey[0] == hash {
			nodes = append(nodes, n)
		}
	}

	return
}

// GetByHop returns all the [Node] in [Nodes] whose [PublicKey] is a partial
// for a [Hop] hash, if any.
func (ns Nodes) GetByHop(hop Hop) (nodes Nodes) {
	for _, n := range ns {
		if bytes.Equal(n.publicKey[:hop.len], hop.hash[:hop.len]) {
			nodes = append(nodes, n)
		}
	}

	return
}

// GetByName returns the first [Node] in [Nodes] identified by the given name,
// or nil if not found.
func (ns Nodes) GetByName(name string) *Node {
	for _, n := range ns {
		if n.name == name {
			return n
		}
	}

	return nil
}

// GetByPublicKey returns the first [Node] in [Nodes] identified by the given
// [PublicKey], or nil if not found.
func (ns Nodes) GetByPublicKey(pub PublicKey) *Node {
	for _, n := range ns {
		if n.publicKey == pub {
			return n
		}
	}

	return nil
}

// Update initializes a remote [Node] from an [Advert] and appends it to
// [Nodes], or replaces an existing entry if it already exists, returning if
// the update was applied.
//
// This method will disregard adverts whose signature could not be verified,
// and adverts whose timestamp is after the existing value.
func (ns *Nodes) Update(advert *Advert) bool {
	if advert == nil || !advert.Verified {
		return false
	}

	// check if a previous node exists with the same public key, replace.
	for _, n := range *ns {
		if n.publicKey == advert.PublicKey {
			return n.Update(advert)
		}
	}

	// no previously observed node, append.
	*ns = append(*ns, &Node{
		node:      advert.AppData.Type,
		name:      advert.AppData.Name,
		latitude:  advert.AppData.Latitude,
		longitude: advert.AppData.Longitude,
		publicKey: advert.PublicKey,
		updated:   advert.Timestamp,
	})

	// sort by public key.
	slices.SortFunc(*ns, func(a, b *Node) int {
		return bytes.Compare(a.publicKey[:], b.publicKey[:])
	})

	return true
}

// DeleteBefore removes all remote [Node] from [Nodes] whose last updated
// timestamp is before the given timestamp.
func (ns *Nodes) DeleteBefore(before time.Time) {
	for i := 0; i < len(*ns); i++ {
		if !(*ns)[i].Local() && (*ns)[i].updated.Before(before) {
			*ns = slices.Delete(*ns, i, i+1)
			i--
		}
	}
}

func (ns Nodes) getLocalByHash(hash byte) (nodes Nodes) {
	for _, n := range ns {
		if n.publicKey[0] == hash && n.Local() {
			nodes = append(nodes, n)
		}
	}

	return
}
