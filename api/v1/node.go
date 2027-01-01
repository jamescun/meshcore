// Copyright 2027 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package apiv1

// Node contains the configuration required to initialize a local or remote
// [meshcore.Node], based on the availability of a private key.
type Node struct {
	// Type is the type of node to configure, one of:
	//
	//   - chat or companion
	//   - repeater
	//   - room or room_server
	//   - sensor
	//
	// any other values will return an error.
	Type string `json:"type"`

	// Name is the optional identity of the node contains in advertisements.
	Name string `json:"name,omitempty"`

	// Latitude optionally configures the latitude of the node.
	Latitude float64 `json:"latitude,omitzero"`

	// Longitude optionally configures the longitude of the node.
	Longitude float64 `json:"longitude,omitzero"`

	// PublicKey is the hex-encoded public key of the node, as advertised to
	// the network.
	PublicKey string `json:"public_key"`

	// PrivateKey is the hex-encoded private key of the node, this is only
	// required when configuring a local node.
	PrivateKey string `json:"private_key,omitempty"`
}
