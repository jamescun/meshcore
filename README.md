# MeshCore

This package contains a pure Go implementation of the [MeshCore](https://meshcore.io/) protocol, including clients for operating a MeshCore device using CLI commands or the [KISS Modem Protocol](https://blog.meshcore.io/2026/08/27/kiss-modem-intro).


## Packages

### meshcore

[![Go Reference](https://pkg.go.dev/badge/go.jamescun.com/meshcore.svg)](https://pkg.go.dev/go.jamescun.com/meshcore)

```sh
go get -u go.jamescun.com/meshcore
```

The [meshcore](https://pkg.go.dev/go.jamescun.com/meshcore) package implements encoders and decoders for the [packet](https://docs.meshcore.io/packet_format/) and [payload](https://docs.meshcore.io/payloads/) used by MeshCore.


### kiss

[![Go Reference](https://pkg.go.dev/badge/go.jamescun.com/meshcore/kiss.svg)](https://pkg.go.dev/go.jamescun.com/meshcore/kiss)

```sh
go get -u go.jamescun.com/meshcore/kiss
```

The [kiss](https://pkg.go.dev/go.jamescun.com/meshcore/kiss) package implements the [KISS Modem Protocol](https://docs.meshcore.io/kiss_modem_protocol/#radio-parameters-setradio-radio-response), used to directly operate a radio running the MeshCore KISS Radio Modem firmware and interact with raw Meshcore packets and payloads.

It can connect to the device using a serial port or over the network.

#### Example

Below is an example of opened the USB serial device of a Heltec V4 flashed with the MeshCore KISS Radio Modem firmware, sending a single packet and logging all received packets.

_*Note*: error checking is omitted for brevity._

```go
package main

import (
	"context"
	"fmt"
	"time"

	"go.jamescun.com/meshcore"
	"go.jamescun.com/meshcore/kiss"
)

func main() {
	ctx := context.Background()

	// open the USB serial device with up to 16 buffered packets.
	client, _ := kiss.Open("/dev/ttyACM0", 16)
	defer client.Close()

	// get the identity of the radio, which includes it's public key.
	identity, _ := client.GetIdentity()

	// send a single packet containing a node advertisement.
	done, _ := kiss.Send(ctx, &meshcore.Packet{
		Route:   meshcore.RouteTransportFlood,
		Hash:    3,
		Payload: &meshcore.Advert{
			PublicKey: identity.PublicKey,
			Timestamp: time.Now(),
			Signature: [64]byte{/*... signing payloads not implemented yet ...*/},
			AppData: meshcore.AppData{
				NodeType: meshcore.NodeChat,
				Name: "My Companion Node",
			},
		},
	})

	fmt.Printf("send: success=%t\n", done.OK)

	// loop over incoming packets, printing them as they are received.
	for frame := range client.Frames() {
		if frame.Err != nil {
			fmt.Printf("receive: error receiving frame: %s\n", frame.Err)
			continue
		}

		fmt.Printf(
			"received: route=%s type=%s hash=%d-byte, snr=%.2f rssi=%d\n",
			frame.Packet.Route, frame.Packet.Payload.PayloadType(), frame.Packet.Hash,
			frame.SNR, frame.RSSI,
		)
	}
}
```


## Tools

### meshwatch

![meshwatch](docs/img/meshwatch.png)

```sh
go install go.jamescun.com/meshcore/cmd/meshwatch@latest
```

meshwatch is a command-line utility that connects to a device running the [MeshCore KISS Radio Modem](https://blog.meshcore.io/2026/08/27/kiss-modem-intro) firmware, and decodes and logs every MeshCore packet observed.

[Read More](cmd/meshwatch/README.md).
