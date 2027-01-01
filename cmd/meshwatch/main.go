// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

// meshwatch is a utility that listens for MeshCore packets from a device
// running the MeshCore KISS Radio Modem firmware and logs them to the console.
package main

import (
	_ "embed"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"go.jamescun.com/meshcore"
	"go.jamescun.com/meshcore/internal/cli"
	"go.jamescun.com/meshcore/kiss"

	"go.bug.st/serial"
)

const usage = `meshwatch v%s - listen for MeshCore packets with KISS Radio Modem.
usage: meshwatch --device <modem> [options...]

OPTIONS:
  --help             show usage information.
  --channels <list>  comma delimited list hashtag channels to decrypt.
  --device   <path>  path to serial or USB serial device (use ? for list).
  --regions  <list>  comma delimited list of regions to identify.
  --version          show version information.

ENVIRONMENT:
  NO_COLOR=<any>  force disable colored output.

EXAMPLES:
  meshwatch --device /dev/ttyACM0 --channels scotland --regions sco,gla

NOTES:
  The Public channel is always configured, even when --channels is not
  specified.
`

var (
	// version and commit embedded at build time using linker flags.
	version = "0.0"
	commit  = "main"

	//go:embed packet.tpl
	packet string
)

// body is the data passed to each rendered template.
type body struct {
	*kiss.Frame

	Type    string
	Dst     *meshcore.Node
	Src     *meshcore.Node
	Region  *meshcore.Region
	Channel *meshcore.Channel
	At      time.Time
}

func run(stdout, stderr io.Writer, devicePath, channelList, regionList string, color bool) error {
	if devicePath == "" {
		return fmt.Errorf("usage: meshwatch --device <modem>")
	} else if devicePath == "?" {
		ports, err := serial.GetPortsList()
		if err != nil {
			return fmt.Errorf("could not list serial ports: %w", err)
		} else if len(ports) == 0 {
			return fmt.Errorf("no serial ports found")
		}

		for _, port := range ports {
			fmt.Println(port)
		}

		return nil
	}

	channels := meshcore.Channels{
		meshcore.Public(),
	}

	for name := range strings.SplitSeq(channelList, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}

		channel := meshcore.Hashtag(name)
		_, err := fmt.Fprintf(stderr, "configured channel %s (0x%02x)\n", channel.Name(), channel.Hash())
		if err != nil {
			return err
		}

		channels = append(channels, channel)
	}

	regions := meshcore.Regions{}

	for name := range strings.SplitSeq(regionList, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}

		region := meshcore.NewRegion(name)
		_, err := fmt.Fprintf(stderr, "configured region %s\n", region.Name())
		if err != nil {
			return err
		}

		regions = append(regions, region)
	}

	nodes := meshcore.Nodes{}

	tpl, err := cli.ParseTemplate(packet, color)
	if err != nil {
		return err
	}

	client, err := kiss.Open(devicePath, 16, kiss.RawPayload())
	if err != nil {
		return err
	}
	defer client.Close()

	_, err = fmt.Fprint(stdout, "press ctrl-c to exit.\n")
	if err != nil {
		return err
	}

	for frame := range client.Frames() {
		if frame.Err != nil {
			_, err := fmt.Fprintf(stderr, "==> error: frame: %s\n", err)
			if err != nil {
				return err
			}
		}

		if frame.Packet.Payload != nil {
			data := &body{
				Type:  frame.Packet.Payload.PayloadType().String(),
				Frame: frame,
				At:    time.Now(),
			}

			region, err := regions.MatchScope(data.Packet.Scope, data.Packet.Payload)
			if err == nil {
				data.Region = new(region)
			}

			if rp, ok := frame.Packet.Payload.(*meshcore.RawPayload); ok {
				frame.Packet.Payload, err = meshcore.UnmarshalPayload(rp.Type, true, rp.Data)
				if err != nil {
					_, err = fmt.Fprintf(stderr, "==> error: frame: %s\n", err)
					if err != nil {
						return err
					}
				}
			}

			// attempt to decrypt encrypted payloads, and update in place.
			switch payload := data.Packet.Payload.(type) {
			case *meshcore.Encrypted:
				dst, src, msg, err := nodes.Decrypt(payload)
				if err == nil {
					data.Dst = dst
					data.Src = src
					data.Packet.Decrypted = msg
				}

			case *meshcore.GroupData:
				channel, msg, err := channels.DecryptDatagram(payload)
				if err == nil {
					data.Channel = new(channel)
					data.Packet.Decrypted = msg
				}

			case *meshcore.GroupMessage:
				channel, msg, err := channels.DecryptMessage(payload)
				if err == nil {
					data.Channel = new(channel)
					data.Packet.Decrypted = msg
				}
			}

			err = tpl.Execute(stdout, data)
			if err != nil {
				_, err = fmt.Fprintf(stderr, "==> error: template: %s\n", err)
				if err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func main() {
	var (
		channelList = flag.String("channels", "", "comma delimited list hashtag channels to decrypt")
		devicePath  = flag.String("device", "", "path to serial or USB serial device (use ? for list)")
		regionList  = flag.String("regions", "", "comma delimited list of regions to identify")
		showVersion = flag.Bool("version", false, "show version information")
	)
	flag.Usage = func() {
		fmt.Printf(usage, version)
	}
	flag.Parse()

	if *showVersion {
		fmt.Printf("Version: %s\nCommit:  %s\n", version, commit)
		return
	}

	color := cli.IsTerm()
	if env := os.Getenv("NO_COLOR"); env != "" {
		color = false
	}

	err := run(os.Stdout, os.Stderr, *devicePath, *channelList, *regionList, color)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", err)
		os.Exit(1)
	}
}
