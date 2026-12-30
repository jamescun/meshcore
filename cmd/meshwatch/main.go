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
	"time"

	"go.jamescun.com/meshcore/internal/cli"
	"go.jamescun.com/meshcore/kiss"

	"go.bug.st/serial"
)

const usage = `meshwatch v%s - listen for MeshCore packets with KISS Radio Modem.
usage: meshwatch --device <modem> [options...]

OPTIONS:
  --help           show usage information.
  --device <path>  path to serial or USB serial device (use ? for list).
  --version        show version information.

ENVIRONMENT:
  NO_COLOR=<any>  force disable colored output.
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

	Type string
	At   time.Time
}

func run(stdout, stderr io.Writer, devicePath string, color bool) error {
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

	tpl, err := cli.ParseTemplate(packet, color)
	if err != nil {
		return err
	}

	client, err := kiss.Open(devicePath, 16)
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
			err := tpl.Execute(stdout, &body{
				Type:  frame.Packet.Payload.PayloadType().String(),
				Frame: frame,
				At:    time.Now(),
			})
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
		devicePath  = flag.String("device", "", "path to serial or USB serial device (use ? for list)")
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

	err := run(os.Stdout, os.Stderr, *devicePath, color)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %s\n", err)
		os.Exit(1)
	}
}
