// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package kiss

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"go.jamescun.com/meshcore"
	"go.jamescun.com/meshcore/internal/kiss"

	"go.bug.st/serial"
)

// ClientOption is an optional function passed given when initializing a
// [Client] to provide additional configuration.
type ClientOption func(*Client)

// RawPayload is a [ClientOption] that disables automatic unmarshaling of the
// [meshcore.Payload] in received [meshcore.Packet].
func RawPayload() ClientOption {
	return func(c *Client) {
		c.rawPayload = true
	}
}

// ReadTimeout is a [ClientOption] that configures a timeout for each read
// operation, automatically retrying after a timeout.
func ReadTimeout(timeout time.Duration) ClientOption {
	return func(c *Client) {
		c.readTimeout = timeout
	}
}

// Client implements a client for the MeshCore KISS Modem Protocol for sending
// and receiving MeshCore packets, as well as radio configuration.
//
// It is suitable for concurrent use, as well as receiving frames while
// executing commands.
type Client struct {
	conn   *kiss.Conn
	frames chan *Frame  // received frames.
	done   chan *TxDone // transmitted frame result.

	res   chan *response // channel for transmit/command responses.
	write sync.Mutex     // ensure one concurrent writer.

	// optional configuration.
	rawPayload  bool
	readTimeout time.Duration
}

// Dial initializes a network connection to the specified address and returns a
// [Client] for sending a receiving raw MeshCore packets, as well as radio
// configuration, where the KISS protocol has been exposed to the network.
//
// chanSize configures the size of the receiver channel for incoming packets,
// to be read asynchronously with an operating client.
//
// Additional configuration may be supplied with one or more [ClientOption].
func Dial(network, address string, chanSize int, opts ...ClientOption) (*Client, error) {
	port, err := net.Dial(network, address)
	if err != nil {
		return nil, fmt.Errorf("could not connect to device: %w", err)
	}

	return NewClient(port, chanSize, opts...), nil
}

// NewClient initializes a new [Client] for sending a receiving raw MeshCore
// packets, as well as radio configuration, from an existing connection
// implementing an [io.ReadWriteCloser].
//
// chanSize configures the size of the receiver channel for incoming packets,
// to be read asynchronously with an operating client.
//
// Additional configuration may be supplied with one or more [ClientOption].
func NewClient(rwc io.ReadWriteCloser, chanSize int, opts ...ClientOption) *Client {
	client := &Client{
		conn:   kiss.NewConn(rwc),
		frames: make(chan *Frame, chanSize),
		done:   make(chan *TxDone, 1),
		res:    make(chan *response, 1),
	}

	for _, opt := range opts {
		opt(client)
	}

	go client.receiver()

	return client
}

// Open initializes a serial connection to the specified device path or name
// and returns a [Client] for sending a receiving raw MeshCore packets, as
// well as radio configuration.
//
// chanSize configures the size of the receiver channel for incoming packets,
// to be read asynchronously with an operating client.
//
// By default, the device is opened at 115200 baud, with 8 data bits, no parity
// bit and 1 stop bit (8N1).
//
// Additional configuration may be supplied with one or more [ClientOption].
func Open(device string, chanSize int, opts ...ClientOption) (*Client, error) {
	port, err := serial.Open(device, &serial.Mode{
		BaudRate: 115200,
		DataBits: 8,
	})
	if err != nil {
		return nil, fmt.Errorf("could not open device: %w", err)
	}

	return NewClient(port, chanSize, opts...), nil
}

// Close the connection, including closing the packets channel, allowing it to
// be drained.
//
// The client cannot be reused, and must be initialized again.
func (c *Client) Close() error {
	if c.frames != nil {
		close(c.frames)
		c.frames = nil
	}

	return c.conn.Close()
}

// request contains optional configuration that can be applied to executing
// commands or transmitting packets.
type request struct {
	port uint8
}

// RequestOption is an optional function passed to [Client.Do] or [Client.Send]
// to apply additional configuration to the operation.
type RequestOption func(*request)

// Port is a [RequestOption] which optionally configured the KISS Modem port to
// send the command or frame where multiple ports are exposed by the TNC.
func Port(port uint8) RequestOption {
	return func(req *request) {
		req.port = port
	}
}

// Do executes a Host to TNC command to the device using the SetHardware frame
// for one of the KISS Modem Protocol extensions. Error responses will be
// returned as the [Error] type.
//
// Additional configuration may be supplied with one or more [RequestOption],
// configuring things like the KISS Modem port where multiple are exposed.
//
// Only one command may be in-flight concurrently. The context may be
// configured with a deadline.
//
// Note: this command will block transmitting packets until complete.
func (c *Client) Do(ctx context.Context, req Request, opts ...RequestOption) (Response, error) {
	buf := make([]byte, 0, 1+req.RequestType().Length())
	buf = append(buf, byte(req.RequestType()))

	buf, err := req.AppendBinary(buf)
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}

	reqOpts := &request{}
	for _, opt := range opts {
		opt(reqOpts)
	}

	c.write.Lock()
	defer c.write.Unlock()

	// drain responses channel of previous response, if any.
	select {
	case <-c.res:
	default:
	}

	err = c.conn.WriteFrame(ctx, &kiss.Frame{
		Port:    reqOpts.port,
		Command: kiss.SetHardware,
		Data:    buf,
	})
	if err != nil {
		return nil, err
	}

	select {
	case res := <-c.res:
		if res.err != nil {
			// error encountered reading response.
			return nil, res.err
		}

		if err, ok := res.body.(*Error); ok {
			return nil, err
		}

		return res.body, res.err

	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Frames returns the shared channel were received [Frame] are sent, containing
// the unmarshaled [meshcore.Packet] and metadata, or the error that was
// encountered unmarshaling it.
//
// If a buffered channel is used, packets will be dropped if the channel is not
// serviced quickly enough, so size appropriately.
func (c *Client) Frames() <-chan *Frame {
	return c.frames
}

// GetBattery returns the level of the devices [Battery].
func (c *Client) GetBattery(ctx context.Context) (*Battery, error) {
	res, err := c.Do(ctx, RequestGetBattery)
	if err != nil {
		return nil, err
	}

	body, ok := res.(*Battery)
	if !ok {
		return nil, fmt.Errorf("%w: expected %T, got %T", ErrUnexpectedResponse, body, res)
	}

	return body, nil
}

// GetIdentity returns the [Identity] configured on the device.
func (c *Client) GetIdentity(ctx context.Context) (*Identity, error) {
	res, err := c.Do(ctx, RequestGetIdentity)
	if err != nil {
		return nil, err
	}

	body, ok := res.(*Identity)
	if !ok {
		return nil, fmt.Errorf("%w: expected %T, got %T", ErrUnexpectedResponse, body, res)
	}

	return body, nil
}

// GetRadio returns the [Radio] configuration of the device.
func (c *Client) GetRadio(ctx context.Context) (*Radio, error) {
	res, err := c.Do(ctx, RequestGetRadio)
	if err != nil {
		return nil, err
	}

	body, ok := res.(*Radio)
	if !ok {
		return nil, fmt.Errorf("%w: expected %T, got %T", ErrUnexpectedResponse, body, res)
	}

	return body, nil
}

// GetStats returns the devices receive, transmit and error [Stats].
func (c *Client) GetStats(ctx context.Context) (*Stats, error) {
	res, err := c.Do(ctx, RequestGetStats)
	if err != nil {
		return nil, err
	}

	body, ok := res.(*Stats)
	if !ok {
		return nil, fmt.Errorf("%w: expected %T, got %T", ErrUnexpectedResponse, body, res)
	}

	return body, nil
}

// GetTxPower returns the [TxPower] configuration of the device.
func (c *Client) GetTxPower(ctx context.Context) (*TxPower, error) {
	res, err := c.Do(ctx, RequestGetTxPower)
	if err != nil {
		return nil, err
	}

	body, ok := res.(*TxPower)
	if !ok {
		return nil, fmt.Errorf("%w: expected %T, got %T", ErrUnexpectedResponse, body, res)
	}

	return body, nil
}

// GetVersion returns the [Version] of firmware on the device.
func (c *Client) GetVersion(ctx context.Context) (*Version, error) {
	res, err := c.Do(ctx, RequestGetVersion)
	if err != nil {
		return nil, err
	}

	body, ok := res.(*Version)
	if !ok {
		return nil, fmt.Errorf("%w: expected %T, got %T", ErrUnexpectedResponse, body, res)
	}

	return body, nil
}

// Send marshals the given [meshcore.Packet] and writes it to the device
// for transmission, returning the [TxDone] confirming the successful
// transmission or any error encountered.
//
// Additional configuration may be supplied with one or more [RequestOption],
// configuring things like the KISS Modem port where multiple are exposed.
//
// Only one packet may be in-flight concurrently. The context may be configured
// with a deadline.
func (c *Client) Send(ctx context.Context, packet *meshcore.Packet, opts ...RequestOption) (*TxDone, error) {
	buf, err := packet.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal: %w", err)
	}

	reqOpts := &request{}
	for _, opt := range opts {
		opt(reqOpts)
	}

	c.write.Lock()
	defer c.write.Unlock()

	// drain responses channel of previous response, if any.
	select {
	case <-c.res:
	default:
	}

	// drain done channel for previous result, if any.
	select {
	case <-c.done:
	default:
	}

	err = c.conn.WriteFrame(ctx, &kiss.Frame{
		Port:    reqOpts.port,
		Command: kiss.Data,
		Data:    buf,
	})
	if err != nil {
		return nil, err
	}

	// loop until TxDone or error received, or context canceled.
	for {
		select {
		case res := <-c.res:
			if res.err != nil {
				// error encountered reading response.
				return nil, err
			}

			if err, ok := res.body.(*Error); ok {
				return nil, err
			}

		case done := <-c.done:
			return done, nil

		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func (c *Client) receiver() {
	ctx := context.Background()

	// lastFrame is the last MeshCore packet frame received, ready for an
	// RxMeta SetHardware sub-command.
	var lastFrame *Frame

	for {
		frame, err := c.readFrame(ctx)
		if errors.Is(err, kiss.ErrClosed) || errors.Is(err, net.ErrClosed) {
			// connection closed, exit.
			return
		} else if errors.Is(err, kiss.ErrTimeout) || errors.Is(err, context.DeadlineExceeded) {
			// timed out waiting for read, try again.
			continue
		} else if err != nil {
			if lastFrame != nil {
				// frame waiting to be dispatched, read error waiting for
				// RxMeta, set error (if not already set), and dispatch.
				if lastFrame.Err == nil {
					lastFrame.Err = err
				}

				c.sendFrame(lastFrame)
				lastFrame = nil
			} else {
				// encountered read error waiting for command response.
				c.sendResponse(&response{err: err})
			}

			continue
		}

		switch frame.Command {
		case kiss.SetHardware:
			if len(frame.Data) == 0 {
				// empty SetHardware, no sub-command.
				continue
			}

			res, err := UnmarshalResponse(frame.Data)
			if err != nil {
				if frame.Data[0] == 0xF9 && lastFrame != nil {
					// error unmarshaling RxMeta after receiving a frame,
					// silently ignore and dispatch frame without.
					if lastFrame.Err == nil {
						lastFrame.Err = err
					}

					c.sendFrame(lastFrame)
					lastFrame = nil
				} else {
					// send error response to caller.
					c.sendResponse(&response{err: err})
				}

				continue
			}

			switch res := res.(type) {
			case *RxMeta:
				if lastFrame != nil {
					// received RxMeta after frame reception, dispatch if there
					// is a frame waiting.
					lastFrame.SNR = res.SNR
					lastFrame.RSSI = res.RSSI

					c.sendFrame(lastFrame)

					// release frame pointer for next iteration.
					lastFrame = nil
				}

			case *TxDone:
				c.sendTxDone(res)

			default:
				c.sendResponse(&response{body: res})
			}

		case kiss.Data:
			// set lastFrame to the unmarshaled frame, to pick up the RxMeta
			// SetHardware frame, which will dispatch the packet.
			lastFrame = &Frame{
				Port:   frame.Port,
				Packet: new(meshcore.Packet),
			}

			if c.rawPayload {
				// automatic unmarshaling of the payload disabled.
				lastFrame.Packet.Payload = new(meshcore.RawPayload)
			}

			lastFrame.Err = lastFrame.Packet.UnmarshalBinary(frame.Data)
		}
	}
}

// readFrame reads a [kiss.Frame] from the connection, optionally configured
// with a read timeout in the context if set.
func (c *Client) readFrame(ctx context.Context) (*kiss.Frame, error) {
	if c.readTimeout != 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, c.readTimeout)
		defer cancel()
	}

	return c.conn.ReadFrame(ctx)
}

// sendFrame sends [Frame] to the frames channel, or drops it if the buffered
// channel is full.
func (c *Client) sendFrame(frame *Frame) {
	select {
	case c.frames <- frame:
	default:
	}
}

// sendTxDone sends a [TxDone] to the done channel, or drops it if the buffered
// channel is full.
func (c *Client) sendTxDone(done *TxDone) {
	select {
	case c.done <- done:
	default:
	}
}

// sendResponse sends [response] to the responses channel, or drops it if the
// buffered channel is full.
func (c *Client) sendResponse(res *response) {
	select {
	case c.res <- res:
	default:
	}
}

// response contains the response to a transmit/command or the error
// unmarshaling.
type response struct {
	body Response
	err  error
}
