// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

// Package kiss implements encoding and decoding KISS (Keep It Simple, Stupid)
// protocol frames.
//
// References:
//   - https://web.archive.org/web/20220607102917/http://www.ka9q.net/papers/kiss.html
package kiss

import (
	"bytes"
	"errors"
	"fmt"
	"time"
)

// FrameMaxLength is the maximum length of an escaped KISS protocol frame.
const FrameMaxLength = 512

var (
	// ErrFrameLength is returned by [Frame.AppendBinary] and
	// [Frame.MarshalBinary] when the escaped length of the frame exceeds
	// [FrameMaxLength] bytes.
	ErrFrameLength = errors.New("frame length exceeds maximum")

	// ErrInvalidEscape is returned by [Frame.UnmarshalBinary] when it
	// encounters an invalid escape sequence, such as two FESC bytes in a row.
	ErrInvalidEscape = errors.New("invalid escape sequence")
)

const (
	fend  = 0xC0 // frame end.
	fesc  = 0xDB // frame escape.
	tfend = 0xDC // transposed frame end.
	tfesc = 0xDD // transposed frame escape.
)

// Command is the command code exchanged between the Terminal Mode Controller
// (TNC) and the host.
type Command uint8

// Constants for [Command].
const (
	Data Command = iota
	TxDelay
	Persistence
	SlotTime
	TxTail
	FullDuplex
	SetHardware
	Return Command = 0xFF
)

func (c Command) String() string {
	switch c {
	case Data:
		return "data"
	case TxDelay:
		return "tx_delay"
	case Persistence:
		return "persistence"
	case SlotTime:
		return "slot_time"
	case TxTail:
		return "tx_tail"
	case FullDuplex:
		return "full_duplex"
	case SetHardware:
		return "set_hardware"
	case Return:
		return "return"

	default:
		return "unknown"
	}
}

// Frame is a KISS protocol frame to encode or decode, with helper methods for
// known frame types.
type Frame struct {
	// Port is the port number when a multi-port TNC is used, otherwise zero.
	Port uint8

	// Command is the command code exchanged between the TNC and the Host.
	Command Command

	// Data is the unescaped payload of the frame.
	//
	// It must not exceed [FrameMaxLength]-3 in bytes when escaped.
	Data []byte
}

// AppendBinary appends a KISS protocol frame to bytes, returning the enlarged
// bytes, including the start and stop FEND bytes.
//
// If the escaped length of the frame exceeds [FrameMaxLength] bytes,
// [ErrFrameLength] is returned.
func (f *Frame) AppendBinary(raw []byte) ([]byte, error) {
	// start length of raw bytes for frame length calculation after escaping.
	start := len(raw)

	raw = append(raw, fend)

	if f.Command == Return {
		raw = append(raw, 0xFF)
	} else {
		raw = append(raw, (f.Port<<4)|byte(f.Command&0x0F))
	}

	for _, b := range f.Data {
		switch b {
		case fend:
			raw = append(raw, fesc, tfend)
		case fesc:
			raw = append(raw, fesc, tfesc)

		default:
			raw = append(raw, b)
		}
	}

	raw = append(raw, fend)

	// check if appended length exceeds maximum length after escaping.
	if length := (len(raw) - start); length > FrameMaxLength {
		return nil, fmt.Errorf("%w %d bytes, got %d", ErrFrameLength, FrameMaxLength, length)
	}

	return raw, nil
}

// GetFullDuplex returns true if the radio is configured for full-duplex
// operation.
//
// If not a [FullDuplex] frame, or it is invalid, false is returned.
func (f *Frame) GetFullDuplex() (bool, bool) {
	if f.Command != FullDuplex || len(f.Data) != 1 {
		return false, false
	}

	return f.Data[0] != 0, true
}

// GetPersistence returns the CSMA persistence configuration, between 0 - 255.
//
// If not a [Persistence] frame, or it is invalid, false is returned.
func (f *Frame) GetPersistence() (int, bool) {
	if f.Command != Persistence || len(f.Data) != 1 {
		return 0, false
	}

	return int(f.Data[0]), true
}

// GetSlotTime returns the CSMA slot time configuration, in units of 10ms.
//
// If not a [SlotTime] frame, or it is invalid, false is returned.
func (f *Frame) GetSlotTime() (time.Duration, bool) {
	if f.Command != SlotTime || len(f.Data) != 1 {
		return 0, false
	}

	return time.Duration(f.Data[0]) * (10 * time.Millisecond), true
}

// GetTxDelay returns the amount of time to wait between keying the transmitter
// and beginning to send data, in units of 10ms.
//
// If not a [TxDelay] frame, or it is invalid, false is returned.
func (f *Frame) GetTxDelay() (time.Duration, bool) {
	if f.Command != TxDelay || len(f.Data) != 1 {
		return 0, false
	}

	return time.Duration(f.Data[0]) * (10 * time.Millisecond), true
}

// GetTxTail returns the length of time to keep the transmitter keyed after
// sending the data, in units of 10ms.
//
// If not a [TxTail] frame, or it is invalid, false is returned.
func (f *Frame) GetTxTail() (time.Duration, bool) {
	if f.Command != TxTail || len(f.Data) != 1 {
		return 0, false
	}

	return time.Duration(f.Data[0]) * (10 * time.Millisecond), true
}

// MarshalBinary marshals a KISS protocol frame to bytes, including the start
// and stop FEND bytes.
//
// If the escaped length of the frame exceeds [FrameMaxLength] bytes,
// [ErrFrameLength] is returned.
func (f *Frame) MarshalBinary() ([]byte, error) {
	// encoded length of frame may exceed when escaped.
	return f.AppendBinary(make([]byte, 0, len(f.Data)+3))
}

// UnmarshalBinary unmarshals a KISS protocol frame from bytes, copying the
// unescaped data bytes into [Frame.Data].
//
// If an invalid escape sequence is encountered, [ErrInvalidEscape] is
// returned.
//
// It must be given at least 3 bytes and exactly one unescaped frame, including
// start and stop FEND bytes.
func (f *Frame) UnmarshalBinary(raw []byte) error {
	if len(raw) < 3 {
		return fmt.Errorf("needed at least 3 bytes, got %d", len(raw))
	} else if raw[0] != fend {
		return fmt.Errorf("expected start FEND (0x%X), got 0x%02X", fend, raw[0])
	} else if raw[len(raw)-1] != fend {
		return fmt.Errorf("expected stop FEND (0x%X), got 0x%02X", fend, raw[len(raw)-1])
	}

	if raw[1] == 0xFF {
		f.Command = Return
	} else {
		f.Port = (raw[1] >> 4) & 0x0F
		f.Command = Command(raw[1] & 0x0F)
	}

	// trim FEND bytes and port/command byte.
	raw = raw[2 : len(raw)-1]

	// current escaped state.
	escaped := false

	for i, b := range raw {
		if escaped {
			switch b {
			case tfend:
				f.Data = append(f.Data, fend)
			case tfesc:
				f.Data = append(f.Data, fesc)

			default:
				return fmt.Errorf("unexpected escape byte 0x%02X at offset %d: %w", b, i, ErrInvalidEscape)
			}

			// reset escaped state.
			escaped = false
			continue
		}

		if b == fesc {
			// next byte is escaped.
			escaped = true
			continue
		}

		f.Data = append(f.Data, b)
	}

	return nil
}

// cutFrame cuts the first KISS protocol frame from bytes, skipping any leading
// bytes, returning the frame and any remaining bytes, including the start and
// stop FEND byte.
//
// If a frame is not found, (nil, raw, false) is returned, trimmed of leading
// bytes.
func cutFrame(raw []byte) (frame, rest []byte, ok bool) {
	i := bytes.IndexByte(raw, fend)
	if i == -1 {
		// start FEND byte not found.
		return
	}

	// trim leading bytes up to start FEND byte.
	raw = raw[i:]
	if len(raw) == 1 {
		// got end of last or start of first FEND byte.
		rest = raw
		return
	} else if raw[1] == fend {
		// got end of last FEND byte, skip.
		raw = raw[1:]
	}

	i = bytes.IndexByte(raw[1:], fend)
	if i == -1 {
		// stop FEND byte not found.
		rest = raw
		return
	}

	frame = raw[:i+2]
	rest = raw[i+2:]
	ok = true
	return
}
