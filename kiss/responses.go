// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package kiss

import (
	"encoding"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"go.jamescun.com/meshcore"
)

var (
	// ErrUnexpectedResponse is returned when the response type returned does
	// not match the type expected by the request.
	ErrUnexpectedResponse = errors.New("unexpected response")

	// ErrInvalidResponse is returned when unmarshaling a command [Response]
	// that could not be identified.
	ErrInvalidResponse = errors.New("invalid response")

	// ErrResponseLength is returned when unmarshaling a command [Response] but
	// the body does not contain the correct number of bytes.
	ErrResponseLength = errors.New("invalid response length")
)

// Response is implemented by the extended SetHardware command response body.
type Response interface {
	encoding.BinaryUnmarshaler

	// ResponseType returns the [ResponseType] contained in the response.
	ResponseType() ResponseType
}

// UnmarshalResponse unmarshals a [Response] from a KISS SetHardware command,
// identified by the first byte.
//
// If the response does not have a body, the [ResponseType] will be returned.
// If the response type is unknown, [RawResponse] will be returned.
func UnmarshalResponse(raw []byte) (Response, error) {
	if len(raw) == 0 {
		return nil, ErrInvalidResponse
	}

	rt := ResponseType(raw[0])

	var res Response

	switch rt {
	case ResponseAirtime:
		res = new(Airtime)
	case ResponseBattery:
		res = new(Battery)
	case ResponseChannelBusy:
		res = new(ChannelBusy)
	case ResponseCurrentRSSI:
		res = new(CurrentRSSI)
	case ResponseDecrypted:
		res = new(Decrypted)
	case ResponseEncrypted:
		res = new(Encrypted)
	case ResponseError:
		res = new(Error)
	case ResponseHash:
		res = new(Hash)
	case ResponseIdentity:
		res = new(Identity)
	case ResponseMCUTemp:
		res = new(MCUTemp)
	case ResponseNoiseFloor:
		res = new(NoiseFloor)
	case ResponseRadio:
		res = new(Radio)
	case ResponseRandom:
		res = new(Random)
	case ResponseRxMeta:
		res = new(RxMeta)
	case ResponseSharedSecret:
		res = new(SharedSecret)
	case ResponseSignature:
		res = new(Signature)
	case ResponseStats:
		res = new(Stats)
	case ResponseTxDone:
		res = new(TxDone)
	case ResponseTxPower:
		res = new(TxPower)
	case ResponseVersion:
		res = new(Version)

	default:
		res = &RawResponse{Type: rt}
	}

	err := res.UnmarshalBinary(raw[1:])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", rt, err)
	}

	return res, nil
}

// Airtime is the [Response] to [RequestGetAirtime].
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#airtime-airtime-response
type Airtime struct {
	// Time is the estimated radio airtime.
	Time time.Duration
}

// ResponseType returns the [ResponseType] contained in the response.
func (a *Airtime) ResponseType() ResponseType {
	return ResponseAirtime
}

// UnmarshalBinary unmarshals Airtime from bytes.
//
// It must be given exactly 4 bytes.
func (a *Airtime) UnmarshalBinary(raw []byte) error {
	if len(raw) != 4 {
		return fmt.Errorf("%w: needed 4 bytes, got %d", ErrResponseLength, len(raw))
	}

	a.Time = time.Duration(binary.LittleEndian.Uint32(raw)) * time.Millisecond
	return nil
}

// Battery is the [Response] to [RequestGetBattery].
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#battery-battery-response
type Battery struct {
	// Level is the charge of the device battery in mV.
	Level uint16
}

// ResponseType returns the [ResponseType] contained in the response.
func (b *Battery) ResponseType() ResponseType {
	return ResponseBattery
}

// UnmarshalBinary unmarshals Battery from bytes.
//
// It must be given exactly 2 bytes.
func (b *Battery) UnmarshalBinary(raw []byte) error {
	if len(raw) != 2 {
		return fmt.Errorf("%w: needed 2 bytes, got %d", ErrResponseLength, len(raw))
	}

	b.Level = binary.LittleEndian.Uint16(raw)
	return nil
}

// ChannelBusy is the [Response] to [RequestIsChannelBusy].
type ChannelBusy struct {
	// Busy is true if the radio channel is currently busy.
	Busy bool
}

// ResponseType returns the [ResponseType] contained in the response.
func (cb *ChannelBusy) ResponseType() ResponseType {
	return ResponseChannelBusy
}

// UnmarshalBinary unmarshals ChannelBusy from bytes.
//
// It must be given exactly 1 byte.
func (cb *ChannelBusy) UnmarshalBinary(raw []byte) error {
	if len(raw) != 1 {
		return fmt.Errorf("%w: needed 1 byte, got %d", ErrResponseLength, len(raw))
	}

	cb.Busy = raw[0] != 0
	return nil
}

// CurrentRSSI is the [Response] to [RequestGetCurrentRSSI].
type CurrentRSSI struct {
	// RSSI is the current observed RSSI in dBm.
	RSSI int8
}

// ResponseType returns the [ResponseType] contained in the response.
func (c *CurrentRSSI) ResponseType() ResponseType {
	return ResponseCurrentRSSI
}

// UnmarshalBinary unmarshals CurrentRSSI from bytes.
//
// It must be given exactly 1 byte.
func (c *CurrentRSSI) UnmarshalBinary(raw []byte) error {
	if len(raw) != 1 {
		return fmt.Errorf("%w: needed 1 byte, got %d", ErrResponseLength, len(raw))
	}

	c.RSSI = int8(raw[0]) //nolint
	return nil
}

// Decrypted is the [Response] to [RequestDecryptData].
type Decrypted struct {
	// Data is the decrypted contents.
	Data []byte
}

// ResponseType returns the [ResponseType] contained in the response.
func (d *Decrypted) ResponseType() ResponseType {
	return ResponseDecrypted
}

// UnmarshalBinary unmarshals Decrypted from bytes.
//
// It must be given at least 1 bytes.
func (d *Decrypted) UnmarshalBinary(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: needed at least 1 byte, got 0", ErrResponseLength)
	}

	d.Data = slices.Clone(raw)
	return nil
}

// Encrypted is the [Response] to [RequestEncryptData].
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#encrypted-encrypted-response
type Encrypted struct {
	// MAC is the Message Authentication Code (MAC) for the encrypted data.
	MAC [2]byte

	// Data is the encrypted contents.
	Data []byte
}

// ResponseType returns the [ResponseType] contained in the response.
func (e *Encrypted) ResponseType() ResponseType {
	return ResponseEncrypted
}

// UnmarshalBinary unmarshals Encrypted from bytes.
//
// It must be given at least 3 bytes.
func (e *Encrypted) UnmarshalBinary(raw []byte) error {
	if len(raw) < 3 {
		return fmt.Errorf("%w: needed at least 3 bytes, got %d", ErrResponseLength, len(raw))
	}

	copy(e.MAC[:], raw)
	e.Data = slices.Clone(raw[2:])

	return nil
}

// Error is the [Response] to a request that encountered an error, either with
// the request or based on the device configuration.
type Error struct {
	// Code is the error that occurred.
	Code ErrorCode
}

func (e *Error) Error() string {
	return e.Code.Error()
}

// Unwrap returns [Error.Code] for compatibility with [errors.Unwrap].
func (e *Error) Unwrap() error {
	return e.Code
}

// ResponseType returns the [ResponseType] contained in the response.
func (e *Error) ResponseType() ResponseType {
	return ResponseError
}

// UnmarshalBinary unmarshals Error from bytes.
//
// It must be given exactly 1 byte.
func (e *Error) UnmarshalBinary(raw []byte) error {
	if len(raw) != 1 {
		return fmt.Errorf("%w: needed 1 byte, got %d", ErrResponseLength, len(raw))
	}

	e.Code = ErrorCode(raw[0])
	return nil
}

// Hash is the [Response] to [RequestHash].
type Hash struct {
	// Hash is the SHA256 hash of the requested data.
	SHA256 [32]byte
}

// ResponseType returns the [ResponseType] contained in the response.
func (h *Hash) ResponseType() ResponseType {
	return ResponseSharedSecret
}

// UnmarshalBinary unmarshals Hash from bytes.
//
// It must be given exactly 32 bytes.
func (h *Hash) UnmarshalBinary(raw []byte) error {
	if len(raw) != 32 {
		return fmt.Errorf("%w: needed 32 bytes, got %d", ErrResponseLength, len(raw))
	}

	copy(h.SHA256[:], raw)
	return nil
}

// Identity is the [Response] to [RequestGetIdentity].
type Identity struct {
	// PublicKey is the identity of the device.
	PublicKey meshcore.PublicKey
}

// ResponseType returns the [ResponseType] contained in the response.
func (i *Identity) ResponseType() ResponseType {
	return ResponseIdentity
}

// UnmarshalBinary unmarshals Identity from bytes.
//
// It must be given exactly 32 bytes.
func (i *Identity) UnmarshalBinary(raw []byte) error {
	if len(raw) != 32 {
		return fmt.Errorf("%w: needed 32 bytes, got %d", ErrResponseLength, len(raw))
	}

	copy(i.PublicKey[:], raw)
	return nil
}

// MCUTemp is the [Response] to [RequestGetMCUTemp].
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#mcu-temperature-mcutemp-response
type MCUTemp struct {
	// Temp is the temperature of the device.
	Temp float64
}

// ResponseType returns the [ResponseType] contained in the response.
func (mt *MCUTemp) ResponseType() ResponseType {
	return ResponseMCUTemp
}

// UnmarshalBinary unmarshals MCUTemp from bytes.
//
// It must be given exactly 2 bytes.
func (mt *MCUTemp) UnmarshalBinary(raw []byte) error {
	if len(raw) != 2 {
		return fmt.Errorf("%w: needed 2 bytes, got %d", ErrResponseLength, len(raw))
	}

	mt.Temp = float64(int16(binary.LittleEndian.Uint16(raw))) / 10 //nolint
	return nil
}

// NoiseFloor is the [Response] to [RequestGetNoiseFloor].
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#noise-floor-noisefloor-response
type NoiseFloor struct {
	// Floor is the radio noise floor in dBm.
	Floor int16
}

// ResponseType returns the [ResponseType] contained in the response.
func (nf *NoiseFloor) ResponseType() ResponseType {
	return ResponseNoiseFloor
}

// UnmarshalBinary unmarshals NoiseFloor from bytes.
//
// It must be given exactly 2 bytes.
func (nf *NoiseFloor) UnmarshalBinary(raw []byte) error {
	if len(raw) != 2 {
		return fmt.Errorf("%w: needed 2 bytes, got %d", ErrResponseLength, len(raw))
	}

	nf.Floor = int16(binary.LittleEndian.Uint16(raw)) //nolint
	return nil
}

// Radio is the [Response] to [RequestSetRadio] and [RequestGetRadio].
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#radio-parameters-setradio-radio-response
type Radio struct {
	// Frequency of the radio in hertz.
	Frequency uint32

	// Bandwidth of the radio in hertz.
	Bandwidth uint32

	// Spread is the spreading factor, between 5 - 12.
	Spread uint8

	// Coding is the coding rate, between 5 - 8.
	Coding uint8
}

// ResponseType returns the [ResponseType] contained in the response.
func (r *Radio) ResponseType() ResponseType {
	return ResponseRadio
}

// UnmarshalBinary unmarshals Radio from bytes.
//
// It must be given exactly 10 bytes.
func (r *Radio) UnmarshalBinary(raw []byte) error {
	if len(raw) != 10 {
		return fmt.Errorf("%w: needed 10 bytes, got %d", ErrResponseLength, len(raw))
	}

	r.Frequency = binary.LittleEndian.Uint32(raw)
	r.Bandwidth = binary.LittleEndian.Uint32(raw[4:])
	r.Spread = raw[8]
	r.Coding = raw[9]

	return nil
}

// Random is the [Response] to [RequestGetRandom].
type Random struct {
	// Data is the random data requested from the device.
	Data []byte
}

// ResponseType returns the [ResponseType] contained in the response.
func (r *Random) ResponseType() ResponseType {
	return ResponseRandom
}

// UnmarshalBinary unmarshals Random from bytes.
//
// It must be given at least 1 byte.
func (r *Random) UnmarshalBinary(raw []byte) error {
	if len(raw) == 0 {
		return fmt.Errorf("%w: needed at least 1 byte, got 0", ErrResponseLength)
	}

	r.Data = slices.Clone(raw)
	return nil
}

// RxMeta is the unsolicited [Response] sent after a MeshCore packet is
// received.
type RxMeta struct {
	// SNR is the Signal to Noise Ratio observed after receipt of the packet.
	SNR float64

	// RSSI contains the Received Signal Strength Indicator observed after
	// receipt of the packet.
	RSSI int
}

// ResponseType returns the [ResponseType] contained in the response.
func (rm *RxMeta) ResponseType() ResponseType {
	return ResponseRxMeta
}

// UnmarshalBinary unmarshals RxMeta from bytes.
//
// It must be given exactly 2 bytes.
func (rm *RxMeta) UnmarshalBinary(raw []byte) error {
	if len(raw) != 2 {
		return fmt.Errorf("%w: needed 2 bytes, got %d", ErrResponseLength, len(raw))
	}

	rm.SNR = float64(int8(raw[0])) / 4 //nolint
	rm.RSSI = int(int8(raw[1]))        //nolint

	return nil
}

// SharedSecret is the [Response] to [RequestKeyExchange].
type SharedSecret struct {
	// Secret is the shared secret derived for the node and peer.
	Secret [32]byte
}

// ResponseType returns the [ResponseType] contained in the response.
func (ss *SharedSecret) ResponseType() ResponseType {
	return ResponseSharedSecret
}

// UnmarshalBinary unmarshals SharedSecret from bytes.
//
// It must be given exactly 32 bytes.
func (ss *SharedSecret) UnmarshalBinary(raw []byte) error {
	if len(raw) != 32 {
		return fmt.Errorf("%w: needed 32 bytes, got %d", ErrResponseLength, len(raw))
	}

	copy(ss.Secret[:], raw)
	return nil
}

// Signature is the [Response] to [RequestVerifySignature].
type Signature struct {
	OK bool
}

// ResponseType returns the [ResponseType] contained in the response.
func (s *Signature) ResponseType() ResponseType {
	return ResponseSignature
}

// UnmarshalBinary unmarshals Signature from bytes.
//
// It must be given exactly 1 byte.
func (s *Signature) UnmarshalBinary(raw []byte) error {
	if len(raw) != 1 {
		return fmt.Errorf("%w: needed 1 byte, got %d", ErrResponseLength, len(raw))
	}

	s.OK = raw[0] != 0
	return nil
}

// Stats is the [Response] to [RequestGetStats].
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#stats-stats-response
type Stats struct {
	// Rx is the number of packets received.
	Rx uint32

	// Tx is the number of packets transmitted.
	Tx uint32

	// Errors are the number of receiver errors.
	Errors uint32
}

// ResponseType returns the [ResponseType] contained in the response.
func (s *Stats) ResponseType() ResponseType {
	return ResponseStats
}

// UnmarshalBinary unmarshals Stats from bytes.
//
// It must be given exactly 12 byte.
func (s *Stats) UnmarshalBinary(raw []byte) error {
	if len(raw) != 12 {
		return fmt.Errorf("%w: needed 12 bytes, got %d", ErrResponseLength, len(raw))
	}

	s.Rx = binary.LittleEndian.Uint32(raw)
	s.Tx = binary.LittleEndian.Uint32(raw[4:])
	s.Errors = binary.LittleEndian.Uint32(raw[8:])

	return nil
}

// TxDone is the unsolicited [Response] sent after a MeshCore packet is
// transmitted.
type TxDone struct {
	// OK is true if the packet was transmitted successfully.
	OK bool
}

// ResponseType returns the [ResponseType] contained in the response.
func (td *TxDone) ResponseType() ResponseType {
	return ResponseTxDone
}

// UnmarshalBinary unmarshals TxDone from bytes.
//
// It must be given exactly 1 byte.
func (td *TxDone) UnmarshalBinary(raw []byte) error {
	if len(raw) != 1 {
		return fmt.Errorf("%w: needed 1 byte, got %d", ErrResponseLength, len(raw))
	}

	td.OK = raw[0] != 0
	return nil
}

// TxPower is the [Response] to [RequestSetTxPower] and [RequestGetTxPower].
type TxPower struct {
	// Power is the transmit power in dBm.
	Power uint8
}

// ResponseType returns the [ResponseType] contained in the response.
func (tp *TxPower) ResponseType() ResponseType {
	return ResponseTxPower
}

// UnmarshalBinary unmarshals TxPower from bytes.
//
// It must be given exactly 1 byte.
func (tp *TxPower) UnmarshalBinary(raw []byte) error {
	if len(raw) != 1 {
		return fmt.Errorf("%w: needed 1 byte, got %d", ErrResponseLength, len(raw))
	}

	tp.Power = raw[0]
	return nil
}

// Version is the [Response] to [RequestGetVersion].
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#version-version-response
type Version struct {
	// Version is the version of the firmware on the device.
	Version uint8

	// Reserved is not currently used, always zero.
	Reserved uint8
}

// ResponseType returns the [ResponseType] contained in the response.
func (v *Version) ResponseType() ResponseType {
	return ResponseVersion
}

// UnmarshalBinary unmarshals Version from bytes.
//
// It must be given exactly 2 byte.
func (v *Version) UnmarshalBinary(raw []byte) error {
	if len(raw) != 2 {
		return fmt.Errorf("%w: needed 2 bytes, got %d", ErrResponseLength, len(raw))
	}

	v.Version = raw[0]
	v.Reserved = raw[1]

	return nil
}

// RawResponse is a [Response] containing an arbitrary response.
type RawResponse struct {
	// Type is the type of the response returned.
	Type ResponseType

	// Body is the raw command response, excluding the type byte.
	Data []byte
}

// ResponseType returns he [ResponseType] contained in the response.
func (rr *RawResponse) ResponseType() ResponseType {
	return rr.Type
}

// UnmarshalBinary sets the contents of the raw response.
func (rr *RawResponse) UnmarshalBinary(raw []byte) error {
	rr.Data = slices.Clone(raw)
	return nil
}
