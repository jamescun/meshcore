// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

// Package kiss implements a client for the MeshCore KISS Modem Protocol for
// sending and receiving raw packets, as well as radio configuration.
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/
package kiss

import (
	"fmt"

	"go.jamescun.com/meshcore"
)

// ErrorCode is sent from TNC to Host when an error occurs executing a
// SetHardware sub-command.
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#error-codes
type ErrorCode uint8

// Constants for [ErrorCode].
const (
	ErrInvalidLength ErrorCode = 1 + iota
	ErrInvalidParam
	ErrNoCallback
	ErrMACFailed
	ErrUnknownCommand
	ErrEncryptFailed
	ErrTxBusy
	ErrUnsupported
)

func (ec ErrorCode) Error() string {
	return ec.String()
}

func (ec ErrorCode) String() string {
	switch ec {
	case ErrInvalidLength:
		return "invalid length"
	case ErrInvalidParam:
		return "invalid param"
	case ErrNoCallback:
		return "no callback"
	case ErrMACFailed:
		return "mac failed"
	case ErrUnknownCommand:
		return "unknown command"
	case ErrEncryptFailed:
		return "encrypt failed"
	case ErrTxBusy:
		return "tx busy"
	case ErrUnsupported:
		return "unsupported"

	default:
		return "unknown error"
	}
}

// Frame contains the [meshcore.Packet] received by a [Client] as well as radio
// and signal information.
//
// If an error is encountered during unmarshaling, [Frame.Err] will be set.
type Frame struct {
	// Port is the port number for the frame where the TNC contains multiple
	// radios.
	Port uint8

	// Packet is the [meshcore.Packet] received.
	//
	// If an error is encountered during unmarshaling, this will be nil.
	Packet *meshcore.Packet

	// SNR is the Signal to Noise Ratio observed after receipt of the packet.
	SNR float64

	// RSSI contains the Received Signal Strength Indicator observed after
	// receipt of the packet.
	RSSI int

	// Err is the error encountered unmarshaling the packet, or nil.
	Err error
}

// ResponseType is the MeshCore KISS Modem sub-command sent from TNC to Host in
// response to a request.
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#response-sub-commands-tnc-to-host
type ResponseType uint8

// Constants for [ResponseType].
const (
	ResponseIdentity         ResponseType = 0x81
	ResponseRandom           ResponseType = 0x82
	ResponseVerify           ResponseType = 0x83
	ResponseSignature        ResponseType = 0x84
	ResponseEncrypted        ResponseType = 0x85
	ResponseDecrypted        ResponseType = 0x86
	ResponseSharedSecret     ResponseType = 0x87
	ResponseHash             ResponseType = 0x88
	ResponseRadio            ResponseType = 0x8B
	ResponseTxPower          ResponseType = 0x8C
	ResponseCurrentRSSI      ResponseType = 0x8D
	ResponseChannelBusy      ResponseType = 0x8E
	ResponseAirtime          ResponseType = 0x8F
	ResponseNoiseFloor       ResponseType = 0x90
	ResponseVersion          ResponseType = 0x91
	ResponseStats            ResponseType = 0x92
	ResponseBattery          ResponseType = 0x93
	ResponseMCUTemp          ResponseType = 0x94
	ResponseSensors          ResponseType = 0x95
	ResponseDeviceName       ResponseType = 0x96
	ResponsePong             ResponseType = 0x97
	ResponseSignalReport     ResponseType = 0x9A
	ResponseCapabilities     ResponseType = 0x9B
	ResponseAGCResetInterval ResponseType = 0x9D
	ResponseFEMState         ResponseType = 0x9F
	ResponseRxBoostedGain    ResponseType = 0xA1
	ResponseOK               ResponseType = 0xF0
	ResponseError            ResponseType = 0xF1
	ResponseTxDone           ResponseType = 0xF8
	ResponseRxMeta           ResponseType = 0xF9
)

// Length returns the minimum length of the response body required by the
// response type.
//
// If the response does not expect a body, zero is returned.
func (rt ResponseType) Length() int {
	switch rt {
	case ResponseIdentity:
		return 32
	case ResponseRandom:
		return 1
	case ResponseVerify:
		return 1
	case ResponseSignature:
		return 64
	case ResponseEncrypted:
		return 3
	case ResponseDecrypted:
		return 1
	case ResponseSharedSecret:
		return 32
	case ResponseHash:
		return 32
	case ResponseRadio:
		return 10
	case ResponseTxPower:
		return 1
	case ResponseCurrentRSSI:
		return 1
	case ResponseChannelBusy:
		return 1
	case ResponseAirtime:
		return 4
	case ResponseNoiseFloor:
		return 2
	case ResponseVersion:
		return 1
	case ResponseStats:
		return 12
	case ResponseBattery:
		return 2
	case ResponseMCUTemp:
		return 2
	case ResponseSensors:
		return 1
	case ResponseDeviceName:
		return 1
	case ResponsePong:
		return 0
	case ResponseSignalReport:
		return 1
	case ResponseCapabilities:
		return 4
	case ResponseAGCResetInterval:
		return 2
	case ResponseFEMState:
		return 2
	case ResponseRxBoostedGain:
		return 1
	case ResponseError:
		return 1
	case ResponseTxDone:
		return 1
	case ResponseRxMeta:
		return 2

	default:
		return 0
	}
}

// ResponseType implements [Response] for response types that do not contain a
// body, to be returned directly from [Client.Do].
func (rt ResponseType) ResponseType() ResponseType {
	return rt
}

// RequestType returns the equivalent [RequestType] for the response type.
//
// Note: not all requests have a response.
func (rt ResponseType) RequestType() RequestType {
	return RequestType(rt &^ 0x80)
}

func (rt ResponseType) String() string {
	switch rt {
	case ResponseIdentity:
		return "Identity"
	case ResponseRandom:
		return "Random"
	case ResponseVerify:
		return "Verify"
	case ResponseSignature:
		return "Signature"
	case ResponseEncrypted:
		return "Encrypted"
	case ResponseDecrypted:
		return "Decrypted"
	case ResponseSharedSecret:
		return "SharedSecret"
	case ResponseHash:
		return "Hash"
	case ResponseRadio:
		return "Radio"
	case ResponseTxPower:
		return "TxPower"
	case ResponseCurrentRSSI:
		return "CurrentRSSI"
	case ResponseChannelBusy:
		return "ChannelBusy"
	case ResponseAirtime:
		return "Airtime"
	case ResponseNoiseFloor:
		return "NoiseFloor"
	case ResponseVersion:
		return "Version"
	case ResponseStats:
		return "Stats"
	case ResponseBattery:
		return "Battery"
	case ResponseMCUTemp:
		return "MCUTemp"
	case ResponseSensors:
		return "Sensors"
	case ResponseDeviceName:
		return "DeviceName"
	case ResponsePong:
		return "Pong"
	case ResponseSignalReport:
		return "SignalReport"
	case ResponseCapabilities:
		return "Capabilities"
	case ResponseAGCResetInterval:
		return "AGCResetInterval"
	case ResponseFEMState:
		return "FEMState"
	case ResponseRxBoostedGain:
		return "RxBoostedGain"
	case ResponseOK:
		return "OK"
	case ResponseError:
		return "Error"
	case ResponseTxDone:
		return "TxDone"
	case ResponseRxMeta:
		return "RxMeta"

	default:
		return fmt.Sprintf("Response(%d)", rt)
	}
}

// UnmarshalBinary implements [Response] for response types that do not contain
// a body, to be returned directly from [Client.Do].
//
// Note: an error is returned if a raw body to unmarshal is given.
func (rt ResponseType) UnmarshalBinary(raw []byte) error {
	if len(raw) != 0 {
		return fmt.Errorf("%s did not expect body, got %d bytes", rt, len(raw))
	}

	return nil
}

// RequestType is the MeshCore KISS Modem sub-command sent from Host to TNC as
// part of a SetHardware frame.
//
// References:
//   - https://docs.meshcore.io/kiss_modem_protocol/#request-sub-commands-host-to-tnc
type RequestType uint8

// Constants for [RequestType].
const (
	RequestGetIdentity RequestType = 1 + iota
	RequestGetRandom
	RequestVerifySignature
	RequestSignData
	RequestEncryptData
	RequestDecryptData
	RequestKeyExchange
	RequestHash
	RequestSetRadio
	RequestSetTxPower
	RequestGetRadio
	RequestGetTxPower
	RequestGetCurrentRSSI
	RequestIsChannelBusy
	RequestGetAirtime
	RequestGetNoiseFloor
	RequestGetVersion
	RequestGetStats
	RequestGetBattery
	RequestGetMCUTemp
	RequestGetSensors
	RequestGetDeviceName
	RequestPing
	RequestReboot
	RequestSetSignalReport
	RequestGetSignalReport
	RequestGetCapabilities
	RequestSetAGCResetInterval
	RequestGetAGCResetInterval
	RequestSetFEMState
	RequestGetGEMState
	RequestSetRxBoostedGain
	RequestGetRxBoostedGain
)

// AppendBinary implements [Request] for request types that do not contain a
// body, to be given directly to [Client.Do].
//
// Note: an error is returned if the request type expects a body.
func (rt RequestType) AppendBinary(b []byte) ([]byte, error) {
	if rt.Length() != 0 {
		return nil, fmt.Errorf("%s expected a body", rt)
	}

	return b, nil
}

// Length returns the minimum length of the request body required by the
// request type.
//
// If the request does not expect a body, zero is returned.
func (rt RequestType) Length() int {
	switch rt {
	case RequestGetRandom:
		return 1
	case RequestVerifySignature:
		return 96
	case RequestSignData:
		return 1
	case RequestEncryptData:
		return 32
	case RequestDecryptData:
		return 34
	case RequestKeyExchange:
		return 32
	case RequestHash:
		return 1
	case RequestSetRadio:
		return 10
	case RequestSetTxPower:
		return 1
	case RequestGetAirtime:
		return 1
	case RequestGetSensors:
		return 1
	case RequestSetSignalReport:
		return 1
	case RequestSetAGCResetInterval:
		return 2
	case RequestSetFEMState:
		return 2
	case RequestSetRxBoostedGain:
		return 1

	default:
		return 0
	}
}

// MarshalBinary implements [Request] for request types that do not contain a
// body, to be given directly to [Client.Do].
//
// Note: an error is returned if the request type expects a body.
func (rt RequestType) MarshalBinary() ([]byte, error) {
	return rt.AppendBinary([]byte{})
}

// ResponseType returns the equivalent [ResponseType] for the request type.
//
// Note: not all requests have a response.
func (rt RequestType) ResponseType() ResponseType {
	return ResponseType(rt & 0x80)
}

// RequestType implements [Request] for request types that do not contain a
// body, to be given directly to [Client.Do].
func (rt RequestType) RequestType() RequestType {
	return rt
}

func (rt RequestType) String() string {
	switch rt {
	case RequestGetIdentity:
		return "GetIdentity"
	case RequestGetRandom:
		return "GetRandom"
	case RequestVerifySignature:
		return "VerifySignature"
	case RequestSignData:
		return "SignData"
	case RequestEncryptData:
		return "EncryptData"
	case RequestDecryptData:
		return "DecryptData"
	case RequestKeyExchange:
		return "KeyExchange"
	case RequestHash:
		return "Hash"
	case RequestSetRadio:
		return "SetRadio"
	case RequestSetTxPower:
		return "SetTxPower"
	case RequestGetRadio:
		return "GetRadio"
	case RequestGetTxPower:
		return "GetTxPower"
	case RequestGetCurrentRSSI:
		return "GetCurrentRSSI"
	case RequestIsChannelBusy:
		return "IsChannelBusy"
	case RequestGetAirtime:
		return "GetAirtime"
	case RequestGetNoiseFloor:
		return "GetNoiseFloor"
	case RequestGetVersion:
		return "GetVersion"
	case RequestGetStats:
		return "GetStats"
	case RequestGetBattery:
		return "GetBattery"
	case RequestGetMCUTemp:
		return "GetMCUTemp"
	case RequestGetSensors:
		return "GetSensors"
	case RequestGetDeviceName:
		return "GetDeviceName"
	case RequestPing:
		return "Ping"
	case RequestReboot:
		return "Reboot"
	case RequestSetSignalReport:
		return "SetSignalReport"
	case RequestGetSignalReport:
		return "GetSignalReport"
	case RequestGetCapabilities:
		return "GetCapabilities"
	case RequestSetAGCResetInterval:
		return "SetAGCResetInterval"
	case RequestGetAGCResetInterval:
		return "GetAGCResetInterval"
	case RequestSetFEMState:
		return "SetFEMState"
	case RequestGetGEMState:
		return "GetGEMState"
	case RequestSetRxBoostedGain:
		return "SetRxBoostedGain"
	case RequestGetRxBoostedGain:
		return "GetRxBoostedGain"

	default:
		return fmt.Sprintf("Request(%d)", rt)
	}
}
