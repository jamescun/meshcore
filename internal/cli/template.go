// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

package cli

import (
	"encoding"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"text/template"
	"time"
	"unsafe"
)

// ParseTemplate compiles a template using the Go text/template package, with
// additional helper functions available for building interfaces for the
// terminal. Color may optionally be enabled/disabled, when disabled, color
// functions become a no-op.
//
// Functions:
//   - add .A .B -> int
//   - color -> bool
//   - div .A .B -> int
//   - dump .Indent .Bytes -> string
//   - hex .Bytes ->
//   - lower .String -> string
//   - mul .A .B -> int
//   - since .Time -> time.Duration
//   - sub .A .B -> int
//   - title .String -> string
//   - trim .String -> string
//   - until .Time -> time.Duration
//   - upper .String -> string
//
// Color and Text Functions:
//   - fg (black, red, green, yellow, blue, magenta, cyan, white, N) -> string
//   - bg (black, red, green, yellow, blue, magenta, cyan, white, N) -> string
//   - ink .Value -> string
//   - bold -> string
//   - faint -> string
//   - italic -> string
//   - underline -> string
//   - blink -> string
//   - reset -> string
func ParseTemplate(text string, color bool) (*template.Template, error) {
	funcs := template.FuncMap{
		"add": add,
		"color": func() bool {
			return color
		},
		"div": div,
		"dump": func(indent int, v any) (string, error) {
			return hexDump(indent, v, color)
		},
		"hex":   toHex,
		"lower": strings.ToLower,
		"mul":   mul,
		"since": since,
		"sub":   sub,
		"title": toTitle,
		"trim":  strings.TrimSpace,
		"until": until,
		"upper": strings.ToUpper,
	}

	if color {
		funcs["fg"] = fg
		funcs["bg"] = bg
		funcs["ink"] = ink
		funcs["bold"] = bold
		funcs["faint"] = faint
		funcs["italic"] = italic
		funcs["underline"] = underline
		funcs["blink"] = blink
		funcs["reset"] = reset
	} else {
		funcs["fg"] = noopArg1
		funcs["bg"] = noopArg1
		funcs["ink"] = noopArg1
		funcs["bold"] = noop
		funcs["faint"] = noop
		funcs["italic"] = noop
		funcs["underline"] = noop
		funcs["blink"] = noop
		funcs["reset"] = noop
	}

	tpl, err := template.New("").Funcs(funcs).Parse(text)
	if err != nil {
		return nil, fmt.Errorf("could not compile template: %w", err)
	}

	return tpl, nil
}

func add(a, b any) (int, error) {
	vA, err := toInt(a)
	if err != nil {
		return 0, err
	}

	vB, err := toInt(b)
	if err != nil {
		return 0, err
	}

	return vA + vB, nil
}

func sub(a, b any) (int, error) {
	vA, err := toInt(a)
	if err != nil {
		return 0, err
	}

	vB, err := toInt(b)
	if err != nil {
		return 0, err
	}

	return vA - vB, nil
}

func mul(a, b any) (int, error) {
	vA, err := toInt(a)
	if err != nil {
		return 0, err
	}

	vB, err := toInt(b)
	if err != nil {
		return 0, err
	}

	return vA * vB, nil
}

func div(a, b any) (int, error) {
	vA, err := toInt(a)
	if err != nil {
		return 0, err
	}

	vB, err := toInt(b)
	if err != nil {
		return 0, err
	}

	return vA / vB, nil
}

// toTitle returns a string in title case.
func toTitle(v any) (string, error) {
	switch v := v.(type) {
	case string:
		return strings.Title(v), nil
	case interface{ String() string }:
		return strings.Title(v.String()), nil

	default:
		return "", fmt.Errorf("unknown string type %T", v)
	}
}

func toInt(v any) (int, error) {
	switch v := v.(type) {
	case int8:
		return int(v), nil
	case int16:
		return int(v), nil
	case int32:
		return int(v), nil
	case int:
		return v, nil
	case int64:
		return int(v), nil

	default:
		return 0, fmt.Errorf("unknown integer type %T", v)
	}
}

// bold returns the ANSI escape sequence for bold text.
func bold() string {
	return "\x1B[1m"
}

// faint returns the ANSI escape sequence for faint text.
func faint() string {
	return "\x1B[2m"
}

// italic returns the ANSI escape sequence for italic text.
func italic() string {
	return "\x1B[3m"
}

// underline returns the ANSI escape sequence for underlined text.
func underline() string {
	return "\x1B[4m"
}

// blink returns the ANSI escape sequence for blinking text.
func blink() string {
	return "\x1B[5m"
}

// fg returns the ANSI escape sequence for foreground color, with constants for
// black, red, green, yellow, blue, magenta, cyan and white.
func fg(v any) (string, error) {
	var color string

	switch v := v.(type) {
	case string:
		switch v {
		case "black":
			color = "30"
		case "red":
			color = "31"
		case "green":
			color = "32"
		case "yellow":
			color = "33"
		case "blue":
			color = "34"
		case "magenta":
			color = "35"
		case "cyan":
			color = "36"
		case "white":
			color = "37"
		default:
			color = v
		}

	case int:
		color = strconv.FormatInt(int64(v), 10)

	default:
		return "", fmt.Errorf("unknown color type %T", v)
	}

	return "\x1B[" + color + "m", nil
}

// bg returns the ANSI escape sequence for background color, with constants for
// black, red, green, yellow, blue, magenta, cyan and white.
func bg(v any) (string, error) {
	var color string

	switch v := v.(type) {
	case string:
		switch v {
		case "black":
			color = "40"
		case "red":
			color = "41"
		case "green":
			color = "42"
		case "yellow":
			color = "43"
		case "blue":
			color = "44"
		case "magenta":
			color = "45"
		case "cyan":
			color = "46"
		case "white":
			color = "47"
		default:
			color = v
		}

	case int:
		color = strconv.FormatInt(int64(v), 10)

	default:
		return "", fmt.Errorf("unknown color type %T", v)
	}

	return "\x1B[" + color + "m", nil
}

// ink returns the ANSI escape sequence for the green or red foreground color
// if the given number is positive or negative respectively.
func ink(v any) (string, error) {
	negative := false

	switch v := v.(type) {
	case int8:
		negative = v < 0
	case int16:
		negative = v < 0
	case int32:
		negative = v < 0
	case int:
		negative = v < 0
	case int64:
		negative = v < 0
	case float32:
		negative = v < 0
	case float64:
		negative = v < 0

	default:
		return "", fmt.Errorf("unknown number type %T", v)
	}

	if negative {
		return "\x1B[31m", nil
	}

	return "\x1B[32m", nil
}

// reset returns the ANSI escape sequence to reset color and text styling.
func reset() string {
	return "\x1B[0m"
}

// noop is a no-op function that does nothing.
func noop() string {
	return ""
}

// noopArg1 is a no-op function that does nothing and accepts one argument.
func noopArg1(_ any) string {
	return ""
}

// toBytes converts multiple types that can be expressed as []byte to []byte.
func toBytes(v any) ([]byte, error) {
	switch v := v.(type) {
	case uint8:
		return []byte{v}, nil
	case uint16:
		return binary.LittleEndian.AppendUint16(nil, v), nil
	case uint32:
		return binary.LittleEndian.AppendUint32(nil, v), nil
	case uint64:
		return binary.LittleEndian.AppendUint64(nil, v), nil
	case []byte:
		return v, nil
	case string:
		return []byte(v), nil

	// common sizes of byte arrays.
	case [1]byte:
		return v[:], nil
	case [2]byte:
		return v[:], nil
	case [3]byte:
		return v[:], nil
	case [4]byte:
		return v[:], nil
	case [32]byte:
		return v[:], nil
	case [64]byte:
		return v[:], nil

	// common interfaces to get bytes.
	case encoding.BinaryMarshaler:
		return v.MarshalBinary()
	case encoding.BinaryAppender:
		return v.AppendBinary(nil)
	case interface{ Bytes() []byte }:
		return v.Bytes(), nil
	case interface{ ToBytes() []byte }:
		return v.ToBytes(), nil

	default:
		return nil, fmt.Errorf("unknown bytes type %T", v)
	}
}

// toHex returns the hex-encoded representation of bytes.
func toHex(v any) (string, error) {
	b, err := toBytes(v)
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(b), nil
}

// until returns the [time.Duration] until the current time.
func until(v any) (time.Duration, error) {
	switch v := v.(type) {
	case time.Time:
		return time.Until(v), nil

	case *time.Time:
		return time.Until(*v), nil

	default:
		return 0, fmt.Errorf("unknown time type %T", v)
	}
}

// since returns the [time.Duration] since the current time.
func since(v any) (time.Duration, error) {
	switch v := v.(type) {
	case time.Time:
		return time.Since(v), nil

	case *time.Time:
		return time.Since(*v), nil

	default:
		return 0, fmt.Errorf("unknown time type %T", v)
	}
}

// hexDump converts bytes to a hex dump, optionally indented and colored.
func hexDump(indent int, v any, color bool) (string, error) {
	src, err := toBytes(v)
	if err != nil {
		return "", err
	}

	dst := make([]byte, 0, (len(src)/16)*84)

	for offset := 0; offset < len(src); offset += 16 {
		dst = hexDumpLine(dst, indent, uint32(offset), src[offset:], color)
	}

	return unsafe.String(unsafe.SliceData(dst), len(dst)), nil //nolint
}

// hexDumpLine encodes a single 16-byte line of the hex dump.
func hexDumpLine(dst []byte, indent int, offset uint32, src []byte, color bool) []byte {
	const charset = `0123456789abcdef`

	if len(src) > 16 {
		src = src[:16]
	}

	for range indent {
		dst = append(dst, ' ')
	}

	if color {
		dst = append(dst, 0x1B, '[', '2', 'm') // faint.
	}

	dst = append(dst, charset[byte(offset>>24)>>4], charset[byte(offset>>24)&0x0F]) //nolint
	dst = append(dst, charset[byte(offset>>16)>>4], charset[byte(offset>>16)&0x0F]) //nolint
	dst = append(dst, charset[byte(offset>>8)>>4], charset[byte(offset>>8)&0x0F])   //nolint
	dst = append(dst, charset[byte(offset)>>4], charset[byte(offset)&0x0F])         //nolint
	dst = append(dst, ' ', ' ')

	if color {
		dst = append(dst, 0x1B, '[', '0', 'm') // reset.
	}

	for i := range 16 {
		if i < len(src) {
			dst = append(dst, charset[src[i]>>4], charset[src[i]&0x0F], ' ')
		} else {
			dst = append(dst, ' ', ' ', ' ')
		}

		if i == 7 {
			dst = append(dst, ' ')
		}
	}

	if color {
		dst = append(dst, ' ', 0x1B, '[', '2', 'm', '|', 0x1B, '[', '0', 'm') // faint, reset.
	} else {
		dst = append(dst, ' ', '|')
	}

	for _, b := range src {
		if b < 32 || b > 126 {
			if color {
				dst = append(dst, 0x1B, '[', '2', 'm') // faint.
			}

			dst = append(dst, '.')
		} else {
			if color {
				dst = append(dst, 0x1B, '[', '1', 'm') // bold.
			}

			dst = append(dst, b)
		}

		if color {
			dst = append(dst, 0x1B, '[', '0', 'm') // reset.
		}
	}

	if color {
		dst = append(dst, 0x1B, '[', '2', 'm', '|', 0x1B, '[', '0', 'm', '\n') // faint, reset.
	} else {
		dst = append(dst, '|', '\n')
	}

	return dst
}
