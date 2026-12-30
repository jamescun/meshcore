// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

//go:build unix

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

func isTerm() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdout.Fd()), ioctlGetTermios)
	return err == nil
}
