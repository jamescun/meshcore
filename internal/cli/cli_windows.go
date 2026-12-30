// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

//go:build windows

package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

func isTerm() bool {
	var st uint32
	err := windows.GetConsoleMode(windows.Handle(os.Stdout.Fd()), &st)
	return err == nil
}
