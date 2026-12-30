// Copyright 2026 James Cunningham
// SPDX-License-Identifier: BSD-3-Clause
//
// Use of this source code is governed by a BSD-style license that can be found
// in the LICENSE file or at https://opensource.org/license/BSD-3-clause

// Package cli implements helpers and templating for command-line interfaces.
package cli

// IsTerm returns true if the current process output is connected to a terminal
// emulator.
func IsTerm() bool {
	return isTerm()
}
