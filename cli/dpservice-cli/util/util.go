// SPDX-FileCopyrightText: Contributors to the IronCore project
// SPDX-License-Identifier: Apache-2.0

package util

var (
	BuildVersion string
)

func Must(err error) {
	if err != nil {
		panic(err)
	}
}
