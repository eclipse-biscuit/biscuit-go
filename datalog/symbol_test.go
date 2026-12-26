// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import "testing"

func TestQuote(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: `""`},
		{name: "plain", input: "hello", want: `"hello"`},
		{name: "quotes", input: `a"b`, want: `"a\"b"`},
		{name: "backslash", input: `a\b`, want: `"a\\b"`},
		{name: "both and utf8", input: `é"\`, want: `"é\"\\"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Quote(tc.input); got != tc.want {
				t.Fatalf("Quote(%q) = %q, want %q", tc.input, got, tc.want)
			}
		})
	}
}
