// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"fmt"
	"strings"
)

// ScopeType identifies the kind of entry in a `trusting` clause.
type ScopeType uint

const (
	ScopeAuthority ScopeType = iota
	ScopePrevious
	ScopePublicKey
)

// Scope is one entry of a `trusting` clause.
type Scope struct {
	Type                ScopeType
	PublicKeyTableIndex uint64
}

func (s Scope) String(publicKeys *PublicKeyTable) string {
	switch s.Type {
	case ScopeAuthority:
		return "authority"
	case ScopePrevious:
		return "previous"
	case ScopePublicKey:
		if publicKeys != nil && s.PublicKeyTableIndex < uint64(len(*publicKeys)) {
			return (*publicKeys)[s.PublicKeyTableIndex].String()
		}
		return fmt.Sprintf("pubkey(%d)", s.PublicKeyTableIndex)
	default:
		return fmt.Sprintf("scope(%d)", s.Type)
	}
}

// ValidateScopes rejects any Scope with an unknown ScopeType.
func ValidateScopes(scopes []Scope) error {
	for _, s := range scopes {
		switch s.Type {
		case ScopeAuthority, ScopePrevious, ScopePublicKey:
		default:
			return fmt.Errorf("datalog: unsupported scope type %d", s.Type)
		}
	}
	return nil
}

// ScopesString prints a `trusting` clause, or empty string when scopes is empty.
func ScopesString(scopes []Scope, publicKeys *PublicKeyTable) string {
	if len(scopes) == 0 {
		return ""
	}
	parts := make([]string, len(scopes))
	for i, s := range scopes {
		parts[i] = s.String(publicKeys)
	}
	return " trusting " + strings.Join(parts, ", ")
}
