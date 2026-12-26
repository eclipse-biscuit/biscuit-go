// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
)

// PublicKey is a public key entry in a token's public key table.
type PublicKey struct {
	Key       []byte
	Algorithm pb.PublicKey_Algorithm
}

func (pk PublicKey) Equal(other PublicKey) bool {
	return pk.Algorithm == other.Algorithm && bytes.Equal(pk.Key, other.Key)
}

func (pk PublicKey) String() string {
	var alg string
	switch pk.Algorithm {
	case pb.PublicKey_Ed25519:
		alg = "ed25519"
	case pb.PublicKey_SECP256R1:
		alg = "secp256r1"
	default:
		alg = fmt.Sprintf("algorithm(%d)", int32(pk.Algorithm))
	}
	return alg + "/" + hex.EncodeToString(pk.Key)
}

// PublicKeyTable interns public keys referenced by `trusting` scopes across
// blocks and third-party blocks.
type PublicKeyTable []PublicKey

func NewPublicKeyTable() *PublicKeyTable {
	result := make(PublicKeyTable, 0)
	return &result
}

func (t *PublicKeyTable) Clone() *PublicKeyTable {
	if t == nil {
		return nil
	}
	result := make(PublicKeyTable, len(*t))
	for i, pk := range *t {
		pk.Key = slices.Clone(pk.Key)
		result[i] = pk
	}
	return &result
}

func (t *PublicKeyTable) Insert(newKey PublicKey) uint64 {
	for index, existingKey := range *t {
		if existingKey.Equal(newKey) {
			return uint64(index)
		}
	}
	newKey.Key = slices.Clone(newKey.Key)
	*t = append(*t, newKey)
	return uint64(len(*t) - 1)
}

func (t *PublicKeyTable) Extend(other *PublicKeyTable) {
	if other == nil {
		return
	}
	for _, otherPublicKey := range *other {
		t.Insert(otherPublicKey)
	}
}

func (t *PublicKeyTable) Index(pk PublicKey) (int, bool) {
	for i, existingKey := range *t {
		if existingKey.Equal(pk) {
			return i, true
		}
	}
	return -1, false
}

// IsDisjoint reports whether t and other share no public keys.
func (t *PublicKeyTable) IsDisjoint(other *PublicKeyTable) bool {
	if t == nil || other == nil {
		return true
	}
	for _, pk := range *other {
		if _, ok := t.Index(pk); ok {
			return false
		}
	}
	return true
}

// SplitOff returns a newly allocated table containing the elements in [at, len)
// and truncates the receiver to [0, at).
func (t *PublicKeyTable) SplitOff(at int) *PublicKeyTable {
	if at < 0 || at > len(*t) {
		panic("split index out of bound")
	}
	newTable := make(PublicKeyTable, len(*t)-at)
	for i, pk := range (*t)[at:] {
		pk.Key = slices.Clone(pk.Key)
		newTable[i] = pk
	}
	*t = (*t)[:at]
	return &newTable
}
