// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	biscuitcrypto "github.com/eclipse-biscuit/biscuit-go/v2/internal/crypto"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
)

// CheckKind selects how a Check evaluates its queries.
type CheckKind = datalog.CheckKind

const (
	CheckKindOne    CheckKind = datalog.CheckKindOne
	CheckKindAll    CheckKind = datalog.CheckKindAll
	CheckKindReject CheckKind = datalog.CheckKindReject
)

// ScopeType identifies the kind of a `trusting` scope entry.
type ScopeType = datalog.ScopeType

const (
	ScopeAuthority ScopeType = datalog.ScopeAuthority
	ScopePrevious  ScopeType = datalog.ScopePrevious
	ScopePublicKey ScopeType = datalog.ScopePublicKey
)

// PublicKey identifies a block or third-party signing key in a scope.
type PublicKey struct {
	Algorithm pb.PublicKey_Algorithm
	Key       []byte
}

func (pk PublicKey) Equal(other PublicKey) bool {
	return pk.Algorithm == other.Algorithm && bytes.Equal(pk.Key, other.Key)
}

func (pk PublicKey) String() string {
	return datalog.PublicKey{Algorithm: pk.Algorithm, Key: pk.Key}.String()
}

func (pk PublicKey) toDatalog() datalog.PublicKey {
	return datalog.PublicKey{
		Algorithm: pk.Algorithm,
		Key:       slices.Clone(pk.Key),
	}
}

// verifierFromPublicKey builds a Verifier from a supported public key
// (ed25519.PublicKey, P-256 *ecdsa.PublicKey, PublicKey, or *PublicKey).
func verifierFromPublicKey(pub crypto.PublicKey) (biscuitcrypto.Verifier, error) {
	switch k := pub.(type) {
	case PublicKey:
		return biscuitcrypto.NewVerifierFromPB(k.Algorithm, k.Key)
	case *PublicKey:
		if k == nil {
			return nil, ErrInvalidKeySize
		}
		return biscuitcrypto.NewVerifierFromPB(k.Algorithm, k.Key)
	default:
		return biscuitcrypto.NewSigVerifier(pub)
	}
}

// PublicKeyFrom encodes a supported public key (ed25519.PublicKey,
// P-256 *ecdsa.PublicKey, or PublicKey) into a validated biscuit PublicKey.
func PublicKeyFrom(pub crypto.PublicKey) (PublicKey, error) {
	v, err := verifierFromPublicKey(pub)
	if err != nil {
		return PublicKey{}, err
	}
	return PublicKey{
		Algorithm: v.Algorithm(),
		Key:       v.PublicKeyBytes(),
	}, nil
}

// ParsePublicKey parses a Datalog public key literal (`ed25519/<hex>` or
// `secp256r1/<hex>`).
func ParsePublicKey(s string) (PublicKey, error) {
	algName, hexBytes, ok := strings.Cut(s, "/")
	if !ok {
		return PublicKey{}, fmt.Errorf("biscuit: invalid public key %q", s)
	}
	var alg pb.PublicKey_Algorithm
	switch algName {
	case "ed25519":
		alg = pb.PublicKey_Ed25519
	case "secp256r1":
		alg = pb.PublicKey_SECP256R1
	default:
		return PublicKey{}, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, algName)
	}
	raw, err := hex.DecodeString(hexBytes)
	if err != nil {
		return PublicKey{}, fmt.Errorf("biscuit: invalid public key hex: %w", err)
	}
	if _, err := biscuitcrypto.NewVerifierFromPB(alg, raw); err != nil {
		return PublicKey{}, err
	}
	return PublicKey{Algorithm: alg, Key: raw}, nil
}

// Scope is one entry of a `trusting` clause on a block, rule, check, or policy.
type Scope struct {
	Type      ScopeType
	PublicKey PublicKey
}

// TrustingAuthority returns a scope trusting the authority block.
func TrustingAuthority() Scope { return Scope{Type: ScopeAuthority} }

// TrustingPrevious returns a scope trusting all preceding blocks.
func TrustingPrevious() Scope { return Scope{Type: ScopePrevious} }

// TrustingPublicKey returns a scope trusting third-party blocks signed by pk.
func TrustingPublicKey(pk PublicKey) Scope {
	return Scope{
		Type: ScopePublicKey,
		PublicKey: PublicKey{
			Algorithm: pk.Algorithm,
			Key:       slices.Clone(pk.Key),
		},
	}
}

func (s Scope) convert(publicKeys *datalog.PublicKeyTable) datalog.Scope {
	switch s.Type {
	case ScopePublicKey:
		if publicKeys == nil {
			return datalog.Scope{Type: datalog.ScopePublicKey}
		}
		idx := publicKeys.Insert(s.PublicKey.toDatalog())
		return datalog.Scope{
			Type:                datalog.ScopePublicKey,
			PublicKeyTableIndex: idx,
		}
	default:
		return datalog.Scope{Type: s.Type}
	}
}

func fromDatalogScope(publicKeys *datalog.PublicKeyTable, s datalog.Scope) (Scope, error) {
	switch s.Type {
	case datalog.ScopeAuthority:
		return Scope{Type: ScopeAuthority}, nil
	case datalog.ScopePrevious:
		return Scope{Type: ScopePrevious}, nil
	case datalog.ScopePublicKey:
		if publicKeys == nil || s.PublicKeyTableIndex >= uint64(len(*publicKeys)) {
			return Scope{}, errors.New("biscuit: public key scope index out of range")
		}
		pk := (*publicKeys)[s.PublicKeyTableIndex]
		return Scope{
			Type: ScopePublicKey,
			PublicKey: PublicKey{
				Algorithm: pk.Algorithm,
				Key:       slices.Clone(pk.Key),
			},
		}, nil
	default:
		return Scope{}, fmt.Errorf("biscuit: unsupported scope type: %d", s.Type)
	}
}

func convertScopes(scopes []Scope, publicKeys *datalog.PublicKeyTable) []datalog.Scope {
	if len(scopes) == 0 {
		return nil
	}
	out := make([]datalog.Scope, len(scopes))
	for i, s := range scopes {
		out[i] = s.convert(publicKeys)
	}
	return out
}

func fromDatalogScopes(publicKeys *datalog.PublicKeyTable, scopes []datalog.Scope) ([]Scope, error) {
	if len(scopes) == 0 {
		return nil, nil
	}
	out := make([]Scope, len(scopes))
	for i, s := range scopes {
		sc, err := fromDatalogScope(publicKeys, s)
		if err != nil {
			return nil, err
		}
		out[i] = sc
	}
	return out, nil
}
