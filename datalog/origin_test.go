// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"math"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
)

func TestOriginAndTrustedOrigin(t *testing.T) {
	tests := []struct {
		name        string
		trusted     TrustedOrigin
		wantContain []Origin
		wantReject  []Origin
		wantStr     string
	}{
		{
			name:        "default trusts authority and authorizer",
			trusted:     DefaultTrustedOrigin(),
			wantContain: []Origin{NewOrigin(0), NewOrigin(AuthorizerBlockID), NewOrigin(0, AuthorizerBlockID)},
			wantReject:  []Origin{NewOrigin(1), NewOrigin(0, 1)},
			wantStr:     "[0, authorizer]",
		},
		{
			name:        "contiguous prefix folds into range",
			trusted:     NewTrustedOrigin(0, 1, 2, 3, AuthorizerBlockID),
			wantContain: []Origin{NewOrigin(0, 2, 3, AuthorizerBlockID)},
			wantReject:  []Origin{NewOrigin(4)},
			wantStr:     "[0, 1, 2, 3, authorizer]",
		},
		{
			name:        "sparse IDs",
			trusted:     NewTrustedOrigin(0, 20000, AuthorizerBlockID),
			wantContain: []Origin{NewOrigin(0, 20000, AuthorizerBlockID)},
			wantReject:  []Origin{NewOrigin(1), NewOrigin(19999)},
			wantStr:     "[0, 20000, authorizer]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, o := range tc.wantContain {
				if !tc.trusted.Contains(o) {
					t.Errorf("%v.Contains(%v) = false, want true", tc.trusted, o)
				}
			}
			for _, o := range tc.wantReject {
				if tc.trusted.Contains(o) {
					t.Errorf("%v.Contains(%v) = true, want false", tc.trusted, o)
				}
			}
			if got := tc.trusted.String(); got != tc.wantStr {
				t.Errorf("String() = %q, want %q", got, tc.wantStr)
			}
		})
	}
}

func TestNewTrustedOriginFromScopes(t *testing.T) {
	var reg SignatureRegistry
	reg.Insert(0, 2, 4)

	tests := []struct {
		name        string
		blockScopes []Scope
		ruleScopes  []Scope
		blockID     BlockID
		want        TrustedOrigin
	}{
		{
			name:    "default when no scopes",
			blockID: 2,
			want:    NewTrustedOrigin(0, 2, AuthorizerBlockID),
		},
		{
			name:       "trusting previous from block 3",
			ruleScopes: []Scope{{Type: ScopePrevious}},
			blockID:    3,
			want:       NewTrustedOrigin(0, 1, 2, 3, AuthorizerBlockID),
		},
		{
			name:       "trusting previous ignored in authorizer",
			ruleScopes: []Scope{{Type: ScopePrevious}},
			blockID:    AuthorizerBlockID,
			want:       NewTrustedOrigin(AuthorizerBlockID),
		},
		{
			name:        "rule scopes override block scopes",
			blockScopes: []Scope{{Type: ScopeAuthority}},
			ruleScopes:  []Scope{{Type: ScopePublicKey, PublicKeyTableIndex: 0}},
			blockID:     1,
			want:        NewTrustedOrigin(1, 2, 4, AuthorizerBlockID),
		},
		{
			name:        "inherits block scopes when rule scopes empty",
			blockScopes: []Scope{{Type: ScopeAuthority}, {Type: ScopePublicKey, PublicKeyTableIndex: 0}},
			blockID:     3,
			want:        NewTrustedOrigin(0, 2, 3, 4, AuthorizerBlockID),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := NewTrustedOriginFromScopes(tc.blockScopes, tc.ruleScopes, tc.blockID, reg)
			if !got.Equal(tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPublicKeyTableAndScopesString(t *testing.T) {
	tbl := NewPublicKeyTable()
	k1 := PublicKey{Algorithm: pb.PublicKey_Ed25519, Key: []byte{0xaa, 0xbb}}
	k2 := PublicKey{Algorithm: pb.PublicKey_SECP256R1, Key: []byte{0x02, 0xcc}}

	if idx := tbl.Insert(k1); idx != 0 {
		t.Fatalf("Insert(k1) = %d, want 0", idx)
	}
	if idx := tbl.Insert(k1); idx != 0 {
		t.Fatalf("duplicate Insert(k1) = %d, want 0", idx)
	}
	if idx := tbl.Insert(k2); idx != 1 {
		t.Fatalf("Insert(k2) = %d, want 1", idx)
	}

	if idx, ok := tbl.Index(k2); !ok || idx != 1 {
		t.Fatalf("Index(k2) = (%d, %v), want (1, true)", idx, ok)
	}

	clone := tbl.Clone()
	tail := clone.SplitOff(1)
	if len(*clone) != 1 || len(*tail) != 1 || !(*tail)[0].Equal(k2) {
		t.Fatalf("SplitOff got clone=%v tail=%v", clone, tail)
	}

	got := ScopesString([]Scope{
		{Type: ScopeAuthority},
		{Type: ScopePrevious},
		{Type: ScopePublicKey, PublicKeyTableIndex: 0},
		{Type: ScopePublicKey, PublicKeyTableIndex: 1},
	}, tbl)
	want := " trusting authority, previous, ed25519/aabb, secp256r1/02cc"
	if got != want {
		t.Fatalf("ScopesString = %q, want %q", got, want)
	}
}

func TestPublicKeyTableIsDisjoint(t *testing.T) {
	k1 := PublicKey{Algorithm: pb.PublicKey_Ed25519, Key: []byte{0x01}}
	k2 := PublicKey{Algorithm: pb.PublicKey_Ed25519, Key: []byte{0x02}}
	k1P256 := PublicKey{Algorithm: pb.PublicKey_SECP256R1, Key: []byte{0x01}}

	makeTbl := func(keys ...PublicKey) *PublicKeyTable {
		tbl := NewPublicKeyTable()
		for _, k := range keys {
			tbl.Insert(k)
		}
		return tbl
	}

	tests := []struct {
		name string
		a, b *PublicKeyTable
		want bool
	}{
		{name: "both nil", a: nil, b: nil, want: true},
		{name: "left nil", a: nil, b: makeTbl(k1), want: true},
		{name: "right nil", a: makeTbl(k1), b: nil, want: true},
		{name: "disjoint keys", a: makeTbl(k1), b: makeTbl(k2), want: true},
		{name: "same bytes different algorithm", a: makeTbl(k1), b: makeTbl(k1P256), want: true},
		{name: "overlapping key", a: makeTbl(k1, k2), b: makeTbl(k2), want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.a.IsDisjoint(tc.b); got != tc.want {
				t.Fatalf("IsDisjoint() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestScopeStringOutOfBounds(t *testing.T) {
	tbl := NewPublicKeyTable()
	tbl.Insert(PublicKey{Algorithm: pb.PublicKey_Ed25519, Key: []byte{0xaa}})

	tests := []struct {
		name  string
		index uint64
		want  string
	}{
		{name: "in bounds", index: 0, want: "ed25519/aa"},
		{name: "one past end", index: 1, want: "pubkey(1)"},
		{name: "high bit set", index: 1 << 63, want: "pubkey(9223372036854775808)"},
		{name: "max uint64", index: math.MaxUint64, want: "pubkey(18446744073709551615)"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := Scope{Type: ScopePublicKey, PublicKeyTableIndex: tc.index}
			if got := s.String(tbl); got != tc.want {
				t.Fatalf("Scope.String() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestTrustedOriginWithImmutability(t *testing.T) {
	base := NewTrustedOrigin(5)
	withAuth := base.With(AuthorizerBlockID)
	withMore := withAuth.With(6, 5)

	if base.Contains(NewOrigin(AuthorizerBlockID)) || base.Contains(NewOrigin(6)) {
		t.Fatalf("base mutated: %v", base)
	}
	if !withAuth.Contains(NewOrigin(5, AuthorizerBlockID)) || withAuth.Contains(NewOrigin(6)) {
		t.Fatalf("withAuth unexpected: %v", withAuth)
	}
	if !withMore.Contains(NewOrigin(5, 6, AuthorizerBlockID)) {
		t.Fatalf("withMore missing expected IDs: %v", withMore)
	}
}
