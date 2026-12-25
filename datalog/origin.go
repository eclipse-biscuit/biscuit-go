// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// BlockID identifies the source of a fact or rule: the authority block is 0,
// subsequent blocks count up, and the authorizer is AuthorizerBlockID.
type BlockID uint64

const AuthorizerBlockID BlockID = math.MaxUint64

func (b BlockID) String() string {
	if b == AuthorizerBlockID {
		return "authorizer"
	}
	return strconv.FormatUint(uint64(b), 10)
}

// Origin is the sorted, deduplicated set of blocks a fact derives from.
type Origin []BlockID

func NewOrigin(ids ...BlockID) Origin {
	return Origin(nil).With(ids...)
}

// With returns a copy of o extended with ids.
func (o Origin) With(ids ...BlockID) Origin {
	res := make(Origin, 0, len(o)+len(ids))
	res = append(res, o...)
	res = append(res, ids...)
	slices.Sort(res)
	return slices.Compact(res)
}

func (o Origin) Union(other Origin) Origin {
	return o.With(other...)
}

func (o Origin) Equal(other Origin) bool {
	return slices.Equal(o, other)
}

// Compare orders origins lexicographically by block ID (authorizer sorts last).
func (o Origin) Compare(other Origin) int {
	return slices.Compare(o, other)
}

func (o Origin) String() string {
	ids := make([]string, len(o))
	for i, id := range o {
		ids[i] = id.String()
	}
	return fmt.Sprintf("[%s]", strings.Join(ids, ", "))
}

// TrustedOrigin is the set of blocks a rule, check, or policy may read facts
// from. Any contiguous prefix [0..through] is kept via hasThrough/through so
// `trusting previous` works in O(1) space and time for any BlockID.
type TrustedOrigin struct {
	hasAuthorizer bool
	hasThrough    bool
	through       BlockID
	ids           Origin
}

// DefaultTrustedOrigin trusts the authority block and the authorizer.
func DefaultTrustedOrigin() TrustedOrigin {
	return NewTrustedOrigin(0, AuthorizerBlockID)
}

func NewTrustedOrigin(ids ...BlockID) TrustedOrigin {
	return TrustedOrigin{}.With(ids...)
}

func (t TrustedOrigin) containsID(id BlockID) bool {
	if id == AuthorizerBlockID {
		return t.hasAuthorizer
	}
	if t.hasThrough && id <= t.through {
		return true
	}
	_, found := slices.BinarySearch(t.ids, id)
	return found
}

func (t TrustedOrigin) normalize() TrustedOrigin {
	if len(t.ids) == 0 {
		return t
	}
	slices.Sort(t.ids)
	t.ids = slices.Compact(t.ids)
	if t.ids[len(t.ids)-1] == AuthorizerBlockID {
		t.hasAuthorizer = true
		t.ids = t.ids[:len(t.ids)-1]
	}
	start := 0
	for start < len(t.ids) {
		id := t.ids[start]
		if t.hasThrough {
			if id <= t.through {
				start++
				continue
			}
			if t.through < AuthorizerBlockID-1 && id == t.through+1 {
				t.through = id
				start++
				continue
			}
			break
		}
		if id == 0 {
			t.hasThrough = true
			t.through = 0
			start++
			continue
		}
		break
	}
	if start == len(t.ids) {
		t.ids = nil
	} else if start > 0 {
		t.ids = slices.Clone(t.ids[start:])
	}
	return t
}

func (t TrustedOrigin) With(ids ...BlockID) TrustedOrigin {
	next := t
	copied := false
	for _, id := range ids {
		if t.containsID(id) {
			continue
		}
		if id == AuthorizerBlockID {
			next.hasAuthorizer = true
			continue
		}
		if !copied {
			next.ids = make(Origin, len(t.ids), len(t.ids)+len(ids))
			copy(next.ids, t.ids)
			copied = true
		}
		next.ids = append(next.ids, id)
	}
	if !copied {
		return next
	}
	return next.normalize()
}

// Contains reports whether every block ID in origin o is trusted.
func (t TrustedOrigin) Contains(o Origin) bool {
	for _, id := range o {
		if !t.containsID(id) {
			return false
		}
	}
	return true
}

func (t TrustedOrigin) Equal(other TrustedOrigin) bool {
	return t.hasAuthorizer == other.hasAuthorizer &&
		t.hasThrough == other.hasThrough &&
		t.through == other.through &&
		t.ids.Equal(other.ids)
}

func (t TrustedOrigin) String() string {
	var parts []string
	if t.hasThrough {
		if t.through <= 16 {
			for i := BlockID(0); i <= t.through; i++ {
				parts = append(parts, i.String())
			}
		} else {
			parts = append(parts, fmt.Sprintf("0..%s", t.through))
		}
	}
	for _, id := range t.ids {
		parts = append(parts, id.String())
	}
	if t.hasAuthorizer {
		parts = append(parts, AuthorizerBlockID.String())
	}
	return fmt.Sprintf("[%s]", strings.Join(parts, ", "))
}

// SignatureRegistry maps each public key table index to the block IDs signed
// by that third-party public key.
type SignatureRegistry map[uint64][]BlockID

func (sr *SignatureRegistry) Insert(publicKeyTableIndex uint64, blockIDs ...BlockID) {
	if *sr == nil {
		*sr = make(SignatureRegistry)
	}
	combined := append(slices.Clone((*sr)[publicKeyTableIndex]), blockIDs...)
	slices.Sort(combined)
	(*sr)[publicKeyTableIndex] = slices.Compact(combined)
}

// NewTrustedOriginFromScopes resolves effective scopes for a rule, check, or
// policy in currentBlockID. If ruleScopes is empty, blockScopes applies; if
// both are empty, the default origin (authority, currentBlockID, authorizer)
// is used.
func NewTrustedOriginFromScopes(
	blockScopes []Scope,
	ruleScopes []Scope,
	currentBlockID BlockID,
	signatureRegistry SignatureRegistry,
) TrustedOrigin {
	scopes := ruleScopes
	if len(scopes) == 0 {
		scopes = blockScopes
	}
	if len(scopes) == 0 {
		return DefaultTrustedOrigin().With(currentBlockID)
	}

	origins := NewTrustedOrigin(AuthorizerBlockID, currentBlockID)
	for _, scope := range scopes {
		switch scope.Type {
		case ScopeAuthority:
			origins = origins.With(0)
		case ScopePrevious:
			if currentBlockID != AuthorizerBlockID {
				origins.hasThrough = true
				if currentBlockID > origins.through {
					origins.through = currentBlockID
				}
				origins = origins.normalize()
			}
		case ScopePublicKey:
			if blockIDs, ok := signatureRegistry[scope.PublicKeyTableIndex]; ok {
				origins = origins.With(blockIDs...)
			}
		}
	}
	return origins
}
