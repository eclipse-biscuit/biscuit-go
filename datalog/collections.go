// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
)

// Array is an ordered sequence of terms of any type (datalog v3.3).
type Array []Term

func (Array) Type() TermType { return TermTypeArray }

func (a Array) Equal(t Term) bool {
	other, ok := t.(Array)
	if !ok || len(a) != len(other) {
		return false
	}
	for i := range a {
		if a[i] == nil || other[i] == nil {
			if a[i] != other[i] {
				return false
			}
			continue
		}
		if !a[i].Equal(other[i]) {
			return false
		}
	}
	return true
}

func (a Array) HasPrefix(prefix Array) bool {
	if len(prefix) > len(a) {
		return false
	}
	return a[:len(prefix)].Equal(prefix)
}

func (a Array) HasSuffix(suffix Array) bool {
	if len(suffix) > len(a) {
		return false
	}
	return a[len(a)-len(suffix):].Equal(suffix)
}

func (a Array) String() string {
	elts := make([]string, len(a))
	for i, e := range a {
		elts[i] = e.String()
	}
	return fmt.Sprintf("[%s]", strings.Join(elts, ", "))
}

// MapEntry is a key-value pair in a Map. Valid keys are Integer and String.
type MapEntry struct {
	Key   Term
	Value Term
}

// IsMapKey reports whether t is a valid Datalog map key (Integer or String).
func IsMapKey(t Term) bool {
	if t == nil {
		return false
	}
	switch t.(type) {
	case Integer, String:
		return true
	default:
		return false
	}
}

func compareMapKeys(a, b Term) int {
	if a == nil || b == nil {
		if a == b {
			return 0
		}
		if a == nil {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(a.Type(), b.Type()); c != 0 {
		return c
	}
	switch va := a.(type) {
	case Integer:
		return cmp.Compare(va, b.(Integer))
	case String:
		return cmp.Compare(va, b.(String))
	default:
		return 0
	}
}

// Map is a mapping from Integer or String keys to arbitrary Terms (datalog v3.3).
type Map []MapEntry

// NewMap builds a sorted Map with duplicate keys resolved by keeping the last entry.
func NewMap(entries ...MapEntry) Map {
	if len(entries) == 0 {
		return Map{}
	}
	out := make(Map, len(entries))
	copy(out, entries)
	slices.SortStableFunc(out, func(a, b MapEntry) int {
		return compareMapKeys(a.Key, b.Key)
	})
	n := 0
	for i := range out {
		if n > 0 && compareMapKeys(out[n-1].Key, out[i].Key) == 0 {
			out[n-1] = out[i]
		} else {
			out[n] = out[i]
			n++
		}
	}
	return out[:n]
}

func (Map) Type() TermType { return TermTypeMap }

func (m Map) Equal(t Term) bool {
	other, ok := t.(Map)
	if !ok {
		return false
	}
	a, b := NewMap(m...), NewMap(other...)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Key == nil || b[i].Key == nil || a[i].Value == nil || b[i].Value == nil {
			if a[i].Key != b[i].Key || a[i].Value != b[i].Value {
				return false
			}
			continue
		}
		if !a[i].Key.Equal(b[i].Key) || !a[i].Value.Equal(b[i].Value) {
			return false
		}
	}
	return true
}

func (m Map) Get(key Term) (Term, bool) {
	if key == nil {
		return nil, false
	}
	for i := len(m) - 1; i >= 0; i-- {
		if m[i].Key != nil && m[i].Key.Equal(key) {
			return m[i].Value, true
		}
	}
	return nil, false
}

func (m Map) ContainsKey(key Term) bool {
	_, ok := m.Get(key)
	return ok
}

func (m Map) String() string {
	entries := NewMap(m...)
	parts := make([]string, len(entries))
	for i, e := range entries {
		parts[i] = fmt.Sprintf("%s: %s", e.Key.String(), e.Value.String())
	}
	return fmt.Sprintf("{%s}", strings.Join(parts, ", "))
}

// Get indexes an Array by Integer or a Map by Integer/String, returning Null
// when the index or key is not present.
type Get struct{}

func (Get) Type() BinaryOpType { return BinaryGet }
func (Get) Eval(left, right Term, _ *SymbolTable) (Term, error) {
	switch c := left.(type) {
	case Array:
		idx, ok := right.(Integer)
		if !ok {
			return nil, fmt.Errorf("datalog: Array.get requires Integer index, got %T", right)
		}
		if idx < 0 || int64(idx) >= int64(len(c)) {
			return Null{}, nil
		}
		return c[idx], nil
	case Map:
		if !IsMapKey(right) {
			return nil, fmt.Errorf("datalog: Map.get requires Integer or String key, got %T", right)
		}
		val, ok := c.Get(right)
		if !ok {
			return Null{}, nil
		}
		return val, nil
	default:
		return nil, fmt.Errorf("datalog: Get requires Array or Map left, got %T", left)
	}
}
