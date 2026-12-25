// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import "testing"

func TestArrayAndMapOps(t *testing.T) {
	syms := &SymbolTable{}
	kA := syms.Insert("a")
	kB := syms.Insert("b")
	arr := Array{Integer(1), kA, Bool(true)}
	m := NewMap(
		MapEntry{Key: kA, Value: Integer(10)},
		MapEntry{Key: Integer(2), Value: kB},
		MapEntry{Key: kA, Value: Integer(20)}, // duplicate keeps last
	)

	tests := []struct {
		name string
		expr Expression
		want Term
	}{
		{name: "array length", expr: Expression{Value{arr}, UnaryOp{Length{}}}, want: Integer(3)},
		{name: "array get valid", expr: Expression{Value{arr}, Value{Integer(1)}, BinaryOp{Get{}}}, want: kA},
		{name: "array get out of range", expr: Expression{Value{arr}, Value{Integer(9)}, BinaryOp{Get{}}}, want: Null{}},
		{name: "array get negative", expr: Expression{Value{arr}, Value{Integer(-1)}, BinaryOp{Get{}}}, want: Null{}},
		{name: "array contains", expr: Expression{Value{arr}, Value{kA}, BinaryOp{Contains{}}}, want: Bool(true)},
		{name: "array prefix", expr: Expression{Value{arr}, Value{Array{Integer(1), kA}}, BinaryOp{Prefix{}}}, want: Bool(true)},
		{name: "array suffix", expr: Expression{Value{arr}, Value{Array{Bool(true)}}, BinaryOp{Suffix{}}}, want: Bool(true)},
		{name: "array type", expr: Expression{Value{arr}, UnaryOp{TypeOf{}}}, want: syms.Insert("array")},
		{name: "map length deduped", expr: Expression{Value{m}, UnaryOp{Length{}}}, want: Integer(2)},
		{name: "map get string last wins", expr: Expression{Value{m}, Value{kA}, BinaryOp{Get{}}}, want: Integer(20)},
		{name: "map get int", expr: Expression{Value{m}, Value{Integer(2)}, BinaryOp{Get{}}}, want: kB},
		{name: "map get missing", expr: Expression{Value{m}, Value{Integer(99)}, BinaryOp{Get{}}}, want: Null{}},
		{name: "map contains key", expr: Expression{Value{m}, Value{kA}, BinaryOp{Contains{}}}, want: Bool(true)},
		{name: "map contains missing key", expr: Expression{Value{m}, Value{kB}, BinaryOp{Contains{}}}, want: Bool(false)},
		{name: "map contains non-key bool", expr: Expression{Value{m}, Value{Bool(true)}, BinaryOp{Contains{}}}, want: Bool(false)},
		{name: "map contains non-key null", expr: Expression{Value{m}, Value{Null{}}, BinaryOp{Contains{}}}, want: Bool(false)},
		{name: "map contains non-key array", expr: Expression{Value{m}, Value{arr}, BinaryOp{Contains{}}}, want: Bool(false)},
		{name: "map type", expr: Expression{Value{m}, UnaryOp{TypeOf{}}}, want: syms.Insert("map")},
		{name: "set contains matching array", expr: Expression{Value{Set{arr}}, Value{arr}, BinaryOp{Contains{}}}, want: Bool(true)},
		{name: "set contains matching map", expr: Expression{Value{Set{m}}, Value{m}, BinaryOp{Contains{}}}, want: Bool(true)},
		{name: "int set contains array is false", expr: Expression{Value{Set{Integer(1)}}, Value{arr}, BinaryOp{Contains{}}}, want: Bool(false)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.expr.Evaluate(nil, syms)
			if err != nil || !got.Equal(tc.want) {
				t.Fatalf("Evaluate() = (%v, %v), want (%v, nil)", got, err, tc.want)
			}
		})
	}

	// Nil Term operands must not panic.
	if _, err := (Contains{}).Eval(arr, nil, syms); err == nil {
		t.Fatal("Contains.Eval(array, nil) succeeded, want error")
	}
	if _, ok := m.Get(nil); ok {
		t.Fatal("Map.Get(nil) returned true, want false")
	}
	nilMap := NewMap(MapEntry{Key: nil, Value: Integer(1)})
	if _, ok := nilMap.Get(kA); ok {
		t.Fatal("nil-key Map.Get(kA) returned true, want false")
	}
	if nilMap.Equal(m) {
		t.Fatal("nil-key Map.Equal(m) = true, want false")
	}
}
