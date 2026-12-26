// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"errors"
	"testing"
)

func TestExternFuncs(t *testing.T) {
	syms := &SymbolTable{}
	isPos := syms.Insert("is_pos")
	addOne := syms.Insert("add_two")
	nilFn := syms.Insert("nil_fn")
	retNil := syms.Insert("ret_nil")
	missing := syms.Insert("missing")

	externs := ExternFuncs{
		"is_pos": func(_ *SymbolTable, left, _ Term) (Term, error) {
			n, ok := left.(Integer)
			if !ok {
				return nil, errors.New("expected int")
			}
			return Bool(n > 0), nil
		},
		"add_two": func(_ *SymbolTable, left, right Term) (Term, error) {
			return left.(Integer) + right.(Integer), nil
		},
		"nil_fn": nil,
		"ret_nil": func(_ *SymbolTable, _, _ Term) (Term, error) {
			return nil, nil
		},
	}

	tests := []struct {
		name       string
		expr       Expression
		want       Term
		wantErr    error
		wantAnyErr bool
	}{
		{name: "unary registered true", expr: Expression{Value{Integer(3)}, UnaryOp{Ffi{Name: isPos}}}, want: Bool(true)},
		{name: "unary registered false", expr: Expression{Value{Integer(-1)}, UnaryOp{Ffi{Name: isPos}}}, want: Bool(false)},
		{name: "binary registered", expr: Expression{Value{Integer(2)}, Value{Integer(5)}, BinaryOp{FfiBinary{Name: addOne}}}, want: Integer(7)},
		{name: "nil entry returns ErrUndefinedExtern", expr: Expression{Value{Integer(1)}, UnaryOp{Ffi{Name: nilFn}}}, wantErr: ErrUndefinedExtern},
		{name: "missing returns ErrUndefinedExtern", expr: Expression{Value{Integer(1)}, UnaryOp{Ffi{Name: missing}}}, wantErr: ErrUndefinedExtern},
		{name: "nil return term errors without panic", expr: Expression{Value{Integer(1)}, UnaryOp{Ffi{Name: retNil}}}, wantAnyErr: true},
		{name: "unknown symbol index returns ErrUnknownSymbol", expr: Expression{Value{Integer(1)}, UnaryOp{Ffi{Name: String(99999)}}}, wantErr: ErrUnknownSymbol},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.expr.EvaluateWith(nil, syms, externs)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("EvaluateWith() err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if tc.wantAnyErr {
				if err == nil {
					t.Fatalf("EvaluateWith() = %v, want error", got)
				}
				return
			}
			if err != nil || !got.Equal(tc.want) {
				t.Fatalf("EvaluateWith() = (%v, %v), want (%v, nil)", got, err, tc.want)
			}
		})
	}
}

func TestWithExternFuncsMerges(t *testing.T) {
	syms := &SymbolTable{}
	fnA := syms.Insert("fn_a")
	fnB := syms.Insert("fn_b")

	first := ExternFuncs{
		"fn_a": func(_ *SymbolTable, _, _ Term) (Term, error) { return Bool(true), nil },
		"fn_b": func(_ *SymbolTable, _, _ Term) (Term, error) { return Bool(false), nil },
	}
	second := ExternFuncs{
		"fn_b": func(_ *SymbolTable, _, _ Term) (Term, error) { return Bool(true), nil },
	}

	w := NewWorld(WithExternFuncs(first), WithExternFuncs(second))
	// Mutating caller maps after NewWorld must not affect the world.
	first["fn_a"] = nil

	check := Check{
		Kind: CheckKindOne,
		Queries: []Rule{{
			Expressions: []Expression{
				{Value{Integer(1)}, UnaryOp{Ffi{Name: fnA}}},
				{Value{Integer(1)}, UnaryOp{Ffi{Name: fnB}}},
			},
		}},
	}
	ok, err := w.VerifyCheck(check, nil, AuthorizerBlockID, nil, syms)
	if err != nil || !ok {
		t.Fatalf("VerifyCheck() = (%v, %v), want (true, nil)", ok, err)
	}
}
