// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"errors"
	"fmt"
	"maps"
)

// ErrUndefinedExtern is returned when an expression invokes an extern::
// function that was not registered in the world.
var ErrUndefinedExtern = errors.New("datalog: undefined extern function")

// ExternFunc implements a host-provided extern:: function. right is nil for
// unary calls (`$x.extern::name()`).
type ExternFunc func(symbols *SymbolTable, left, right Term) (Term, error)

// ExternFuncs maps extern function names to their implementations.
type ExternFuncs map[string]ExternFunc

func (ef ExternFuncs) call(symbols *SymbolTable, name String, left, right Term) (Term, error) {
	fnName, err := lookupString(symbols, name)
	if err != nil {
		return nil, err
	}
	fn := ef[fnName]
	if fn == nil {
		return nil, fmt.Errorf("%w: %s", ErrUndefinedExtern, fnName)
	}
	res, err := fn(symbols, left, right)
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, fmt.Errorf("datalog: extern function %s returned nil term", fnName)
	}
	return res, nil
}

// WithExternFuncs registers host extern:: functions on a World.
// Multiple WithExternFuncs options merge their maps, with later entries
// taking precedence on duplicate names.
func WithExternFuncs(funcs ExternFuncs) WorldOption {
	cloned := maps.Clone(funcs)
	return func(w *World) {
		if w.externs == nil {
			w.externs = make(ExternFuncs, len(cloned))
		}
		maps.Copy(w.externs, cloned)
	}
}

// Ffi invokes a unary extern:: function (`left.extern::name()`).
type Ffi struct {
	Name String
}

func (Ffi) Type() UnaryOpType { return UnaryFfi }
func (Ffi) Eval(_ Term, _ *SymbolTable) (Term, error) {
	return nil, ErrUndefinedExtern
}

// FfiBinary invokes a binary extern:: function (`left.extern::name(right)`).
type FfiBinary struct {
	Name String
}

func (FfiBinary) Type() BinaryOpType { return BinaryFfi }
func (FfiBinary) Eval(_, _ Term, _ *SymbolTable) (Term, error) {
	return nil, ErrUndefinedExtern
}
