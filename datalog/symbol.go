// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// ErrUnknownSymbol is returned when a symbol index is not defined in the symbol table.
var ErrUnknownSymbol = errors.New("datalog: unknown symbol")

var DEFAULT_SYMBOLS = [...]string{
	"read",
	"write",
	"resource",
	"operation",
	"right",
	"time",
	"role",
	"owner",
	"tenant",
	"namespace",
	"user",
	"team",
	"service",
	"admin",
	"email",
	"group",
	"member",
	"ip_address",
	"client",
	"client_ip",
	"domain",
	"path",
	"version",
	"cluster",
	"node",
	"hostname",
	"nonce",
	"query",
}

var OFFSET = 1024

type SymbolTable []string

func (t *SymbolTable) Insert(s string) String {
	for i, v := range DEFAULT_SYMBOLS {
		if string(v) == s {
			return String(i)
		}
	}

	for i, v := range *t {
		if string(v) == s {
			return String(OFFSET + i)
		}
	}
	*t = append(*t, s)

	return String(OFFSET + len(*t) - 1)
}

func (t *SymbolTable) Sym(s string) Term {
	for i, v := range DEFAULT_SYMBOLS {
		if string(v) == s {
			return String(i)
		}
	}

	for i, v := range *t {
		if string(v) == s {
			return String(OFFSET + i)
		}
	}
	return nil
}

func (t *SymbolTable) Index(s string) uint64 {
	for i, v := range DEFAULT_SYMBOLS {
		if string(v) == s {
			return uint64(i)
		}
	}

	for i, v := range *t {
		if string(v) == s {
			return uint64(OFFSET + i)
		}
	}
	panic("index not found")
}

func (t *SymbolTable) Str(sym String) string {
	if s, ok := t.Lookup(uint64(sym)); ok {
		return s
	}
	return fmt.Sprintf("<invalid symbol %d>", sym)
}

func (t *SymbolTable) Var(v Variable) string {
	if s, ok := t.Lookup(uint64(v)); ok {
		return s
	}
	return fmt.Sprintf("<invalid variable %d>", v)
}

// Lookup returns the string of a symbol index: a default symbol below
// OFFSET, a symbol of the table from OFFSET.
func (t *SymbolTable) Lookup(index uint64) (string, bool) {
	if index < uint64(OFFSET) {
		if index >= uint64(len(DEFAULT_SYMBOLS)) {
			return "", false
		}
		return DEFAULT_SYMBOLS[index], true
	}
	if t == nil {
		return "", false
	}
	i := index - uint64(OFFSET)
	if i >= uint64(len(*t)) {
		return "", false
	}
	return (*t)[i], true
}

// Clone returns a table that does not share memory with the receiver: a
// symbol added to one is never visible in the other, or in another clone.
func (t *SymbolTable) Clone() *SymbolTable {
	newTable := slices.Clone(*t)
	return &newTable
}

// scratch returns a table that has the symbols of t and that the evaluation
// of an expression can add to, without a change to t. The symbols are not
// copied: the first symbol that is added makes the copy.
func (t *SymbolTable) scratch() *SymbolTable {
	if t == nil {
		return nil
	}
	s := (*t)[:len(*t):len(*t)]
	return &s
}

// SplitOff returns a newly allocated slice containing the elements in the range
// [at, len). After the call, the receiver will be left containing
// the elements [0, at) with its previous capacity unchanged.
func (t *SymbolTable) SplitOff(at int) *SymbolTable {
	if at > len(*t) {
		panic("split index out of bound")
	}

	table := make(SymbolTable, len(*t)-at)
	copy(table, (*t)[at:])

	*t = (*t)[:at]

	return &table
}

func (t *SymbolTable) Len() int {
	return len(*t)
}

// IsDisjoint returns true if receiver has no elements in common with other.
// This is equivalent to checking for an empty intersection.
func (t *SymbolTable) IsDisjoint(other *SymbolTable) bool {
	m := make(map[string]struct{}, len(*t))
	for _, s := range *t {
		m[s] = struct{}{}
	}

	for _, os := range *other {
		if _, ok := m[os]; ok {
			return false
		}
	}

	return true
}

// Extend insert symbols from the given SymbolTable in the receiving one
// excluding any Symbols already existing
func (t *SymbolTable) Extend(other *SymbolTable) {
	for _, s := range *other {
		t.Insert(s)
	}
}

type SymbolDebugger struct {
	*SymbolTable
}

// Quote writes a string as Datalog source with \" and \\ escaped.
func Quote(s string) string {
	return `"` + stringEscaper.Replace(s) + `"`
}

var stringEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// Term prints a term, resolving strings and variables through the symbol
// table, including inside sets.
func (d SymbolDebugger) Term(t Term) string {
	switch t := t.(type) {
	case String:
		return Quote(d.Str(t))
	case Variable:
		return "$" + d.Var(t)
	case Set:
		if len(t) == 0 {
			return "{,}"
		}
		elts := make([]string, len(t))
		for i, e := range t {
			elts[i] = d.Term(e)
		}
		sort.Strings(elts)
		return fmt.Sprintf("{%s}", strings.Join(elts, ", "))
	case Array:
		elts := make([]string, len(t))
		for i, e := range t {
			elts[i] = d.Term(e)
		}
		return fmt.Sprintf("[%s]", strings.Join(elts, ", "))
	case Map:
		entries := NewMap(t...)
		parts := make([]string, len(entries))
		for i, e := range entries {
			parts[i] = fmt.Sprintf("%s: %s", d.Term(e.Key), d.Term(e.Value))
		}
		sort.Strings(parts)
		return fmt.Sprintf("{%s}", strings.Join(parts, ", "))
	default:
		return t.String()
	}
}

func (d SymbolDebugger) Predicate(p Predicate) string {
	strs := make([]string, len(p.Terms))
	for i, id := range p.Terms {
		strs[i] = d.Term(id)
	}
	return fmt.Sprintf("%s(%s)", d.Str(p.Name), strings.Join(strs, ", "))
}

func (d SymbolDebugger) Rule(r Rule) string {
	return d.RuleWithKeys(r, nil)
}

// RuleWithKeys prints r resolving ScopePublicKey entries through publicKeys.
func (d SymbolDebugger) RuleWithKeys(r Rule, publicKeys *PublicKeyTable) string {
	head := d.Predicate(r.Head)
	preds := make([]string, len(r.Body))
	for i, p := range r.Body {
		preds[i] = d.Predicate(p)
	}
	expressions := make([]string, len(r.Expressions))
	for i, e := range r.Expressions {
		expressions[i] = d.Expression(e)
	}

	var expressionsStart string
	if len(preds) > 0 && len(expressions) > 0 {
		expressionsStart = ", "
	}

	return fmt.Sprintf("%s <- %s%s%s%s", head, strings.Join(preds, ", "), expressionsStart, strings.Join(expressions, ", "), ScopesString(r.Scopes, publicKeys))
}

func (d SymbolDebugger) CheckQuery(r Rule) string {
	return d.CheckQueryWithKeys(r, nil)
}

func (d SymbolDebugger) CheckQueryWithKeys(r Rule, publicKeys *PublicKeyTable) string {
	preds := make([]string, len(r.Body))
	for i, p := range r.Body {
		preds[i] = d.Predicate(p)
	}
	expressions := make([]string, len(r.Expressions))
	for i, e := range r.Expressions {
		expressions[i] = d.Expression(e)
	}

	var expressionsStart string
	if len(preds) > 0 && len(expressions) > 0 {
		expressionsStart = ", "
	}

	return fmt.Sprintf("%s%s%s%s", strings.Join(preds, ", "), expressionsStart, strings.Join(expressions, ", "), ScopesString(r.Scopes, publicKeys))
}

func (d SymbolDebugger) Expression(e Expression) string {
	return e.Print(d.SymbolTable)
}

func (d SymbolDebugger) Check(c Check) string {
	return d.CheckWithKeys(c, nil)
}

// CheckWithKeys prints c resolving ScopePublicKey entries through publicKeys.
func (d SymbolDebugger) CheckWithKeys(c Check, publicKeys *PublicKeyTable) string {
	queries := make([]string, len(c.Queries))
	for i, q := range c.Queries {
		queries[i] = d.CheckQueryWithKeys(q, publicKeys)
	}
	keyword := "check if"
	switch c.Kind {
	case CheckKindAll:
		keyword = "check all"
	case CheckKindReject:
		keyword = "reject if"
	}
	return fmt.Sprintf("%s %s", keyword, strings.Join(queries, " or "))
}

func (d SymbolDebugger) World(w *World) string {
	allFacts := w.Facts()
	facts := make([]string, len(*allFacts))
	for i, f := range *allFacts {
		facts[i] = d.Predicate(f.Predicate)
	}
	rules := make([]string, len(w.rules))
	for i, sr := range w.rules {
		rules[i] = d.Rule(sr.rule)
	}

	sort.Strings(facts)
	sort.Strings(rules)
	return fmt.Sprintf("World {{\n\tfacts: %v\n\trules: %v\n}}", facts, rules)
}

func (d SymbolDebugger) FactSet(s *FactSet) string {
	strs := make([]string, len(*s))
	for i, f := range *s {
		strs[i] = d.Predicate(f.Predicate)
	}
	return fmt.Sprintf("%v", strs)
}
