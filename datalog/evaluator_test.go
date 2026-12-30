// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestAdvanceCombination(t *testing.T) {
	tests := []struct {
		name      string
		indexes   []int
		pos       int
		factCount int
		wantOK    bool
		want      []int
	}{
		{
			name:      "increment last position",
			indexes:   []int{0, 0},
			pos:       1,
			factCount: 2,
			wantOK:    true,
			want:      []int{0, 1},
		},
		{
			name:      "carry from last position",
			indexes:   []int{0, 1},
			pos:       1,
			factCount: 2,
			wantOK:    true,
			want:      []int{1, 0},
		},
		{
			name:      "exhausted",
			indexes:   []int{1, 1},
			pos:       1,
			factCount: 2,
			wantOK:    false,
			want:      []int{0, 0},
		},
		{
			name:      "prune position 0 resets tail",
			indexes:   []int{0, 2, 1},
			pos:       0,
			factCount: 3,
			wantOK:    true,
			want:      []int{1, 0, 0},
		},
		{
			name:      "prune middle position carries left and resets tail",
			indexes:   []int{0, 2, 1},
			pos:       1,
			factCount: 3,
			wantOK:    true,
			want:      []int{1, 0, 0},
		},
		{
			name:      "zero factCount returns false",
			indexes:   []int{0},
			pos:       0,
			factCount: 0,
			wantOK:    false,
			want:      []int{0},
		},
		{
			name:      "out of range position returns false",
			indexes:   []int{0, 0},
			pos:       2,
			factCount: 2,
			wantOK:    false,
			want:      []int{0, 0},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := slices.Clone(tc.indexes)
			ok := advanceCombination(got, tc.pos, tc.factCount)
			if ok != tc.wantOK || !slices.Equal(got, tc.want) {
				t.Fatalf("advanceCombination(%v, %d, %d) = (%v, %v), want (%v, %v)",
					tc.indexes, tc.pos, tc.factCount, ok, got, tc.wantOK, tc.want)
			}
		})
	}
}

func TestWorldRunResetsDeadline(t *testing.T) {
	now := time.Unix(1000, 0)
	w := NewWorld(WithMaxDuration(time.Millisecond))
	w.clock = func() time.Time { return now }

	syms := &SymbolTable{}
	if err := w.Run(syms); err != nil {
		t.Fatalf("first Run() err = %v", err)
	}
	now = now.Add(time.Hour)
	if err := w.Run(syms); err != nil {
		t.Fatalf("second Run() after clock advance err = %v", err)
	}
}

func TestWorldVerifyCheckKinds(t *testing.T) {
	syms := &SymbolTable{}
	num := syms.Insert("num")
	revoked := syms.Insert("revoked")
	x := Variable(syms.Insert("x"))

	w := NewWorld()
	w.AddFactWithOrigin(NewOrigin(0), Fact{Predicate{Name: num, Terms: []Term{Integer(2)}}})
	w.AddFactWithOrigin(NewOrigin(0), Fact{Predicate{Name: num, Terms: []Term{Integer(4)}}})
	w.AddFactWithOrigin(NewOrigin(1), Fact{Predicate{Name: revoked, Terms: []Term{Integer(1)}}})

	gtZero := Expression{Value{x}, Value{Integer(0)}, BinaryOp{GreaterThan{}}}
	gtThree := Expression{Value{x}, Value{Integer(3)}, BinaryOp{GreaterThan{}}}
	ltTen := Expression{Value{x}, Value{Integer(10)}, BinaryOp{LessThan{}}}

	tests := []struct {
		name    string
		check   Check
		blockID BlockID
		want    bool
	}{
		{
			name:    "empty check always fails",
			check:   Check{Kind: CheckKindReject},
			blockID: AuthorizerBlockID,
			want:    false,
		},
		{
			name: "check if passes on one match",
			check: Check{
				Kind: CheckKindOne,
				Queries: []Rule{{
					Body:        []Predicate{{Name: num, Terms: []Term{x}}},
					Expressions: []Expression{gtThree},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    true,
		},
		{
			name: "check all passes when all matches satisfy expression",
			check: Check{
				Kind: CheckKindAll,
				Queries: []Rule{{
					Body:        []Predicate{{Name: num, Terms: []Term{x}}},
					Expressions: []Expression{gtZero},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    true,
		},
		{
			name: "check all fails when one match fails expression",
			check: Check{
				Kind: CheckKindAll,
				Queries: []Rule{{
					Body:        []Predicate{{Name: num, Terms: []Term{x}}},
					Expressions: []Expression{gtThree},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    false,
		},
		{
			name: "check all with or succeeds if second branch passes",
			check: Check{
				Kind: CheckKindAll,
				Queries: []Rule{
					{Body: []Predicate{{Name: num, Terms: []Term{x}}}, Expressions: []Expression{gtThree}},
					{Body: []Predicate{{Name: num, Terms: []Term{x}}}, Expressions: []Expression{gtZero}},
				},
			},
			blockID: AuthorizerBlockID,
			want:    true,
		},
		{
			name: "reject if with no expressions rejects matching fact",
			check: Check{
				Kind: CheckKindReject,
				Queries: []Rule{{
					Body: []Predicate{{Name: num, Terms: []Term{x}}},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    false,
		},
		{
			name: "reject if with multiple expressions requires all to match to reject",
			check: Check{
				Kind: CheckKindReject,
				Queries: []Rule{{
					Body:        []Predicate{{Name: num, Terms: []Term{x}}},
					Expressions: []Expression{gtThree, ltTen},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    false,
		},
		{
			name: "reject if passes when fact is outside trusted origin",
			check: Check{
				Kind: CheckKindReject,
				Queries: []Rule{{
					Body: []Predicate{{Name: revoked, Terms: []Term{x}}},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    true,
		},
		{
			name: "reject if sees block 1 fact when trusting block 1",
			check: Check{
				Kind: CheckKindReject,
				Queries: []Rule{{
					Body: []Predicate{{Name: revoked, Terms: []Term{x}}},
				}},
			},
			blockID: 1,
			want:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := w.VerifyCheck(tc.check, nil, tc.blockID, nil, syms)
			if err != nil {
				t.Fatalf("VerifyCheck() err = %v", err)
			}
			if got != tc.want {
				t.Fatalf("VerifyCheck() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSymbolTableLookup(t *testing.T) {
	syms := &SymbolTable{"alpha", "beta"}
	var nilSyms *SymbolTable

	tests := []struct {
		name   string
		table  *SymbolTable
		index  uint64
		want   string
		wantOK bool
	}{
		{name: "default symbol", table: syms, index: 0, want: "read", wantOK: true},
		{name: "default symbol on nil table", table: nilSyms, index: 0, want: "read", wantOK: true},
		{name: "reserved gap below offset", table: syms, index: uint64(len(DEFAULT_SYMBOLS)), wantOK: false},
		{name: "table entry", table: syms, index: uint64(OFFSET + 1), want: "beta", wantOK: true},
		{name: "out of range", table: syms, index: uint64(OFFSET + 2), wantOK: false},
		{name: "nil table above offset", table: nilSyms, index: uint64(OFFSET), wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tc.table.Lookup(tc.index)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("Lookup(%d) = (%q, %v), want (%q, %v)", tc.index, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestNewSetAndDuplicateOps(t *testing.T) {
	dup := Set{Integer(1), Integer(1), Integer(2)}
	dedup := NewSet(Integer(1), Integer(1), Integer(2))
	if len(dedup) != 2 {
		t.Fatalf("NewSet len = %d, want 2", len(dedup))
	}

	tests := []struct {
		name string
		got  bool
		want bool
	}{
		{name: "equal ignores duplicates", got: dup.Equal(Set{Integer(1), Integer(2)}), want: true},
		{name: "reverse equal ignores duplicates", got: Set{Integer(1), Integer(2)}.Equal(dup), want: true},
		{name: "union deduplicates both sides", got: len(dup.Union(Set{Integer(2), Integer(2), Integer(3)})) == 3, want: true},
		{name: "intersect deduplicates", got: len(dup.Intersect(Set{Integer(1), Integer(1)})) == 1, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Fatalf("%s: got %v, want %v", tc.name, tc.got, tc.want)
			}
		})
	}

	gotLen, err := Length{}.Eval(dup, nil)
	if err != nil {
		t.Fatalf("Length.Eval(dup) err = %v", err)
	}
	if !gotLen.Equal(Integer(2)) {
		t.Fatalf("Length.Eval(dup) = %v, want 2", gotLen)
	}
}

func TestRuleValidateVariables(t *testing.T) {
	syms := &SymbolTable{}
	op := syms.Insert("operation")
	unbound := Variable(syms.Insert("unbound"))
	bound := Variable(syms.Insert("bound"))
	p := Variable(syms.Insert("p"))
	q := Variable(syms.Insert("q"))

	tests := []struct {
		name        string
		rule        Rule
		wantErr     bool
		wantMissing Variable
	}{
		{
			name: "bound head variable",
			rule: Rule{
				Head: Predicate{Name: op, Terms: []Term{bound}},
				Body: []Predicate{{Name: op, Terms: []Term{bound}}},
			},
		},
		{
			name: "unbound head variable rejected even with zero matching facts",
			rule: Rule{
				Head: Predicate{Name: op, Terms: []Term{unbound}},
				Body: []Predicate{{Name: op, Terms: []Term{bound}}},
			},
			wantErr:     true,
			wantMissing: unbound,
		},
		{
			name: "bound expression variable",
			rule: Rule{
				Body: []Predicate{{Name: op, Terms: []Term{bound}}},
				Expressions: []Expression{
					{Value{ID: bound}, Value{ID: Integer(1)}, BinaryOp{Equal{}}},
				},
			},
		},
		{
			name: "unbound expression variable",
			rule: Rule{
				Body: []Predicate{{Name: op, Terms: []Term{bound}}},
				Expressions: []Expression{
					{Value{ID: unbound}, Value{ID: Integer(1)}, BinaryOp{Equal{}}},
				},
			},
			wantErr:     true,
			wantMissing: unbound,
		},
		{
			name: "bound closure parameter and outer body variable",
			rule: Rule{
				Body: []Predicate{{Name: op, Terms: []Term{bound}}},
				Expressions: []Expression{
					{
						Value{ID: Array{Integer(1), Integer(2)}},
						Closure{
							Params: []Variable{p},
							Ops:    Expression{Value{ID: p}, Value{ID: bound}, BinaryOp{HeterogeneousEqual{}}},
						},
						BinaryOp{All{}},
					},
				},
			},
		},
		{
			name: "nested closure parameters",
			rule: Rule{
				Expressions: []Expression{
					{
						Value{ID: Array{Integer(1)}},
						Closure{
							Params: []Variable{p},
							Ops: Expression{
								Value{ID: Array{Integer(1)}},
								Closure{
									Params: []Variable{q},
									Ops:    Expression{Value{ID: p}, Value{ID: q}, BinaryOp{HeterogeneousEqual{}}},
								},
								BinaryOp{Any{}},
							},
						},
						BinaryOp{All{}},
					},
				},
			},
		},
		{
			name: "unbound variable inside closure",
			rule: Rule{
				Expressions: []Expression{
					{
						Value{ID: Array{Integer(1)}},
						Closure{
							Params: []Variable{p},
							Ops:    Expression{Value{ID: unbound}, Value{ID: Integer(1)}, BinaryOp{Equal{}}},
						},
						BinaryOp{All{}},
					},
				},
			},
			wantErr:     true,
			wantMissing: unbound,
		},
		{
			name: "unbound variable inside zero-param lazy or try_or closure",
			rule: Rule{
				Expressions: []Expression{
					{
						Value{ID: Bool(false)},
						Closure{
							Ops: Expression{Value{ID: unbound}, Value{ID: Integer(1)}, BinaryOp{Equal{}}},
						},
						BinaryOp{LazyAnd{}},
					},
				},
			},
			wantErr:     true,
			wantMissing: unbound,
		},
		{
			name: "closure parameter does not leak outside closure",
			rule: Rule{
				Expressions: []Expression{
					{
						Value{ID: Array{Integer(1)}},
						Closure{
							Params: []Variable{p},
							Ops:    Expression{Value{ID: p}, Value{ID: Integer(0)}, BinaryOp{GreaterThan{}}},
						},
						BinaryOp{All{}},
					},
					{Value{ID: p}, Value{ID: Integer(1)}, BinaryOp{Equal{}}},
				},
			},
			wantErr:     true,
			wantMissing: p,
		},
		{
			name: "duplicate closure parameters are undone cleanly",
			rule: Rule{
				Expressions: []Expression{
					{
						Value{ID: Array{Integer(1)}},
						Closure{
							Params: []Variable{p, p},
							Ops:    Expression{Value{ID: p}, Value{ID: Integer(0)}, BinaryOp{GreaterThan{}}},
						},
						BinaryOp{All{}},
					},
					{Value{ID: p}, Value{ID: Integer(1)}, BinaryOp{Equal{}}},
				},
			},
			wantErr:     true,
			wantMissing: p,
		},
		{
			name: "shadowed outer variable stays bound after inner closure exits",
			rule: Rule{
				Body: []Predicate{{Name: op, Terms: []Term{bound}}},
				Expressions: []Expression{
					{
						Value{ID: Array{Integer(1)}},
						Closure{
							Params: []Variable{bound},
							Ops:    Expression{Value{ID: bound}, Value{ID: Integer(0)}, BinaryOp{GreaterThan{}}},
						},
						BinaryOp{All{}},
					},
					{Value{ID: bound}, Value{ID: Integer(1)}, BinaryOp{Equal{}}},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.rule.ValidateVariables()
			var inv InvalidRuleError
			if tc.wantErr {
				if !errors.As(err, &inv) {
					t.Fatalf("ValidateVariables() err = %v, want InvalidRuleError", err)
				}
				if inv.MissingVariable != tc.wantMissing {
					t.Fatalf("MissingVariable = %d, want %d", inv.MissingVariable, tc.wantMissing)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateVariables() unexpected err = %v", err)
			}
		})
	}
}

func TestWorldValidateVariablesInChecksAndQueries(t *testing.T) {
	syms := &SymbolTable{}
	missing := syms.Insert("missing")
	present := syms.Insert("present")
	x := Variable(syms.Insert("x"))
	u := Variable(syms.Insert("u"))

	w := NewWorld()
	w.AddFact(Fact{Predicate: Predicate{Name: present, Terms: []Term{Integer(1)}}})
	if err := w.Run(syms); err != nil {
		t.Fatalf("World.Run() err = %v", err)
	}

	unboundQuery := Rule{
		Body:        []Predicate{{Name: missing, Terms: []Term{x}}},
		Expressions: []Expression{{Value{ID: u}, Value{ID: Integer(1)}, BinaryOp{Equal{}}}},
	}
	matchingQuery := Rule{
		Body: []Predicate{{Name: present, Terms: []Term{x}}},
	}

	checkTests := []struct {
		name  string
		check Check
	}{
		{name: "check if with zero matching facts", check: Check{Kind: CheckKindOne, Queries: []Rule{unboundQuery}}},
		{name: "check all with zero matching facts", check: Check{Kind: CheckKindAll, Queries: []Rule{unboundQuery}}},
		{name: "reject if with zero matching facts", check: Check{Kind: CheckKindReject, Queries: []Rule{unboundQuery}}},
		{name: "second branch after matching first branch", check: Check{Kind: CheckKindOne, Queries: []Rule{matchingQuery, unboundQuery}}},
	}
	for _, tc := range checkTests {
		t.Run(tc.name, func(t *testing.T) {
			var inv InvalidRuleError
			if _, err := w.VerifyCheck(tc.check, nil, AuthorizerBlockID, nil, syms); !errors.As(err, &inv) {
				t.Fatalf("VerifyCheck() err = %v, want InvalidRuleError", err)
			}
		})
	}

	var inv InvalidRuleError
	if _, err := w.QueryMatch(unboundQuery, DefaultTrustedOrigin(), syms); !errors.As(err, &inv) {
		t.Fatalf("QueryMatch() err = %v, want InvalidRuleError", err)
	}
	if _, err := w.QueryRuleWithOrigin(unboundQuery, DefaultTrustedOrigin(), syms); !errors.As(err, &inv) {
		t.Fatalf("QueryRuleWithOrigin() err = %v, want InvalidRuleError", err)
	}

	validRule := Rule{
		Head:        Predicate{Name: missing, Terms: []Term{x}},
		Body:        []Predicate{{Name: present, Terms: []Term{x}}},
		Expressions: []Expression{{Value{ID: x}, Value{ID: Integer(1)}, BinaryOp{Equal{}}}},
	}
	out := &FactSet{}
	if err := validRule.Apply(&FactSet{{Predicate: Predicate{Name: present, Terms: []Term{Integer(1)}}}}, out, syms); err != nil {
		t.Fatalf("Rule.Apply(valid) err = %v", err)
	}
	if len(*out) != 1 || (*out)[0].Name != missing {
		t.Fatalf("Rule.Apply(valid) facts = %v, want [missing(1)]", *out)
	}
	if err := unboundQuery.Apply(&FactSet{}, &FactSet{}, syms); !errors.As(err, &inv) {
		t.Fatalf("Rule.Apply(unbound expr) err = %v, want InvalidRuleError", err)
	}
}

func TestVisibleFactsCache(t *testing.T) {
	syms := &SymbolTable{}
	seed := syms.Insert("seed")
	step1 := syms.Insert("step1")
	step2 := syms.Insert("step2")
	third := syms.Insert("third")
	x := Variable(syms.Insert("x"))

	w := NewWorld()
	w.AddFactWithOrigin(NewOrigin(0), Fact{Predicate: Predicate{Name: seed, Terms: []Term{Integer(1)}}})
	w.AddFactWithOrigin(NewOrigin(1), Fact{Predicate: Predicate{Name: third, Terms: []Term{Integer(2)}}})

	cache := visibleFactsCache{world: w}
	authOrigin := DefaultTrustedOrigin()
	block1Origin := DefaultTrustedOrigin().With(1)

	gotAuth1 := cache.get(authOrigin)
	gotAuth2 := cache.get(DefaultTrustedOrigin())
	gotBlock1 := cache.get(block1Origin)

	if len(cache.entries) != 2 {
		t.Fatalf("cache entries = %d, want 2", len(cache.entries))
	}
	if len(gotAuth1) != 1 || len(gotAuth2) != 1 || &gotAuth1[0] != &gotAuth2[0] {
		t.Fatalf("equal TrustedOrigin did not reuse cached slice: %p vs %p", gotAuth1, gotAuth2)
	}
	if len(gotBlock1) != 2 {
		t.Fatalf("block1 visible facts = %d, want 2", len(gotBlock1))
	}

	// Verify World.Run refreshes the cache across iterations so multi-hop rules see new facts
	// while still isolating distinct TrustedOrigins.
	w.AddRuleWithOrigin(0, authOrigin, Rule{
		Head: Predicate{Name: step1, Terms: []Term{x}},
		Body: []Predicate{{Name: seed, Terms: []Term{x}}},
	})
	w.AddRuleWithOrigin(0, authOrigin, Rule{
		Head: Predicate{Name: step2, Terms: []Term{x}},
		Body: []Predicate{{Name: step1, Terms: []Term{x}}},
	})
	w.AddRuleWithOrigin(0, authOrigin, Rule{
		Head: Predicate{Name: step2, Terms: []Term{x}},
		Body: []Predicate{{Name: third, Terms: []Term{x}}},
	})
	if err := w.Run(syms); err != nil {
		t.Fatalf("World.Run() err = %v", err)
	}
	gotStep2 := w.Query(Predicate{Name: step2, Terms: []Term{x}})
	if len(*gotStep2) != 1 || !(*gotStep2)[0].Terms[0].Equal(Integer(1)) {
		t.Fatalf("derived step2 facts = %v, want only [step2(1)]", *gotStep2)
	}
}

func TestVerifyCheckAndQueryMatchTimeout(t *testing.T) {
	syms := &SymbolTable{}
	a := syms.Insert("a")
	now := time.Unix(1000, 0)
	w := NewWorld(WithMaxDuration(time.Millisecond))
	w.clock = func() time.Time { return now }
	w.AddFact(Fact{Predicate: Predicate{Name: a}})
	if err := w.Run(syms); err != nil {
		t.Fatalf("World.Run() err = %v", err)
	}
	now = now.Add(10 * time.Millisecond)

	q := Rule{Body: []Predicate{{Name: a}}}
	var gotErr error
	for range 64 {
		if _, err := w.QueryMatch(q, DefaultTrustedOrigin(), syms); err != nil {
			gotErr = err
			break
		}
	}
	if !errors.Is(gotErr, ErrWorldRunLimitTimeout) {
		t.Fatalf("QueryMatch() across small queries err = %v, want ErrWorldRunLimitTimeout", gotErr)
	}

	// Reset world and verify VerifyCheck also enforces cumulative budget across small checks.
	now = time.Unix(1000, 0)
	if err := w.Run(syms); err != nil {
		t.Fatalf("World.Run() err = %v", err)
	}
	now = now.Add(10 * time.Millisecond)
	gotErr = nil
	for range 64 {
		if _, err := w.VerifyCheck(Check{Queries: []Rule{q}}, nil, AuthorizerBlockID, nil, syms); err != nil {
			gotErr = err
			break
		}
	}
	if !errors.Is(gotErr, ErrWorldRunLimitTimeout) {
		t.Fatalf("VerifyCheck() across small checks err = %v, want ErrWorldRunLimitTimeout", gotErr)
	}
}

func TestExpressionUnknownSymbol(t *testing.T) {
	syms := &SymbolTable{"ok"}
	okSym := String(OFFSET)
	badSym := String(OFFSET + 99)

	tests := []struct {
		name string
		run  func() (Term, error)
	}{
		{name: "Length", run: func() (Term, error) { return Length{}.Eval(badSym, syms) }},
		{name: "Contains left", run: func() (Term, error) { return Contains{}.Eval(badSym, okSym, syms) }},
		{name: "Contains right", run: func() (Term, error) { return Contains{}.Eval(okSym, badSym, syms) }},
		{name: "Prefix", run: func() (Term, error) { return Prefix{}.Eval(badSym, okSym, syms) }},
		{name: "Suffix", run: func() (Term, error) { return Suffix{}.Eval(okSym, badSym, syms) }},
		{name: "Regex", run: func() (Term, error) { return Regex{}.Eval(badSym, okSym, syms) }},
		{name: "Add", run: func() (Term, error) { return Add{}.Eval(badSym, okSym, syms) }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.run(); !errors.Is(err, ErrUnknownSymbol) {
				t.Fatalf("%s err = %v, want ErrUnknownSymbol", tc.name, err)
			}
		})
	}

	if _, err := (Add{}).Eval(String(0), String(1), nil); err == nil {
		t.Fatal("Add.Eval(default strings, nil table) succeeded, want error")
	}
}

func TestWorldConcurrentReadsAndCloneClock(t *testing.T) {
	syms := &SymbolTable{}
	a := syms.Insert("a")

	srcNow := time.Unix(1000, 0)
	w := NewWorld(WithMaxDuration(time.Second))
	w.clock = func() time.Time { return srcNow }
	w.AddFact(Fact{Predicate: Predicate{Name: a}})
	if err := w.Run(syms); err != nil {
		t.Fatalf("World.Run() err = %v", err)
	}

	// Concurrent post-Run queries must be race-free.
	q := Rule{Head: Predicate{Name: a}, Body: []Predicate{{Name: a}}}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if _, err := w.QueryMatch(q, DefaultTrustedOrigin(), syms); err != nil {
					t.Errorf("QueryMatch() err = %v", err)
					return
				}
				if _, err := w.VerifyCheck(Check{Queries: []Rule{q}}, nil, AuthorizerBlockID, nil, syms); err != nil {
					t.Errorf("VerifyCheck() err = %v", err)
					return
				}
				if _, err := w.QueryRuleWithError(q, syms); err != nil {
					t.Errorf("QueryRuleWithError() err = %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	// Clone must bind its budget clock to clone.now rather than the source world.
	clone := w.Clone()
	cloneNow := time.Unix(1000, 0).Add(10 * time.Second)
	clone.clock = func() time.Time { return cloneNow }
	var gotErr error
	for range 64 {
		if _, err := clone.QueryMatch(q, DefaultTrustedOrigin(), syms); err != nil {
			gotErr = err
			break
		}
	}
	if !errors.Is(gotErr, ErrWorldRunLimitTimeout) {
		t.Fatalf("cloned world QueryMatch() err = %v, want ErrWorldRunLimitTimeout", gotErr)
	}
}

func TestInvalidEnumsAndNilTerms(t *testing.T) {
	syms := &SymbolTable{}
	a := syms.Insert("a")
	w := NewWorld()
	w.AddFact(Fact{Predicate: Predicate{Name: a}})

	q := Rule{Body: []Predicate{{Name: a}}}
	if _, err := w.VerifyCheck(Check{Kind: CheckKind(99), Queries: []Rule{q}}, nil, AuthorizerBlockID, nil, syms); err == nil {
		t.Fatal("VerifyCheck(CheckKind(99)) succeeded, want error")
	}
	if _, err := w.VerifyCheck(Check{Kind: CheckKindOne, Queries: []Rule{q}}, []Scope{{Type: ScopeType(99)}}, AuthorizerBlockID, nil, syms); err == nil {
		t.Fatal("VerifyCheck(invalid block ScopeType) succeeded, want error")
	}
	qBadScope := Rule{Body: []Predicate{{Name: a}}, Scopes: []Scope{{Type: ScopeType(99)}}}
	if _, err := w.VerifyCheck(Check{Kind: CheckKindOne, Queries: []Rule{qBadScope}}, nil, AuthorizerBlockID, nil, syms); err == nil {
		t.Fatal("VerifyCheck(invalid query ScopeType) succeeded, want error")
	}

	nilExprRule := Rule{
		Body:        []Predicate{{Name: a}},
		Expressions: []Expression{{Value{ID: nil}}},
	}
	if _, err := w.QueryMatch(nilExprRule, DefaultTrustedOrigin(), syms); err == nil {
		t.Fatal("QueryMatch(Value{ID: nil}) succeeded, want error")
	}
	if _, err := (Contains{}).Eval(Set{Integer(1)}, nil, syms); err == nil {
		t.Fatal("Contains.Eval(set, nil) succeeded, want error")
	}
}
