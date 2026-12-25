// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2"
)

func TestParameterAndSetSyntax(t *testing.T) {
	p := New()
	params := ParametersMap{
		"p":        biscuit.String("ok"),
		"Param":    biscuit.String("OK"),
		"truename": biscuit.String("TN"),
	}

	tests := []struct {
		name    string
		src     string
		want    string
		wantErr bool
	}{
		{name: "lowercase param", src: `f({p})`, want: `f("ok")`},
		{name: "uppercase param", src: `f({Param})`, want: `f("OK")`},
		{name: "ident starting with true", src: `f({truename})`, want: `f("TN")`},
		{name: "empty set", src: `f({,})`, want: `f({,})`},
		{name: "singleton bool true", src: `f({true})`, want: `f({true})`},
		{name: "singleton bool false", src: `f({false})`, want: `f({false})`},
		{name: "singleton null", src: `f({null})`, want: `f({null})`},
		{name: "null fact", src: `f(null)`, want: `f(null)`},
		{name: "singleton int", src: `f({0})`, want: `f({0})`},
		{name: "singleton hex", src: `f({hex:01})`, want: `f({hex:01})`},
		{name: "set with param", src: `f({{p}})`, want: `f({"ok"})`},
		{name: "inner whitespace rejected", src: `f({ p })`, wantErr: true},
		{name: "empty map", src: `f({})`, want: `f({})`},
		{name: "empty array", src: `f([])`, want: `f([])`},
		{name: "array", src: `f([1, "a"])`, want: `f([1, "a"])`},
		{name: "map", src: `f({"a": 1, 2: "b"})`, want: `f({"a": 1, 2: "b"})`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := p.Fact(tc.src, params)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Fact(%q) = %v, want error", tc.src, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Fact(%q) err = %v", tc.src, err)
			}
			if got.String() != tc.want {
				t.Fatalf("Fact(%q) = %q, want %q", tc.src, got.String(), tc.want)
			}
		})
	}
}

func TestScopesAndCheckKinds(t *testing.T) {
	p := New()
	const edHex = "ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189"

	checkTests := []struct {
		name       string
		src        string
		wantKind   biscuit.CheckKind
		wantScopes int
		wantErr    bool
	}{
		{name: "check if", src: `check if f(1)`, wantKind: biscuit.CheckKindOne},
		{name: "check all", src: `check all f($x), $x > 0`, wantKind: biscuit.CheckKindAll},
		{name: "reject if", src: `reject if revoked($x)`, wantKind: biscuit.CheckKindReject},
		{name: "multiline check all", src: "check\nall f(1)", wantKind: biscuit.CheckKindAll},
		{name: "check with pubkey scope", src: `check if group("admin") trusting ` + edHex, wantKind: biscuit.CheckKindOne, wantScopes: 1},
		{name: "check with multiple scopes", src: `check if f(1) trusting authority, previous, ` + edHex, wantKind: biscuit.CheckKindOne, wantScopes: 3},
		{name: "strict equal", src: `check if f($x), $x === 1`, wantKind: biscuit.CheckKindOne},
		{name: "invalid pubkey rejected", src: `check if f(1) trusting ed25519/1234`, wantErr: true},
	}

	for _, tc := range checkTests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := p.Check(tc.src, nil)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Check(%q) = %+v, want error", tc.src, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Check(%q) err = %v", tc.src, err)
			}
			if got.Kind != tc.wantKind {
				t.Fatalf("Kind = %v, want %v", got.Kind, tc.wantKind)
			}
			if len(got.Queries) == 0 || len(got.Queries[0].Scopes) != tc.wantScopes {
				t.Fatalf("Scopes = %+v, want len %d", got.Queries, tc.wantScopes)
			}
		})
	}

	// Block-level trusting + comments between statements.
	blk, err := p.Block("// lead\ntrusting authority, previous; // inline\na(1); // tail\n", nil)
	if err != nil {
		t.Fatalf("Block: %v", err)
	}
	if len(blk.Scopes) != 2 || len(blk.Facts) != 1 {
		t.Fatalf("Block = %+v, want 2 scopes and 1 fact", blk)
	}

	// Fact with trusting clause must fail.
	if _, err := p.Block(`a(1) trusting authority;`, nil); err == nil {
		t.Fatal("Block accepted trusting clause on a fact")
	}

	// Scoped policy.
	pol, err := p.Policy(`allow if right("read") trusting authority, `+edHex, nil)
	if err != nil {
		t.Fatalf("Policy: %v", err)
	}
	if len(pol.Queries) != 1 || len(pol.Queries[0].Scopes) != 2 {
		t.Fatalf("Policy = %+v, want 1 query with 2 scopes", pol)
	}

	// Per-branch trusting scopes must stay attached only to their own `or` branch.
	orCheck, err := p.Check(`check if a(1) trusting authority or b(2) trusting previous`, nil)
	if err != nil {
		t.Fatalf("Check with per-branch scopes: %v", err)
	}
	if len(orCheck.Queries) != 2 ||
		len(orCheck.Queries[0].Scopes) != 1 || orCheck.Queries[0].Scopes[0].Type != biscuit.ScopeAuthority ||
		len(orCheck.Queries[1].Scopes) != 1 || orCheck.Queries[1].Scopes[0].Type != biscuit.ScopePrevious {
		t.Fatalf("orCheck.Queries = %+v, want per-branch authority and previous scopes", orCheck.Queries)
	}

	orPol, err := p.Policy(`allow if admin($u) or guest($u) trusting `+edHex, nil)
	if err != nil {
		t.Fatalf("Policy with per-branch scopes: %v", err)
	}
	if len(orPol.Queries) != 2 || len(orPol.Queries[0].Scopes) != 0 || len(orPol.Queries[1].Scopes) != 1 {
		t.Fatalf("orPol.Queries = %+v, want 0 scopes on branch 0 and 1 on branch 1", orPol.Queries)
	}
}

func TestParsePreEpochDatesAndSetDedup(t *testing.T) {
	p := New()

	dateCases := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{name: "unix epoch", input: `t(1970-01-01T00:00:00Z)`},
		{name: "before epoch utc", input: `t(1969-12-31T23:59:59Z)`, wantErr: true},
		{name: "before epoch via tz offset", input: `t(1970-01-01T00:00:00+01:00)`, wantErr: true},
	}
	for _, tc := range dateCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := p.Fact(tc.input, nil)
			if tc.wantErr && err == nil {
				t.Fatalf("Fact(%q) succeeded, want error", tc.input)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Fact(%q) unexpected error: %v", tc.input, err)
			}
		})
	}

	setCases := []struct {
		name    string
		input   string
		wantLen int
	}{
		{name: "duplicate ints", input: `s({1, 1, 2})`, wantLen: 2},
		{name: "duplicate bytes", input: `s({hex:aa, hex:aa})`, wantLen: 1},
		{name: "duplicate dates different offsets", input: `s({2026-01-01T00:00:00Z, 2026-01-01T01:00:00+01:00})`, wantLen: 1},
	}
	for _, tc := range setCases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := p.Fact(tc.input, nil)
			if err != nil {
				t.Fatalf("Fact(%q) err = %v", tc.input, err)
			}
			got, ok := f.IDs[0].(biscuit.Set)
			if !ok || len(got) != tc.wantLen {
				t.Fatalf("Fact(%q) set = %#v (len %d), want len %d", tc.input, got, len(got), tc.wantLen)
			}
		})
	}

	// termsEqual must be symmetric for un-deduplicated biscuit.Set values.
	dupOne := biscuit.Set{biscuit.Integer(1), biscuit.Integer(1)}
	oneTwo := biscuit.Set{biscuit.Integer(1), biscuit.Integer(2)}
	justOne := biscuit.Set{biscuit.Integer(1)}
	if termsEqual(dupOne, oneTwo) || termsEqual(oneTwo, dupOne) {
		t.Fatal("termsEqual({1,1}, {1,2}) = true, want false")
	}
	if !termsEqual(dupOne, justOne) || !termsEqual(justOne, dupOne) {
		t.Fatal("termsEqual({1,1}, {1}) = false, want true")
	}

	invalidSetParams := []struct {
		name string
		val  biscuit.Term
	}{
		{name: "variable in set param", val: biscuit.Set{biscuit.Variable("x")}},
		{name: "nested set param", val: biscuit.Set{biscuit.Set{biscuit.Integer(1)}}},
		{name: "heterogeneous set param", val: biscuit.Set{biscuit.Integer(1), biscuit.String("a")}},
		{name: "nil element in set param", val: biscuit.Set{nil}},
	}
	for _, tc := range invalidSetParams {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := p.Fact(`f({p})`, ParametersMap{"p": tc.val}); err == nil {
				t.Fatalf("Fact with %s succeeded, want error", tc.name)
			}
		})
	}
}

func TestStringEscapesAndNegationPrecedence(t *testing.T) {
	p := New()
	escapeTests := []struct {
		src     string
		want    string
		wantErr bool
	}{
		{src: `f("a\"b")`, want: `a"b`},
		{src: `f("a\\b")`, want: `a\b`},
		{src: `f("a\nb")`, want: "a\nb"},
		{src: `f("a\tb")`, wantErr: true},
		{src: `f("\x41")`, wantErr: true},
	}
	for _, tc := range escapeTests {
		got, err := p.Fact(tc.src, nil)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("Fact(%q) succeeded, want error", tc.src)
			}
			continue
		}
		if err != nil {
			t.Fatalf("Fact(%q) err = %v", tc.src, err)
		}
		if got.IDs[0] != biscuit.String(tc.want) {
			t.Fatalf("Fact(%q) = %q, want %q", tc.src, got.IDs[0], tc.want)
		}
	}

	// !a + b is !(a + b); !a === b is (!a) === b.
	c1, err := p.Check(`check if !1 + 2 === 3`, nil)
	if err != nil {
		t.Fatalf("Check(!1 + 2 === 3): %v", err)
	}
	want1 := biscuit.Expression{
		biscuit.Value{Term: biscuit.Integer(1)},
		biscuit.Value{Term: biscuit.Integer(2)},
		biscuit.BinaryAdd,
		biscuit.UnaryNegate,
		biscuit.Value{Term: biscuit.Integer(3)},
		biscuit.BinaryEqual,
	}
	if len(c1.Queries[0].Expressions[0]) != len(want1) {
		t.Fatalf("!1 + 2 === 3 ops = %v, want %v", c1.Queries[0].Expressions[0], want1)
	}
	for i := range want1 {
		if c1.Queries[0].Expressions[0][i] != want1[i] {
			t.Fatalf("op[%d] = %v, want %v", i, c1.Queries[0].Expressions[0][i], want1[i])
		}
	}
}

func TestLessThanNegativeIntAndRuleArrow(t *testing.T) {
	p := New()

	validChecks := []string{
		`check if 1<-2`,
		`check if a($x), $x<-2`,
		`check if a($x), $x < -2`,
	}
	for _, src := range validChecks {
		if _, err := p.Check(src, nil); err != nil {
			t.Fatalf("Check(%q) err = %v", src, err)
		}
	}

	if _, err := p.Rule(`r($x) <- a($x), $x<-2`, nil); err != nil {
		t.Fatalf("Rule with $x<-2 err = %v", err)
	}
	if _, err := p.Block(`r($x) <- a($x), $x<-2;`, nil); err != nil {
		t.Fatalf("Block with $x<-2 err = %v", err)
	}

	invalidBlocks := []string{
		`r($x) < - a($x);`,
		"r($x) <\n- a($x);",
		`r($x) <- ;`,
		`a(1) b(2);`,
		`a(- 2);`,
		`check if a($x), $x < - 2;`,
	}
	for _, src := range invalidBlocks {
		if _, err := p.Block(src, nil); err == nil {
			t.Fatalf("Block(%q) succeeded, want error", src)
		}
	}
	if _, err := p.Rule(`r($x) < - a($x)`, nil); err == nil {
		t.Fatal("Rule with whitespace inside <- succeeded, want error")
	}
	if _, err := p.Fact(`a(- 2)`, nil); err == nil {
		t.Fatal("Fact with whitespace inside negative integer succeeded, want error")
	}
}

func TestVariablesRejectedInCollections(t *testing.T) {
	p := New()
	cases := []struct {
		name string
		src  string
	}{
		{name: "variable in array", src: `check if [$x] == [1]`},
		{name: "nested variable in array", src: `check if [[$x]] == [[1]]`},
		{name: "variable in map value", src: `check if {"a": $x} == {"a": 1}`},
		{name: "nested variable in map value", src: `check if {"a": [$x]} == {"a": [1]}`},
		{name: "variable in rule head array", src: `r([$x]) <- f($x)`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := p.Block(tc.src+";", nil); err == nil {
				t.Fatalf("Block(%q) succeeded, want error rejecting variable in collection", tc.src)
			}
		})
	}

	// Duplicate map keys keep last value and sets of arrays/maps deduplicate.
	mf, err := p.Fact(`m({"a": 1, "a": 2})`, nil)
	if err != nil {
		t.Fatalf("Fact(dup map) err = %v", err)
	}
	if got, ok := mf.IDs[0].(biscuit.Map); !ok || len(got) != 1 || got[0].Value != biscuit.Integer(2) {
		t.Fatalf("dup map = %#v, want 1 entry with value 2", mf.IDs[0])
	}
	sf, err := p.Fact(`s({[1, 2], [1, 2]})`, nil)
	if err != nil {
		t.Fatalf("Fact(dup array set) err = %v", err)
	}
	if got, ok := sf.IDs[0].(biscuit.Set); !ok || len(got) != 1 {
		t.Fatalf("dup array set = %#v, want len 1", sf.IDs[0])
	}

	// Un-deduplicated Set/Map parameters must compare symmetrically and keep last map key.
	paramCases := []struct {
		name    string
		src     string
		params  ParametersMap
		wantLen int
	}{
		{
			name: "distinct sets inside array do not drop element",
			src:  `f({[{s1}], [{s2}]})`,
			params: ParametersMap{
				"s1": biscuit.Set{biscuit.Integer(1), biscuit.Integer(1)},
				"s2": biscuit.Set{biscuit.Integer(1), biscuit.Integer(2)},
			},
			wantLen: 2,
		},
		{
			name: "distinct maps with dup keys do not drop element",
			src:  `f({{m1}, {m2}})`,
			params: ParametersMap{
				"m1": biscuit.Map{
					{Key: biscuit.String("a"), Value: biscuit.Integer(1)},
					{Key: biscuit.String("a"), Value: biscuit.Integer(1)},
				},
				"m2": biscuit.Map{
					{Key: biscuit.String("a"), Value: biscuit.Integer(1)},
					{Key: biscuit.String("b"), Value: biscuit.Integer(2)},
				},
			},
			wantLen: 2,
		},
		{
			name: "semantically identical maps deduplicate",
			src:  `f({{m1}, {m2}})`,
			params: ParametersMap{
				"m1": biscuit.Map{
					{Key: biscuit.String("a"), Value: biscuit.Integer(1)},
					{Key: biscuit.String("a"), Value: biscuit.Integer(2)},
				},
				"m2": biscuit.Map{
					{Key: biscuit.String("a"), Value: biscuit.Integer(2)},
				},
			},
			wantLen: 1,
		},
	}
	for _, tc := range paramCases {
		t.Run(tc.name, func(t *testing.T) {
			f, err := p.Fact(tc.src, tc.params)
			if err != nil {
				t.Fatalf("Fact(%q) err = %v", tc.src, err)
			}
			got, ok := f.IDs[0].(biscuit.Set)
			if !ok || len(got) != tc.wantLen {
				t.Fatalf("Fact(%q) set = %#v (len %d), want len %d", tc.src, got, len(got), tc.wantLen)
			}
		})
	}

	invalidCollectionParams := []struct {
		name string
		src  string
		val  biscuit.Term
	}{
		{name: "variable in array param (check)", src: `check if {p} == [1]`, val: biscuit.Array{biscuit.Variable("x")}},
		{name: "nil in array param", src: `f({p})`, val: biscuit.Array{nil}},
		{name: "variable in map value param (rule)", src: `r({p}) <- a(1)`, val: biscuit.Map{{Key: biscuit.String("a"), Value: biscuit.Variable("x")}}},
		{name: "bool key in map param", src: `f({p})`, val: biscuit.Map{{Key: biscuit.Bool(true), Value: biscuit.Integer(1)}}},
		{name: "nil value in map param", src: `f({p})`, val: biscuit.Map{{Key: biscuit.String("a"), Value: nil}}},
	}
	for _, tc := range invalidCollectionParams {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := p.Block(tc.src+";", ParametersMap{"p": tc.val}); err == nil {
				t.Fatalf("Block(%q) with %s succeeded, want error", tc.src, tc.name)
			}
		})
	}
}
