// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestAuthorizerAppliesOptions(t *testing.T) {
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rand.Reader)

	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "right", IDs: []Term{String("read")}}}); err != nil {
		t.Fatal(err)
	}
	b, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}

	// The limits apply when the rules generate facts: with a limit of one
	// fact, the fact that this rule adds is one too many, so Authorize only
	// fails if the option reached the authorizer's world.
	v, err := b.Authorizer(publicRoot, WithWorldOptions(datalog.WithMaxFacts(1)))
	if err != nil {
		t.Fatal(err)
	}
	v.AddRule(Rule{
		Head: Predicate{Name: "can", IDs: []Term{Variable("op")}},
		Body: []Predicate{{Name: "right", IDs: []Term{Variable("op")}}},
	})
	v.AddPolicy(DefaultAllowPolicy)
	if err := v.Authorize(); !errors.Is(err, datalog.ErrWorldRunLimitMaxFacts) {
		t.Fatalf("Authorize() = %v, want %v", err, datalog.ErrWorldRunLimitMaxFacts)
	}
}

func TestAuthorizerTimeLimitAppliesToChecksPoliciesAndQuery(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	expensiveJoin := Rule{
		Head: Predicate{Name: "q"},
		Body: []Predicate{
			{Name: "a", IDs: []Term{Variable("x0")}},
			{Name: "a", IDs: []Term{Variable("x1")}},
			{Name: "a", IDs: []Term{Variable("x2")}},
			{Name: "a", IDs: []Term{Variable("x3")}},
			{Name: "none", IDs: []Term{Variable("x4")}},
		},
	}

	addFacts := func(a Authorizer) {
		for i := range 200 {
			a.AddFact(Fact{Predicate{Name: "a", IDs: []Term{Integer(i)}}})
		}
	}

	t.Run("block check timeout", func(t *testing.T) {
		builder := NewBuilder(privateRoot)
		if err := builder.AddAuthorityCheck(Check{Queries: []Rule{expensiveJoin}}); err != nil {
			t.Fatalf("AddAuthorityCheck: %v", err)
		}
		tok, err := builder.Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		a, err := tok.Authorizer(publicRoot, WithWorldOptions(datalog.WithMaxDuration(10*time.Millisecond)))
		if err != nil {
			t.Fatalf("Authorizer: %v", err)
		}
		addFacts(a)
		a.AddPolicy(DefaultAllowPolicy)
		start := time.Now()
		if err := a.Authorize(); !errors.Is(err, datalog.ErrWorldRunLimitTimeout) {
			t.Fatalf("Authorize() = %v, want %v", err, datalog.ErrWorldRunLimitTimeout)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("Authorize() took %v, expected prompt timeout", elapsed)
		}
	})

	t.Run("deny policy timeout does not fall through to allow", func(t *testing.T) {
		tok, err := NewBuilder(privateRoot).Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		a, err := tok.Authorizer(publicRoot, WithWorldOptions(datalog.WithMaxDuration(10*time.Millisecond)))
		if err != nil {
			t.Fatalf("Authorizer: %v", err)
		}
		addFacts(a)
		a.AddPolicy(Policy{Kind: PolicyKindDeny, Queries: []Rule{expensiveJoin}})
		a.AddPolicy(DefaultAllowPolicy)
		start := time.Now()
		if err := a.Authorize(); !errors.Is(err, datalog.ErrWorldRunLimitTimeout) {
			t.Fatalf("Authorize() = %v, want %v", err, datalog.ErrWorldRunLimitTimeout)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("Authorize() took %v, expected prompt timeout", elapsed)
		}
	})

	t.Run("query timeout", func(t *testing.T) {
		tok, err := NewBuilder(privateRoot).Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		a, err := tok.Authorizer(publicRoot, WithWorldOptions(datalog.WithMaxDuration(10*time.Millisecond)))
		if err != nil {
			t.Fatalf("Authorizer: %v", err)
		}
		addFacts(a)
		start := time.Now()
		if _, err := a.Query(expensiveJoin); !errors.Is(err, datalog.ErrWorldRunLimitTimeout) {
			t.Fatalf("Query() = %v, want %v", err, datalog.ErrWorldRunLimitTimeout)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("Query() took %v, expected prompt timeout", elapsed)
		}
	})
}

func TestVerifierDefaultPolicy(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)
	err := builder.AddAuthorityFact(Fact{Predicate{
		Name: "right",
		IDs: []Term{
			String("/a/file1.txt"),
			String("read"),
		},
	}})
	require.NoError(t, err)

	b, err := builder.Build()
	require.NoError(t, err)

	v, err := b.Authorizer(publicRoot)
	require.NoError(t, err)

	v.AddPolicy(DefaultDenyPolicy)
	err = v.Authorize()
	require.Equal(t, err, ErrPolicyDenied)

	v.Reset()
	v.AddPolicy(DefaultAllowPolicy)
	require.NoError(t, v.Authorize())
}

func TestVerifierPolicies(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)
	err := builder.AddAuthorityRule(Rule{
		Head: Predicate{Name: "right", IDs: []Term{Variable("file"), Variable("operation")}},
		Body: []Predicate{
			{Name: "resource", IDs: []Term{Variable("file")}},
			{Name: "operation", IDs: []Term{Variable("operation")}},
		},
	})
	require.NoError(t, err)

	b, err := builder.Build()
	require.NoError(t, err)

	v, err := b.Authorizer(publicRoot)
	require.NoError(t, err)

	policy := Policy{Kind: PolicyKindAllow, Queries: []Rule{
		{
			Head: Predicate{Name: "allow_read"},
			Body: []Predicate{
				{Name: "right", IDs: []Term{Variable("file"), Variable("operation")}},
			},
			Expressions: []Expression{
				{
					Value{Term: Variable("operation")},
					Value{Term: String("read")},
					BinaryEqual,
				},
			},
		},
	}}

	v.AddPolicy(policy)
	v.AddFact(Fact{Predicate: Predicate{
		Name: "operation",
		IDs:  []Term{String("read")},
	}})
	v.AddFact(Fact{Predicate: Predicate{
		Name: "resource",
		IDs:  []Term{String("some_file.txt")},
	}})

	require.NoError(t, v.Authorize())

	v, err = b.Authorizer(publicRoot)
	require.NoError(t, err)
	v.AddPolicy(policy)
	v.AddFact(Fact{Predicate: Predicate{
		Name: "operation",
		IDs:  []Term{String("write")},
	}})
	v.AddFact(Fact{Predicate: Predicate{
		Name: "resource",
		IDs:  []Term{String("some_file.txt")},
	}})
	require.Equal(t, v.Authorize(), ErrNoMatchingPolicy)
}

func TestVerifierSerializeLoad(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)
	b, err := builder.Build()
	require.NoError(t, err)

	v1, err := b.Authorizer(publicRoot)
	require.NoError(t, err)

	policy := Policy{Kind: PolicyKindAllow, Queries: []Rule{
		{
			Head: Predicate{Name: "allow_read", IDs: []Term{Variable("file"), Variable("operation")}},
			Body: []Predicate{
				{Name: "right", IDs: []Term{Variable("file"), Variable("operation")}},
			},
			Expressions: []Expression{
				{
					Value{Term: Variable("operation")},
					Value{Term: String("read")},
					BinaryEqual,
				},
			},
		},
	}}

	fact1 := Fact{Predicate: Predicate{
		Name: "operation",
		IDs:  []Term{String("read")},
	}}
	fact2 := Fact{Predicate: Predicate{
		Name: "resource",
		IDs:  []Term{String("some_file.txt")},
	}}
	rule1 := Rule{
		Head: Predicate{Name: "rule1", IDs: []Term{Variable("test")}},
		Body: []Predicate{
			{Name: "resource", IDs: []Term{String("some_file.txt")}},
		},
		Expressions: []Expression{
			{Value{Term: Integer(1)}, Value{Term: Integer(2)}, BinaryLessThan},
		},
	}
	check1 := Check{Queries: []Rule{rule1}}

	v1.AddFact(fact1)
	v1.AddFact(fact2)
	v1.AddRule(rule1)
	v1.AddCheck(check1)
	v1.AddPolicy(policy)
	s, err := v1.SerializePolicies()
	require.NoError(t, err)

	v2, err := b.Authorizer(publicRoot)
	require.NoError(t, err)

	require.NoError(t, v2.LoadPolicies(s))

	require.Equal(t, v1.(*authorizer).world.Facts(), v2.(*authorizer).world.Facts())
	require.Equal(t, v1.(*authorizer).rules, v2.(*authorizer).rules)
	require.Equal(t, v1.(*authorizer).checks, v2.(*authorizer).checks)
	require.Equal(t, v1.(*authorizer).policies, v2.(*authorizer).policies)
}

// The saved policies have their own symbol table. LoadPolicies translates
// them to the table of the authorizer: pre-existing facts keep their symbols,
// and SerializePolicies does not mutate the authorizer's symbol table.
func TestLoadPoliciesKeepsSymbols(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	fact := func(name, value string) Fact {
		return Fact{Predicate{Name: name, IDs: []Term{String(value)}}}
	}
	newAuth := func(name string) Authorizer {
		t.Helper()
		builder := NewBuilder(privateRoot)
		if err := builder.AddAuthorityFact(fact(name, name+"_value")); err != nil {
			t.Fatalf("AddAuthorityFact: %v", err)
		}
		tok, err := builder.Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		a, err := tok.Authorizer(publicRoot)
		if err != nil {
			t.Fatalf("Authorizer: %v", err)
		}
		return a
	}

	saver := newAuth("first")
	saver.AddFact(fact("resource", "saved_file"))
	saver.AddRule(Rule{
		Head: Predicate{Name: "allowed_file", IDs: []Term{Variable("f")}},
		Body: []Predicate{{Name: "resource", IDs: []Term{Variable("f")}}},
	})
	saver.AddCheck(Check{Queries: []Rule{{
		Head: Predicate{Name: "q"},
		Body: []Predicate{{Name: "allowed_file", IDs: []Term{String("saved_file")}}},
	}}})
	saver.AddPolicy(Policy{Kind: PolicyKindAllow, Queries: []Rule{{
		Head: Predicate{Name: "allow"},
		Body: []Predicate{{Name: "policy_only_fact", IDs: []Term{String("policy_only_value")}}},
	}}})
	saver.AddPolicy(DefaultAllowPolicy)

	symsBefore := slices.Clone(*saver.(*authorizer).symbols)
	saved, err := saver.SerializePolicies()
	if err != nil {
		t.Fatalf("SerializePolicies: %v", err)
	}
	if !slices.Equal(symsBefore, *saver.(*authorizer).symbols) {
		t.Fatalf("SerializePolicies mutated authorizer symbol table: got %v, want %v", *saver.(*authorizer).symbols, symsBefore)
	}

	loader := newAuth("second")
	loader.AddFact(fact("before", "load"))
	if err := loader.LoadPolicies(saved); err != nil {
		t.Fatalf("LoadPolicies: %v", err)
	}
	if err := loader.Authorize(); err != nil {
		t.Fatalf("Authorize after LoadPolicies: %v", err)
	}

	world := loader.PrintWorld()
	for _, want := range []string{
		`before("load")`,
		`second("second_value")`,
		`resource("saved_file")`,
		`allowed_file("saved_file")`,
	} {
		if !strings.Contains(world, want) {
			t.Fatalf("PrintWorld missing %s:\n%s", want, world)
		}
	}
}

// Query runs on the same authority content as Authorize: it sees authority
// facts and rules before Authorize is called, and authority rules still apply
// to facts added after Authorize.
func TestAuthorizerQueryLoadsToken(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "resource", IDs: []Term{String("file1")}}}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	if err := builder.AddAuthorityRule(Rule{
		Head: Predicate{Name: "right", IDs: []Term{Variable("f")}},
		Body: []Predicate{{Name: "resource", IDs: []Term{Variable("f")}}},
	}); err != nil {
		t.Fatalf("AddAuthorityRule: %v", err)
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	queryRights := func(a Authorizer) []string {
		t.Helper()
		facts, err := a.Query(Rule{
			Head: Predicate{Name: "query", IDs: []Term{Variable("f")}},
			Body: []Predicate{{Name: "right", IDs: []Term{Variable("f")}}},
		})
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		res := make([]string, 0, len(facts))
		for _, f := range facts {
			for _, id := range f.IDs {
				res = append(res, id.String())
			}
		}
		slices.Sort(res)
		return res
	}

	a, err := tok.Authorizer(publicRoot)
	if err != nil {
		t.Fatalf("Authorizer: %v", err)
	}
	if got, want := queryRights(a), []string{`"file1"`}; !slices.Equal(got, want) {
		t.Fatalf("Query before Authorize = %v, want %v", got, want)
	}

	a.AddPolicy(DefaultAllowPolicy)
	if err := a.Authorize(); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	a.AddFact(Fact{Predicate{Name: "resource", IDs: []Term{String("file2")}}})
	if got, want := queryRights(a), []string{`"file1"`, `"file2"`}; !slices.Equal(got, want) {
		t.Fatalf("Query after Authorize = %v, want %v", got, want)
	}
}

// Reusing an authorizer across Authorize/Query/Reset calls does not duplicate
// rules in the world.
func TestAuthorizerReuseNoDuplicateRules(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	rule := func(head, body string) Rule {
		return Rule{
			Head: Predicate{Name: head, IDs: []Term{Variable("x")}},
			Body: []Predicate{{Name: body, IDs: []Term{Variable("x")}}},
		}
	}
	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "value", IDs: []Term{Integer(1)}}}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	if err := builder.AddAuthorityRule(rule("token_rule", "value")); err != nil {
		t.Fatalf("AddAuthorityRule: %v", err)
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	a, err := tok.Authorizer(publicRoot)
	if err != nil {
		t.Fatalf("Authorizer: %v", err)
	}
	a.AddRule(rule("first_run", "value"))
	if _, err := a.Query(Rule{Head: Predicate{Name: "q"}, Body: []Predicate{{Name: "first_run", IDs: []Term{Variable("x")}}}}); err != nil {
		t.Fatalf("first Query: %v", err)
	}
	if got := len(a.(*authorizer).world.Rules()); got != 2 {
		t.Fatalf("rules after first Query = %d, want 2", got)
	}

	a.AddPolicy(DefaultAllowPolicy)
	if err := a.Authorize(); err != nil {
		t.Fatalf("Authorize: %v", err)
	}

	a.Reset()
	a.AddRule(rule("second_run", "value"))
	if _, err := a.Query(Rule{Head: Predicate{Name: "q"}, Body: []Predicate{{Name: "second_run", IDs: []Term{Variable("x")}}}}); err != nil {
		t.Fatalf("Query after Reset: %v", err)
	}
	if got := len(a.(*authorizer).world.Rules()); got != 2 {
		t.Fatalf("rules after Reset + Query = %d, want 2 (first_run must not persist)", got)
	}
}

func TestAuthorizerQueryWrapsExecutionError(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := NewBuilder(priv).Build()
	if err != nil {
		t.Fatal(err)
	}
	a, err := tok.Authorizer(pub)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Query(Rule{
		Head: Predicate{Name: "q"},
		Expressions: []Expression{
			{Value{Integer(1)}, Value{Integer(0)}, BinaryDiv},
		},
	})
	if !errors.Is(err, ErrExecution) {
		t.Fatalf("Query(1/0) err = %v, want errors.Is %v", err, ErrExecution)
	}
}

func TestSerializePoliciesVersion(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := NewBuilder(priv).Build()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name        string
		configure   func(Authorizer)
		wantVersion uint32
	}{
		{
			name:        "v3 baseline",
			configure:   func(a Authorizer) { a.AddPolicy(DefaultAllowPolicy) },
			wantVersion: 3,
		},
		{
			name: "v4 bitwise op in check",
			configure: func(a Authorizer) {
				a.AddCheck(Check{Queries: []Rule{{
					Expressions: []Expression{{Value{Integer(1)}, Value{Integer(2)}, BinaryNotEqual}},
				}}})
			},
			wantVersion: 4,
		},
		{
			name: "v6 heterogeneous equal in policy",
			configure: func(a Authorizer) {
				a.AddPolicy(Policy{
					Kind: PolicyKindAllow,
					Queries: []Rule{{
						Expressions: []Expression{{Value{Integer(1)}, Value{Integer(1)}, BinaryHeterogeneousEqual}},
					}},
				})
			},
			wantVersion: 6,
		},
		{
			name: "v6 null fact",
			configure: func(a Authorizer) {
				a.AddFact(Fact{Predicate{Name: "empty", IDs: []Term{Null{}}}})
			},
			wantVersion: 6,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, err := tok.Authorizer(pub)
			if err != nil {
				t.Fatal(err)
			}
			tc.configure(a)
			raw, err := a.SerializePolicies()
			if err != nil {
				t.Fatalf("SerializePolicies: %v", err)
			}
			var pbPol pb.AuthorizerPolicies
			if err := proto.Unmarshal(raw, &pbPol); err != nil {
				t.Fatalf("Unmarshal AuthorizerPolicies: %v", err)
			}
			if got := pbPol.GetVersion(); got != tc.wantVersion {
				t.Fatalf("AuthorizerPolicies.Version = %d, want %d", got, tc.wantVersion)
			}
		})
	}
}

func TestAuthorizerWithExternFuncs(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := NewBuilder(priv).Build()
	if err != nil {
		t.Fatal(err)
	}

	opts := []AuthorizerOption{
		WithExternFuncs(map[string]ExternFunc{
			"is_even": func(left, _ Term) (Term, error) {
				n, ok := left.(Integer)
				if !ok {
					return nil, errors.New("expected int")
				}
				return Bool(n%2 == 0), nil
			},
			"nil_term": func(_, _ Term) (Term, error) {
				return nil, nil
			},
			"nil_array": func(_, _ Term) (Term, error) {
				return Array{nil}, nil
			},
			"nil_set": func(_, _ Term) (Term, error) {
				return Set{nil}, nil
			},
			"nil_map": func(_, _ Term) (Term, error) {
				return Map{{Key: nil, Value: Integer(1)}}, nil
			},
		}),
		WithExternFuncs(map[string]ExternFunc{
			"sum_eq": func(left, right Term) (Term, error) {
				return Bool(left.(Integer)+right.(Integer) == 10), nil
			},
		}),
	}

	tests := []struct {
		name      string
		expr      Expression
		wantErrIs error
	}{
		{
			name: "composed unary and binary externs succeed",
			expr: Expression{
				Value{Integer(4)},
				ExternUnary{Name: "is_even"},
				Closure{Body: Expression{Value{Integer(4)}, Value{Integer(6)}, ExternBinary{Name: "sum_eq"}}},
				BinaryLazyAnd,
			},
		},
		{
			name: "nil return wraps ErrExecution",
			expr: Expression{
				Value{Integer(1)},
				ExternUnary{Name: "nil_term"},
			},
			wantErrIs: ErrExecution,
		},
		{
			name: "array with nil element wraps ErrExecution",
			expr: Expression{
				Value{Integer(1)},
				ExternUnary{Name: "nil_array"},
			},
			wantErrIs: ErrExecution,
		},
		{
			name: "set with nil element wraps ErrExecution",
			expr: Expression{
				Value{Integer(1)},
				ExternUnary{Name: "nil_set"},
			},
			wantErrIs: ErrExecution,
		},
		{
			name: "map with nil key wraps ErrExecution",
			expr: Expression{
				Value{Integer(1)},
				ExternUnary{Name: "nil_map"},
			},
			wantErrIs: ErrExecution,
		},
		{
			name: "unregistered extern wraps ErrExecution",
			expr: Expression{
				Value{Integer(1)},
				ExternUnary{Name: "missing"},
			},
			wantErrIs: ErrExecution,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, err := tok.Authorizer(pub, opts...)
			if err != nil {
				t.Fatal(err)
			}
			a.AddPolicy(Policy{
				Kind:    PolicyKindAllow,
				Queries: []Rule{{Expressions: []Expression{tc.expr}}},
			})
			err = a.Authorize()
			if tc.wantErrIs != nil {
				if !errors.Is(err, tc.wantErrIs) {
					t.Fatalf("Authorize() err = %v, want errors.Is %v", err, tc.wantErrIs)
				}
				return
			}
			if err != nil {
				t.Fatalf("Authorize() err = %v, want nil", err)
			}
		})
	}
}

func TestAuthorizerValidateVariablesOnChecksPoliciesAndQuery(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder(priv)
	if err := b.AddAuthorityFact(Fact{Predicate: Predicate{Name: "present", IDs: []Term{Integer(1)}}}); err != nil {
		t.Fatal(err)
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}

	unboundQuery := Rule{
		Body: []Predicate{{Name: "missing", IDs: []Term{Variable("x")}}},
		Expressions: []Expression{
			{Value{Variable("unbound")}, Value{Integer(1)}, BinaryEqual},
		},
	}

	tests := []struct {
		name  string
		setup func(a Authorizer)
	}{
		{
			name: "unbound variable in reject if with zero matches",
			setup: func(a Authorizer) {
				a.AddCheck(Check{Kind: CheckKindReject, Queries: []Rule{unboundQuery}})
				a.AddPolicy(DefaultAllowPolicy)
			},
		},
		{
			name: "unbound variable in check if with zero matches",
			setup: func(a Authorizer) {
				a.AddCheck(Check{Kind: CheckKindOne, Queries: []Rule{unboundQuery}})
				a.AddPolicy(DefaultAllowPolicy)
			},
		},
		{
			name: "unbound variable in policy after matching earlier policy",
			setup: func(a Authorizer) {
				a.AddPolicy(DefaultAllowPolicy)
				a.AddPolicy(Policy{Kind: PolicyKindDeny, Queries: []Rule{unboundQuery}})
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, err := tok.Authorizer(pub)
			if err != nil {
				t.Fatal(err)
			}
			tc.setup(a)
			var inv datalog.InvalidRuleError
			if err := a.Authorize(); !errors.As(err, &inv) {
				t.Fatalf("Authorize() err = %v, want datalog.InvalidRuleError", err)
			}
		})
	}

	a, err := tok.Authorizer(pub)
	if err != nil {
		t.Fatal(err)
	}
	var inv datalog.InvalidRuleError
	if _, err := a.Query(unboundQuery); !errors.As(err, &inv) {
		t.Fatalf("Query() err = %v, want datalog.InvalidRuleError", err)
	}
}

func TestAuthorizerRejectsUnknownPolicyKind(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := NewBuilder(priv).Build()
	if err != nil {
		t.Fatal(err)
	}

	unknownPolicy := Policy{
		Kind:    PolicyKind(99),
		Queries: []Rule{{Expressions: []Expression{{Value{Bool(true)}}}}},
	}

	tests := []struct {
		name      string
		policies  []Policy
		wantErr   bool
		wantErrIs error
	}{
		{
			name:     "allow policy succeeds",
			policies: []Policy{DefaultAllowPolicy},
		},
		{
			name:      "deny policy returns ErrPolicyDenied",
			policies:  []Policy{DefaultDenyPolicy},
			wantErr:   true,
			wantErrIs: ErrPolicyDenied,
		},
		{
			name:     "unknown policy kind alone fails",
			policies: []Policy{unknownPolicy},
			wantErr:  true,
		},
		{
			name:     "unknown policy kind before allow does not fall through",
			policies: []Policy{unknownPolicy, DefaultAllowPolicy},
			wantErr:  true,
		},
		{
			name:     "unknown policy kind after allow is still rejected",
			policies: []Policy{DefaultAllowPolicy, unknownPolicy},
			wantErr:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a, err := tok.Authorizer(pub)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range tc.policies {
				a.AddPolicy(p)
			}
			err = a.Authorize()
			if !tc.wantErr {
				if err != nil {
					t.Fatalf("Authorize() err = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("Authorize() = nil, want error")
			}
			if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("Authorize() err = %v, want errors.Is %v", err, tc.wantErrIs)
			}
		})
	}
}
