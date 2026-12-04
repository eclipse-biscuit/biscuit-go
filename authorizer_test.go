// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/stretchr/testify/require"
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
	require.Equal(t, v1.(*authorizer).world.Rules(), v2.(*authorizer).world.Rules())
	require.Equal(t, v1.(*authorizer).checks, v2.(*authorizer).checks)
	require.Equal(t, v1.(*authorizer).policies, v2.(*authorizer).policies)
}
