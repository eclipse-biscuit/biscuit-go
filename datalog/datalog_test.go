// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

func hashVar(s string) Variable {
	h := sha256.Sum256([]byte(s))
	id := uint32(h[0]) +
		uint32(h[1])<<8 +
		uint32(h[2])<<16 +
		uint32(h[3])<<24
	return Variable(id)
}

// Strings and variables inside a set go through the symbol table like any
// other term, in facts and in expressions.
func TestSymbolDebuggerSets(t *testing.T) {
	syms := &SymbolTable{}
	dbg := SymbolDebugger{syms}
	allowed := syms.Insert("allowed")
	a, b := syms.Insert("A"), syms.Insert("B")
	op := Variable(syms.Insert("op"))

	if got, want := dbg.Predicate(Predicate{allowed, []Term{Set{b, a}}}), `allowed({"A", "B"})`; got != want {
		t.Fatalf("Predicate(set) = %q, want %q", got, want)
	}
	if got, want := dbg.Predicate(Predicate{allowed, []Term{Set{}}}), `allowed({,})`; got != want {
		t.Fatalf("Predicate(empty set) = %q, want %q", got, want)
	}
	expr := Expression{
		Value{Set{a, b}},
		Value{op},
		BinaryOp{Contains{}},
	}
	if got, want := dbg.Expression(expr), `{"A", "B"}.contains($op)`; got != want {
		t.Fatalf("Expression(set) = %q, want %q", got, want)
	}
}

func TestFamily(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	dbg := SymbolDebugger{syms}
	a := syms.Insert("A")
	b := syms.Insert("B")
	c := syms.Insert("C")
	d := syms.Insert("D")
	e := syms.Insert("e")
	parent := syms.Insert("parent")
	grandparent := syms.Insert("grandparent")

	w.AddFact(Fact{Predicate{parent, []Term{a, b}}})
	w.AddFact(Fact{Predicate{parent, []Term{b, c}}})
	w.AddFact(Fact{Predicate{parent, []Term{c, d}}})

	r1 := Rule{
		Head: Predicate{grandparent, []Term{hashVar("grandparent"), hashVar("grandchild")}},
		Body: []Predicate{
			{parent, []Term{hashVar("grandparent"), hashVar("parent")}},
			{parent, []Term{hashVar("parent"), hashVar("grandchild")}},
		},
	}

	t.Logf("querying r1: %s", dbg.Rule(r1))
	queryRuleResult := w.QueryRule(r1, syms)
	t.Logf("r1 query: %s", dbg.FactSet(queryRuleResult))
	t.Logf("current facts: %s", dbg.FactSet(w.Facts()))

	r2 := Rule{
		Head: Predicate{grandparent, []Term{hashVar("grandparent"), hashVar("grandchild")}},
		Body: []Predicate{
			{parent, []Term{hashVar("grandparent"), hashVar("parent")}},
			{parent, []Term{hashVar("parent"), hashVar("grandchild")}},
		},
	}

	t.Logf("adding r2: %s", dbg.Rule(r2))
	w.AddRule(r2)
	if err := w.Run(syms); err != nil {
		t.Error(err)
	}

	w.AddFact(Fact{Predicate{parent, []Term{c, e}}})
	if err := w.Run(syms); err != nil {
		t.Error(err)
	}

	res := w.Query(Predicate{grandparent, []Term{hashVar("grandparent"), hashVar("grandchild")}})
	t.Logf("grandparents after inserting parent(C, E): %s", dbg.FactSet(res))
	expected := &FactSet{
		Fact{Predicate{grandparent, []Term{a, c}}},
		Fact{Predicate{grandparent, []Term{b, d}}},
		Fact{Predicate{grandparent, []Term{b, e}}},
	}
	if !res.Equal(expected) {
		t.Errorf("unexpected result:\nhave %s\n want %s", dbg.FactSet(res), dbg.FactSet(expected))
	}
}

func TestNumbers(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	dbg := SymbolDebugger{syms}

	abc := syms.Insert("abc")
	def := syms.Insert("def")
	ghi := syms.Insert("ghi")
	jkl := syms.Insert("jkl")
	mno := syms.Insert("mno")
	aaa := syms.Insert("AAA")
	bbb := syms.Insert("BBB")
	ccc := syms.Insert("CCC")
	t1 := syms.Insert("t1")
	t2 := syms.Insert("t2")
	join := syms.Insert("join")

	w.AddFact(Fact{Predicate{t1, []Term{Integer(0), abc}}})
	w.AddFact(Fact{Predicate{t1, []Term{Integer(1), def}}})
	w.AddFact(Fact{Predicate{t1, []Term{Integer(2), ghi}}})
	w.AddFact(Fact{Predicate{t1, []Term{Integer(3), jkl}}})
	w.AddFact(Fact{Predicate{t1, []Term{Integer(4), mno}}})

	w.AddFact(Fact{Predicate{t2, []Term{Integer(0), aaa, Integer(0)}}})
	w.AddFact(Fact{Predicate{t2, []Term{Integer(1), bbb, Integer(0)}}})
	w.AddFact(Fact{Predicate{t2, []Term{Integer(2), ccc, Integer(1)}}})

	res := w.QueryRule(Rule{
		Head: Predicate{join, []Term{hashVar("left"), hashVar("right")}},
		Body: []Predicate{
			{t1, []Term{hashVar("id"), hashVar("left")}},
			{t2, []Term{hashVar("t2_id"), hashVar("right"), hashVar("id")}},
		},
	}, syms)
	expected := &FactSet{
		{Predicate{join, []Term{abc, aaa}}},
		{Predicate{join, []Term{abc, bbb}}},
		{Predicate{join, []Term{def, ccc}}},
	}
	if !expected.Equal(res) {
		t.Errorf("query failed:\n have: %s\n want: %s", dbg.FactSet(res), dbg.FactSet(expected))
	}

	res = w.QueryRule(Rule{
		Head: Predicate{join, []Term{hashVar("left"), hashVar("right")}},
		Body: []Predicate{
			{t1, []Term{Variable(1234), hashVar("left")}},
			{t2, []Term{hashVar("t2_id"), hashVar("right"), Variable(1234)}},
		},
		Expressions: []Expression{{
			Value{Variable(1234)},
			Value{Integer(1)},
			BinaryOp{LessThan{}},
		}},
	}, syms)
	expected = &FactSet{
		{Predicate{join, []Term{abc, aaa}}},
		{Predicate{join, []Term{abc, bbb}}},
	}
	if !expected.Equal(res) {
		t.Errorf("constraint query failed:\n have: %s\n want: %s", dbg.FactSet(res), dbg.FactSet(expected))
	}
}

func TestString(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	dbg := SymbolDebugger{syms}

	app0 := syms.Insert("app_0")
	app1 := syms.Insert("app_1")
	app2 := syms.Insert("app_2")
	route := syms.Insert("route")
	suff := syms.Insert("route suffix")

	w.AddFact(Fact{Predicate{route, []Term{Integer(0), app0, syms.Insert("example.com")}}})
	w.AddFact(Fact{Predicate{route, []Term{Integer(1), app1, syms.Insert("test.com")}}})
	w.AddFact(Fact{Predicate{route, []Term{Integer(2), app2, syms.Insert("test.fr")}}})
	w.AddFact(Fact{Predicate{route, []Term{Integer(3), app0, syms.Insert("www.example.com")}}})
	w.AddFact(Fact{Predicate{route, []Term{Integer(4), app1, syms.Insert("mx.example.com")}}})

	testSuffix := func(suffix string, syms *SymbolTable) *FactSet {
		return w.QueryRule(Rule{
			Head: Predicate{suff, []Term{hashVar("app_id"), Variable(1234)}},
			Body: []Predicate{{route, []Term{Variable(0), hashVar("app_id"), Variable(1234)}}},
			Expressions: []Expression{{
				Value{Variable(1234)},
				Value{syms.Insert(suffix)},
				BinaryOp{Suffix{}},
			}},
		}, syms)
	}

	res := testSuffix(".fr", syms)
	expected := &FactSet{{Predicate{suff, []Term{app2, syms.Insert("test.fr")}}}}
	if !expected.Equal(res) {
		t.Errorf(".fr suffix query failed:\n have: %s\n want: %s", dbg.FactSet(res), dbg.FactSet(expected))
	}

	res = testSuffix("example.com", syms)
	expected = &FactSet{
		{Predicate{suff, []Term{app0, syms.Insert("example.com")}}},
		{Predicate{suff, []Term{app0, syms.Insert("www.example.com")}}},
		{Predicate{suff, []Term{app1, syms.Insert("mx.example.com")}}},
	}
	if !expected.Equal(res) {
		t.Errorf("example.com suffix query failed:\n have: %s\n want: %s", dbg.FactSet(res), dbg.FactSet(expected))
	}
}

func TestDate(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	dbg := SymbolDebugger{syms}

	t1 := time.Unix(1, 0)
	t2 := t1.Add(10 * time.Second)
	t3 := t2.Add(30 * time.Second)

	abc := syms.Insert("abc")
	def := syms.Insert("def")
	x := syms.Insert("x")
	before := syms.Insert("before")
	after := syms.Insert("after")

	w.AddFact(Fact{Predicate{x, []Term{Date(t1.Unix()), abc}}})
	w.AddFact(Fact{Predicate{x, []Term{Date(t3.Unix()), def}}})

	res := w.QueryRule(Rule{
		Head: Predicate{before, []Term{Variable(1234), hashVar("val")}},
		Body: []Predicate{{x, []Term{Variable(1234), hashVar("val")}}},
		Expressions: []Expression{{
			Value{Variable(1234)},
			Value{Date(t2.Unix())},
			BinaryOp{LessOrEqual{}},
		}, {
			Value{Variable(1234)},
			Value{Date(0)},
			BinaryOp{GreaterOrEqual{}},
		}},
	}, syms)
	expected := &FactSet{{Predicate{before, []Term{Date(t1.Unix()), abc}}}}
	if !expected.Equal(res) {
		t.Errorf("before query failed:\n have: %s\n want: %s", dbg.FactSet(res), dbg.FactSet(expected))
	}

	res = w.QueryRule(Rule{
		Head: Predicate{after, []Term{Variable(1234), hashVar("val")}},
		Body: []Predicate{{x, []Term{Variable(1234), hashVar("val")}}},
		Expressions: []Expression{{
			Value{Variable(1234)},
			Value{Date(t2.Unix())},
			BinaryOp{GreaterOrEqual{}},
		}, {
			Value{Variable(1234)},
			Value{Date(0)},
			BinaryOp{GreaterOrEqual{}},
		}},
	}, syms)
	expected = &FactSet{{Predicate{after, []Term{Date(t3.Unix()), def}}}}
	if !expected.Equal(res) {
		t.Errorf("before query failed:\n have: %s\n want: %s", dbg.FactSet(res), dbg.FactSet(expected))
	}
}

func TestBytes(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	dbg := SymbolDebugger{syms}

	k1 := make([]byte, 32)
	_, err := rand.Read(k1)
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	k2 := make([]byte, 32)
	_, err = rand.Read(k2)
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	k3 := make([]byte, 64)
	_, err = rand.Read(k3)
	if err != nil {
		t.Fatalf("failed to create key: %v", err)
	}

	usr1 := syms.Insert("usr1")
	usr2 := syms.Insert("usr2")
	usr3 := syms.Insert("usr3")

	key := syms.Insert("pkey")
	keyMatch := syms.Insert("pkey match")

	w.AddFact(Fact{Predicate{key, []Term{usr1, Bytes(k1)}}})
	w.AddFact(Fact{Predicate{key, []Term{usr2, Bytes(k2)}}})
	w.AddFact(Fact{Predicate{key, []Term{usr3, Bytes(k3)}}})

	res := w.QueryRule(Rule{
		Head: Predicate{keyMatch, []Term{hashVar("usr"), Variable(1)}},
		Body: []Predicate{{key, []Term{hashVar("usr"), Variable(1)}}},
		Expressions: []Expression{{
			Value{Variable(1)},
			Value{Bytes(k1)},
			BinaryOp{Equal{}},
		}},
	}, syms)
	expected := &FactSet{
		{Predicate{keyMatch, []Term{usr1, Bytes(k1)}}},
	}
	if !expected.Equal(res) {
		t.Errorf("key equal query failed:\n have: %s\n want: %s", dbg.FactSet(res), dbg.FactSet(expected))
	}

	res = w.QueryRule(Rule{
		Head: Predicate{keyMatch, []Term{hashVar("usr"), Variable(1)}},
		Body: []Predicate{{key, []Term{hashVar("usr"), Variable(1)}}},
		Expressions: []Expression{{
			Value{Set{Bytes(k1), Bytes(k3)}},
			Value{Variable(1)},
			BinaryOp{Contains{}},
		}},
	}, syms)
	expected = &FactSet{
		{Predicate{keyMatch, []Term{usr1, Bytes(k1)}}},
		{Predicate{keyMatch, []Term{usr3, Bytes(k3)}}},
	}
	if !expected.Equal(res) {
		t.Errorf("key in query failed:\n have: %s\n want: %s", dbg.FactSet(res), dbg.FactSet(expected))
	}

	res = w.QueryRule(Rule{
		Head: Predicate{keyMatch, []Term{hashVar("usr"), Variable(1)}},
		Body: []Predicate{{key, []Term{hashVar("usr"), Variable(1)}}},
		Expressions: []Expression{{
			Value{Set{Bytes(k1)}},
			Value{Variable(1)},
			BinaryOp{Contains{}},
			UnaryOp{Negate{}},
		}},
	}, syms)
	expected = &FactSet{
		{Predicate{keyMatch, []Term{usr2, Bytes(k2)}}},
		{Predicate{keyMatch, []Term{usr3, Bytes(k3)}}},
	}
	if !expected.Equal(res) {
		t.Errorf("key not in query failed:\n have: %s\n want: %s", dbg.FactSet(res), dbg.FactSet(expected))
	}
}

func TestResource(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	dbg := SymbolDebugger{syms}

	authority := syms.Insert("authority")
	ambient := syms.Insert("ambient")
	resource := syms.Insert("resource")
	operation := syms.Insert("operation")
	right := syms.Insert("right")
	file1 := syms.Insert("file1")
	file2 := syms.Insert("file2")
	read := syms.Insert("read")
	write := syms.Insert("write")

	w.AddFact(Fact{Predicate{resource, []Term{ambient, file2}}})
	w.AddFact(Fact{Predicate{operation, []Term{ambient, write}}})
	w.AddFact(Fact{Predicate{right, []Term{authority, file1, read}}})
	w.AddFact(Fact{Predicate{right, []Term{authority, file2, read}}})
	w.AddFact(Fact{Predicate{right, []Term{authority, file1, write}}})

	check1 := syms.Insert("check1")
	res := w.QueryRule(Rule{
		Head: Predicate{check1, []Term{file1}},
		Body: []Predicate{{resource, []Term{ambient, file1}}},
	}, syms)
	if len(*res) > 0 {
		t.Errorf("unexpected facts: %s", dbg.FactSet(res))
	}

	check2 := syms.Insert("check2")
	var0 := Variable(0)
	r2 := Rule{
		Head: Predicate{check2, []Term{var0}},
		Body: []Predicate{
			{resource, []Term{ambient, var0}},
			{operation, []Term{ambient, read}},
			{right, []Term{authority, var0, read}},
		},
	}
	t.Logf("r2 = %s", dbg.Rule(r2))
	res = w.QueryRule(r2, syms)
	if len(*res) > 0 {
		t.Errorf("unexpected facts: %s", dbg.FactSet(res))
	}
}

func TestSymbolTable(t *testing.T) {
	s1 := new(SymbolTable)
	s2 := &SymbolTable{"a", "b", "c"}
	s3 := &SymbolTable{"d", "e", "f"}

	require.True(t, s1.IsDisjoint(s2))
	s1.Extend(s2)
	require.False(t, s1.IsDisjoint(s2))
	require.Equal(t, s2, s1)
	s1.Extend(s3)
	require.Equal(t, SymbolTable(append(*s2, *s3...)), *s1)

	require.Equal(t, len(*s2)+len(*s3), s1.Len())

	symbolTable := s1.SplitOff(len(*s2))
	require.Equal(t, s3, symbolTable)
	require.Equal(t, s2, s1)
}

func TestSymbolTableInsertAndSym(t *testing.T) {
	s := new(SymbolTable)
	require.Equal(t, String(1024), s.Insert("a"))
	require.Equal(t, String(1025), s.Insert("b"))
	require.Equal(t, String(1026), s.Insert("c"))

	require.Equal(t, &SymbolTable{"a", "b", "c"}, s)

	require.Equal(t, String(1024), s.Insert("a"))
	require.Equal(t, String(1027), s.Insert("d"))

	require.Equal(t, &SymbolTable{"a", "b", "c", "d"}, s)

	require.Equal(t, String(1024), s.Sym("a"))
	require.Equal(t, String(1025), s.Sym("b"))
	require.Equal(t, String(1026), s.Sym("c"))
	require.Equal(t, String(1027), s.Sym("d"))
	require.Equal(t, nil, s.Sym("e"))
}

// An index that no symbol has is printed as such, also when it does not fit
// in an int.
func TestSymbolTableStrOutOfRange(t *testing.T) {
	s := &SymbolTable{"a"}
	if got := s.Str(0); got != "read" {
		t.Fatalf("Str(0) = %q, want %q", got, "read")
	}
	if got := s.Str(1024); got != "a" {
		t.Fatalf("Str(1024) = %q, want %q", got, "a")
	}
	if got := s.Var(1024); got != "a" {
		t.Fatalf("Var(1024) = %q, want %q", got, "a")
	}
	for _, index := range []String{String(len(DEFAULT_SYMBOLS)), 1023, 1025, math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64} {
		if got := s.Str(index); !strings.Contains(got, "invalid symbol") {
			t.Fatalf("Str(%d) = %q, want invalid symbol", index, got)
		}
	}
	if got := s.Var(math.MaxUint32); !strings.Contains(got, "invalid variable") {
		t.Fatalf("Var(MaxUint32) = %q, want invalid variable", got)
	}
}

func TestSymbolTableClone(t *testing.T) {
	s := new(SymbolTable)

	s.Insert("a")
	s.Insert("b")
	s.Insert("c")

	s2 := s.Clone()
	s2.Insert("a")
	s2.Insert("d")
	s2.Insert("e")

	require.Equal(t, &SymbolTable{"a", "b", "c"}, s)
	require.Equal(t, &SymbolTable{"a", "b", "c", "d", "e"}, s2)

	// Two clones of a table with spare capacity do not write to the same
	// memory.
	s3 := s.Clone()
	s3.Insert("x")
	s4 := s.Clone()
	s4.Insert("y")
	require.Equal(t, &SymbolTable{"a", "b", "c", "x"}, s3)
	require.Equal(t, &SymbolTable{"a", "b", "c", "y"}, s4)
}

// Two clones of a world whose FactSet has spare capacity do not overwrite each
// other's facts.
func TestWorldCloneDoesNotAliasFacts(t *testing.T) {
	syms := &SymbolTable{}
	p := syms.Insert("p")
	w := NewWorld()
	// Append 3 facts so the underlying slice has spare capacity (len 3, cap 4).
	for i := range 3 {
		w.AddFact(Fact{Predicate{p, []Term{Integer(i)}}})
	}

	c1 := w.Clone()
	c1.AddFact(Fact{Predicate{p, []Term{Integer(10)}}})
	c2 := w.Clone()
	c2.AddFact(Fact{Predicate{p, []Term{Integer(20)}}})

	want1 := &FactSet{
		{Predicate{p, []Term{Integer(0)}}},
		{Predicate{p, []Term{Integer(1)}}},
		{Predicate{p, []Term{Integer(2)}}},
		{Predicate{p, []Term{Integer(10)}}},
	}
	want2 := &FactSet{
		{Predicate{p, []Term{Integer(0)}}},
		{Predicate{p, []Term{Integer(1)}}},
		{Predicate{p, []Term{Integer(2)}}},
		{Predicate{p, []Term{Integer(20)}}},
	}
	if !c1.Facts().Equal(want1) {
		t.Fatalf("c1 facts = %v, want %v", c1.Facts(), want1)
	}
	if !c2.Facts().Equal(want2) {
		t.Fatalf("c2 facts = %v, want %v", c2.Facts(), want2)
	}
}

func TestSetEqual(t *testing.T) {
	syms := &SymbolTable{}

	testCases := []struct {
		desc  string
		s1    Set
		s2    Set
		equal bool
	}{
		{
			desc:  "equal with same values in same order",
			s1:    Set{syms.Insert("a"), syms.Insert("b"), syms.Insert("c")},
			s2:    Set{syms.Insert("a"), syms.Insert("b"), syms.Insert("c")},
			equal: true,
		},
		{
			desc:  "equal with same values different order",
			s1:    Set{syms.Insert("a"), syms.Insert("b"), syms.Insert("c")},
			s2:    Set{syms.Insert("b"), syms.Insert("c"), syms.Insert("a")},
			equal: true,
		},
		{
			desc:  "not equal when length mismatch",
			s1:    Set{syms.Insert("a"), syms.Insert("b"), syms.Insert("c")},
			s2:    Set{syms.Insert("a"), syms.Insert("b")},
			equal: false,
		},
		{
			desc:  "not equal when length mismatch",
			s1:    Set{syms.Insert("a"), syms.Insert("b"), syms.Insert("c")},
			s2:    Set{syms.Insert("a"), syms.Insert("b"), syms.Insert("c"), syms.Insert("d")},
			equal: false,
		},
		{
			desc:  "not equal when same length but different values",
			s1:    Set{syms.Insert("a"), syms.Insert("b"), syms.Insert("c")},
			s2:    Set{syms.Insert("a"), syms.Insert("b"), syms.Insert("d")},
			equal: false,
		},
		{
			desc:  "equal with bytes elements",
			s1:    Set{Bytes{0x01}, Bytes{0x02}},
			s2:    Set{Bytes{0x02}, Bytes{0x01}},
			equal: true,
		},
		{
			desc:  "not equal with different bytes elements",
			s1:    Set{Bytes{0x01}, Bytes{0x02}},
			s2:    Set{Bytes{0x01}, Bytes{0x03}},
			equal: false,
		},
		{
			desc:  "not equal when one side has a duplicate hiding a missing element",
			s1:    Set{Integer(1), Integer(1)},
			s2:    Set{Integer(1), Integer(2)},
			equal: false,
		},
		{
			desc:  "not equal when the other side has the duplicate",
			s1:    Set{Integer(1), Integer(2)},
			s2:    Set{Integer(1), Integer(1)},
			equal: false,
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.desc, func(t *testing.T) {
			require.Equal(t, testCase.equal, testCase.s1.Equal(testCase.s2))
		})
	}
}

func TestSetIntersectUnionBytes(t *testing.T) {
	s1 := Set{Bytes{0x01}, Bytes{0x02}}
	s2 := Set{Bytes{0x02}, Bytes{0x03}}

	require.True(t, Set{Bytes{0x02}}.Equal(s1.Intersect(s2)))
	require.True(t, Set{Bytes{0x01}, Bytes{0x02}, Bytes{0x03}}.Equal(s1.Union(s2)))
}

// One value per concrete Term type. Equal must be reflexive, symmetric and
// false across types, and every implementation must be a value type.
func TestTermEqualContract(t *testing.T) {
	terms := []Term{
		Variable(1),
		Integer(1),
		String(1),
		Date(1),
		Bytes{0x01},
		Bool(true),
		Set{Integer(1)},
	}

	for i, a := range terms {
		require.NotEqual(t, reflect.Pointer, reflect.TypeOf(a).Kind(), "%T must be a value type", a)
		for j, b := range terms {
			require.Equal(t, i == j, a.Equal(b), "%v.Equal(%v)", a, b)
			require.Equal(t, i == j, b.Equal(a), "%v.Equal(%v)", b, a)
		}
	}
}

// Adding a fact compares it to the existing ones with Set.Equal.
// This used to panic when the set held byte arrays.
func TestWorldFactsWithBytesSets(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	keys := syms.Insert("keys")
	first := syms.Insert("first")

	w.AddFact(Fact{Predicate{keys, []Term{Set{Bytes{0x01}, Bytes{0x02}}}}})
	w.AddFact(Fact{Predicate{keys, []Term{Set{Bytes{0x02}, Bytes{0x01}}}}})
	w.AddFact(Fact{Predicate{keys, []Term{Set{Bytes{0x03}}}}})
	require.Len(t, *w.Facts(), 2)

	w.AddRule(Rule{
		Head: Predicate{first, []Term{Variable(0)}},
		Body: []Predicate{{keys, []Term{Variable(0)}}},
		Expressions: []Expression{{
			Value{Variable(0)},
			Value{Set{Bytes{0x01}, Bytes{0x02}}},
			BinaryOp{Equal{}},
		}},
	})
	require.NoError(t, w.Run(syms))

	expected := &FactSet{
		{Predicate{keys, []Term{Set{Bytes{0x01}, Bytes{0x02}}}}},
		{Predicate{keys, []Term{Set{Bytes{0x03}}}}},
		{Predicate{first, []Term{Set{Bytes{0x01}, Bytes{0x02}}}}},
	}
	require.True(t, expected.Equal(w.Facts()), "have: %v", SymbolDebugger{syms}.FactSet(w.Facts()))
}

// Query used to compare terms with ==, which panics on slice-backed terms.
func TestWorldQueryBytesAndSetTerms(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	key := syms.Insert("key")
	keys := syms.Insert("keys")

	w.AddFact(Fact{Predicate{key, []Term{Bytes{0x01}}}})
	w.AddFact(Fact{Predicate{key, []Term{Bytes{0x02}}}})
	w.AddFact(Fact{Predicate{keys, []Term{Set{Bytes{0x01}, Bytes{0x02}}}}})

	res := w.Query(Predicate{key, []Term{Bytes{0x01}}})
	require.True(t, (&FactSet{{Predicate{key, []Term{Bytes{0x01}}}}}).Equal(res))

	res = w.Query(Predicate{key, []Term{Bytes{0x03}}})
	require.Empty(t, *res)

	res = w.Query(Predicate{keys, []Term{Set{Bytes{0x02}, Bytes{0x01}}}})
	require.Len(t, *res, 1)

	res = w.Query(Predicate{key, []Term{Variable(0)}})
	require.Len(t, *res, 2)
}

// A fact has no variables. One that has a variable matches no predicate in
// either QueryRule or Query: it does not stand for every value.
func TestFactWithVariableMatchesNothing(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	approved := syms.Insert("approved")
	file := syms.Insert("file1")

	w.AddFact(Fact{Predicate{approved, []Term{Variable(1), Variable(2)}}})

	for _, body := range []Predicate{
		{approved, []Term{file, Integer(42)}},
		{approved, []Term{Variable(3), Integer(42)}},
		{approved, []Term{Variable(3), Variable(4)}},
	} {
		if got := w.Query(body); len(*got) != 0 {
			t.Fatalf("Query(%v) = %v, want empty", body, *got)
		}
		rule := Rule{Head: Predicate{Name: syms.Insert("query")}, Body: []Predicate{body}}
		if got := w.QueryRule(rule, syms); len(*got) != 0 {
			t.Fatalf("QueryRule(%v) = %v, want empty", body, *got)
		}
	}

	// A fact without variables still matches.
	w.AddFact(Fact{Predicate{approved, []Term{file, Integer(42)}}})
	body := Predicate{approved, []Term{Variable(3), Integer(42)}}
	if got := w.Query(body); len(*got) != 1 {
		t.Fatalf("Query(%v) len = %d, want 1", body, len(*got))
	}
	rule := Rule{Head: Predicate{Name: syms.Insert("query")}, Body: []Predicate{body}}
	if got := w.QueryRule(rule, syms); len(*got) != 1 {
		t.Fatalf("QueryRule(%v) len = %d, want 1", body, len(*got))
	}
}

// A string that an expression makes gets a symbol for one binding only: the
// table of the world does not grow during rule or query evaluation.
func TestExpressionStringIsTemporary(t *testing.T) {
	syms := &SymbolTable{}
	x, y := syms.Insert("x"), syms.Insert("y")
	value := syms.Insert("value")
	// value($v), !("x" + "y" == $v)
	rule := Rule{
		Head: Predicate{syms.Insert("ok"), []Term{Variable(0)}},
		Body: []Predicate{{value, []Term{Variable(0)}}},
		Expressions: []Expression{
			{Value{x}, Value{y}, BinaryOp{Add{}}, Value{Variable(0)}, BinaryOp{Equal{}}, UnaryOp{Negate{}}},
		},
	}
	w := NewWorld(WithMaxDuration(time.Minute))
	w.AddFact(Fact{Predicate{value, []Term{x}}})
	w.AddFact(Fact{Predicate{value, []Term{y}}})
	w.AddRule(rule)
	before := slices.Clone(*syms)

	if err := w.Run(syms); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	if got := w.QueryRule(rule, syms); len(*got) != 2 {
		t.Fatalf("QueryRule() len = %d, want 2", len(*got))
	}
	if !slices.Equal(before, *syms) {
		t.Fatalf("symbol table mutated: got %v, want %v", *syms, before)
	}
}

func TestWorldRunLimits(t *testing.T) {
	syms := &SymbolTable{}
	a := syms.Insert("A")
	b := syms.Insert("B")
	c := syms.Insert("C")
	d := syms.Insert("D")
	parent := syms.Insert("parent")
	grandparent := syms.Insert("grandparent")

	testCases := []struct {
		desc        string
		opts        []WorldOption
		expectedErr error
	}{
		{
			desc:        "valid defaults",
			expectedErr: nil,
		},
		{
			desc: "timeout",
			opts: []WorldOption{
				WithMaxDuration(0),
			},
			expectedErr: ErrWorldRunLimitTimeout,
		},
		{
			desc: "max iteration exceeded",
			opts: []WorldOption{
				WithMaxIterations(1),
			},
			expectedErr: ErrWorldRunLimitMaxIterations,
		},
		{
			desc: "max iteration ok",
			opts: []WorldOption{
				WithMaxIterations(2),
			},
			expectedErr: nil,
		},
		{
			desc: "max facts exceeded",
			opts: []WorldOption{
				WithMaxFacts(5),
			},
			expectedErr: ErrWorldRunLimitMaxFacts,
		},
		{
			desc: "max facts ok",
			opts: []WorldOption{
				WithMaxFacts(6),
			},
			expectedErr: nil,
		},
	}

	for _, tc := range testCases {
		w := NewWorld(tc.opts...)

		w.AddFact(Fact{Predicate{parent, []Term{a, b}}})
		w.AddFact(Fact{Predicate{parent, []Term{b, c}}})
		w.AddFact(Fact{Predicate{parent, []Term{c, d}}})

		r1 := Rule{
			Head: Predicate{grandparent, []Term{hashVar("grandparent"), hashVar("grandchild")}},
			Body: []Predicate{
				{parent, []Term{hashVar("grandparent"), hashVar("parent")}},
				{parent, []Term{hashVar("parent"), hashVar("grandchild")}},
			},
		}

		w.AddRule(r1)
		require.Equal(t, tc.expectedErr, w.Run(syms))
	}
}

func TestWorldRunTimeoutWithoutRules(t *testing.T) {
	syms := &SymbolTable{}
	p := syms.Insert("p")

	w := NewWorld(WithMaxDuration(0))
	w.AddFact(Fact{Predicate{p, []Term{Integer(1)}}})

	if err := w.Run(syms); !errors.Is(err, ErrWorldRunLimitTimeout) {
		t.Fatalf("Run() = %v, want %v", err, ErrWorldRunLimitTimeout)
	}
}

func TestApplyInvalidRuleNoGoroutineLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	syms := &SymbolTable{}
	p := syms.Insert("p")
	q := syms.Insert("q")

	// $missing is absent from the body; two facts give combine a second match to send.
	r := Rule{
		Head: Predicate{p, []Term{hashVar("x"), hashVar("missing")}},
		Body: []Predicate{{q, []Term{hashVar("x")}}},
	}
	facts := &FactSet{
		{Predicate{q, []Term{Integer(1)}}},
		{Predicate{q, []Term{Integer(2)}}},
	}

	for range 100 {
		err := r.Apply(facts, &FactSet{}, syms)
		require.IsType(t, InvalidRuleError{}, err)
	}
}

func TestWorldRunTimeoutMidRun(t *testing.T) {
	syms := &SymbolTable{}
	edge := syms.Insert("edge")
	path := syms.Insert("path")

	w := NewWorld(
		WithMaxDuration(time.Millisecond),
		WithMaxFacts(1<<20),
		WithMaxIterations(1<<20),
	)
	for i := range 20 {
		w.AddFact(Fact{Predicate{edge, []Term{Integer(i), Integer(i + 1)}}})
	}
	w.AddRule(Rule{
		Head: Predicate{path, []Term{Variable(0), Variable(1)}},
		Body: []Predicate{{edge, []Term{Variable(0), Variable(1)}}},
	})
	w.AddRule(Rule{
		Head: Predicate{path, []Term{Variable(0), Variable(2)}},
		Body: []Predicate{
			{path, []Term{Variable(0), Variable(1)}},
			{edge, []Term{Variable(1), Variable(2)}},
		},
	})

	require.ErrorIs(t, w.Run(syms), ErrWorldRunLimitTimeout)
	// Exposes a race condition under -race if Run left a goroutine still writing facts.
	_ = len(*w.Facts())
}

// A timeout must leave the world exactly as some completed iteration left it,
// never with part of the facts the interrupted iteration derived. The clock
// is faked to expire at every poll in turn, so every point where Run can
// observe the deadline is exercised.
func TestWorldRunTimeoutLeavesCompleteIteration(t *testing.T) {
	syms := &SymbolTable{}
	edge := syms.Insert("edge")
	path := syms.Insert("path")

	const nodes = 8
	var facts FactSet
	for i := range nodes {
		facts.Insert(Fact{Predicate{edge, []Term{Integer(i), Integer(i + 1)}}})
	}
	rules := []Rule{
		{
			Head: Predicate{path, []Term{Variable(0), Variable(1)}},
			Body: []Predicate{{edge, []Term{Variable(0), Variable(1)}}},
		},
		{
			Head: Predicate{path, []Term{Variable(0), Variable(2)}},
			Body: []Predicate{
				{path, []Term{Variable(0), Variable(1)}},
				{edge, []Term{Variable(1), Variable(2)}},
			},
		},
	}
	newWorld := func(opts ...WorldOption) *World {
		w := NewWorld(append([]WorldOption{WithMaxFacts(1 << 20), WithMaxIterations(1 << 20)}, opts...)...)
		for _, f := range facts {
			w.AddFact(f)
		}
		for _, r := range rules {
			w.AddRule(r)
		}
		return w
	}

	// the fact set after each completed iteration
	iterations := []FactSet{slices.Clone(facts)}
	for k := 1; ; k++ {
		w := newWorld(WithMaxIterations(k), WithMaxDuration(time.Minute))
		err := w.Run(syms)
		iterations = append(iterations, slices.Clone(*w.Facts()))
		if err == nil {
			break
		}
		require.ErrorIs(t, err, ErrWorldRunLimitMaxIterations)
	}

	for polls := 1; ; polls++ {
		// the first call sets the deadline; the clock jumps past it on call polls+1
		calls := 0
		w := newWorld()
		w.clock = func() time.Time {
			calls++
			if calls > polls {
				return time.Time{}.Add(time.Hour)
			}
			return time.Time{}
		}
		err := w.Run(syms)
		if err == nil {
			require.Greater(t, polls, 1, "the run never polled the clock")
			return
		}
		require.ErrorIs(t, err, ErrWorldRunLimitTimeout)

		got := w.Facts()
		complete := slices.ContainsFunc(iterations, func(it FactSet) bool { return it.Equal(got) })
		require.True(t, complete, "expired on poll %d: %d facts match no completed iteration", polls, len(*got))
	}
}

func TestWorldRunTimeoutWithinRule(t *testing.T) {
	syms := &SymbolTable{}
	p := syms.Insert("p")
	q := syms.Insert("q")
	none := syms.Insert("none")

	w := NewWorld(WithMaxDuration(10 * time.Millisecond))
	for i := range 200 {
		w.AddFact(Fact{Predicate{q, []Term{Integer(i)}}})
	}
	// The last predicate never matches, so combine walks ~200^4 tuples in one Apply.
	w.AddRule(Rule{
		Head: Predicate{p, []Term{Variable(0)}},
		Body: []Predicate{
			{q, []Term{Variable(0)}},
			{q, []Term{Variable(1)}},
			{q, []Term{Variable(2)}},
			{none, []Term{Variable(3)}},
		},
	})

	start := time.Now()
	require.ErrorIs(t, w.Run(syms), ErrWorldRunLimitTimeout)
	require.Less(t, time.Since(start), time.Second)
}

// The limits on the iterations and on the facts apply to an iteration that
// generated facts, and the iterations come first, as in biscuit-rust.
func TestWorldRunLimitsAfterNewFacts(t *testing.T) {
	syms := &SymbolTable{}
	p, q := syms.Insert("p"), syms.Insert("q")
	rule := Rule{Head: Predicate{q, []Term{Variable(0)}}, Body: []Predicate{{p, []Term{Variable(0)}}}}
	newWorld := func(opts ...WorldOption) *World {
		w := NewWorld(opts...)
		w.AddFact(Fact{Predicate{p, []Term{Integer(1)}}})
		w.AddFact(Fact{Predicate{p, []Term{Integer(2)}}})
		return w
	}

	// Nothing to generate: the world is complete.
	if err := newWorld(WithMaxFacts(1), WithMaxIterations(0)).Run(syms); err != nil {
		t.Fatalf("Run() with no new facts = %v, want nil", err)
	}

	w := newWorld(WithMaxFacts(4))
	w.AddRule(rule)
	if err := w.Run(syms); !errors.Is(err, ErrWorldRunLimitMaxFacts) {
		t.Fatalf("Run() = %v, want %v", err, ErrWorldRunLimitMaxFacts)
	}

	w = newWorld(WithMaxFacts(4), WithMaxIterations(1))
	w.AddRule(rule)
	if err := w.Run(syms); !errors.Is(err, ErrWorldRunLimitMaxIterations) {
		t.Fatalf("Run() = %v, want %v", err, ErrWorldRunLimitMaxIterations)
	}

	w = newWorld(WithMaxFacts(5), WithMaxIterations(2))
	w.AddRule(rule)
	if err := w.Run(syms); err != nil {
		t.Fatalf("Run() = %v, want nil", err)
	}
}

// The rules, checks, policies, and queries of an authorization share one time
// limit, as in biscuit-rust: QueryRule and QueryRuleWithError have the time
// that is left of the last Run.
func TestWorldQueryRuleTimeLimit(t *testing.T) {
	syms := &SymbolTable{}
	// a($x), b($x), c($x) has no match: the join reads each combination of
	// the facts.
	const n = 20
	join := Rule{Head: Predicate{syms.Insert("q"), nil}}
	w := NewWorld()
	for i, name := range []String{syms.Insert("a"), syms.Insert("b"), syms.Insert("c")} {
		join.Body = append(join.Body, Predicate{name, []Term{Variable(0)}})
		for j := range n {
			w.AddFact(Fact{Predicate{name, []Term{Integer(i*n + j)}}})
		}
	}
	start := time.Unix(0, 0)
	polls := 0
	expireAfter := func(limit int) {
		polls = 0
		w.clock = func() time.Time {
			if polls++; polls > limit {
				return start.Add(time.Hour)
			}
			return start
		}
	}

	// A world that was not run has no time limit.
	expireAfter(0)
	facts, err := w.QueryRuleWithError(join, syms)
	if err != nil {
		t.Fatalf("QueryRuleWithError on unrun world = %v", err)
	}
	if len(*facts) != 0 {
		t.Fatalf("QueryRuleWithError on unrun world len = %d, want 0", len(*facts))
	}

	// The time limit starts with Run. The join reads the clock as it does
	// work.
	w.clock = func() time.Time { return start }
	if err := w.Run(syms); err != nil {
		t.Fatalf("Run() = %v", err)
	}
	expireAfter(2)
	if _, err := w.QueryRuleWithError(join, syms); !errors.Is(err, ErrWorldRunLimitTimeout) {
		t.Fatalf("QueryRuleWithError() = %v, want %v", err, ErrWorldRunLimitTimeout)
	}
	if polls != 3 {
		t.Fatalf("clock polls = %d, want 3", polls)
	}

	// QueryRule also stops on timeout instead of hanging.
	expireAfter(2)
	if got := w.QueryRule(join, syms); len(*got) != 0 {
		t.Fatalf("QueryRule() on timeout len = %d, want 0", len(*got))
	}
	if polls != 3 {
		t.Fatalf("QueryRule() clock polls = %d, want 3", polls)
	}

	// A query that does little work does not read the clock.
	expireAfter(0)
	small := Rule{Head: join.Head, Body: []Predicate{{join.Body[0].Name, []Term{Integer(0)}}}}
	facts, err = w.QueryRuleWithError(small, syms)
	if err != nil {
		t.Fatalf("small QueryRuleWithError() = %v", err)
	}
	if len(*facts) != 1 {
		t.Fatalf("small QueryRuleWithError() len = %d, want 1", len(*facts))
	}
	if polls != 0 {
		t.Fatalf("small query clock polls = %d, want 0", polls)
	}

	// With time left, the query reads all combinations.
	w.clock = func() time.Time { return start }
	facts, err = w.QueryRuleWithError(join, syms)
	if err != nil {
		t.Fatalf("QueryRuleWithError with time left = %v", err)
	}
	if len(*facts) != 0 {
		t.Fatalf("QueryRuleWithError with time left len = %d, want 0", len(*facts))
	}
}
