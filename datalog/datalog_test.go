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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
)

// Most tests use one block: facts stated by the authority block, rules of the
// authority block trusting the defaults.
var (
	testOrigin  = NewOrigin(0)
	testTrusted = DefaultTrustedOrigins()
)

func mustQueryRule(t *testing.T, w *World, rule Rule, syms *SymbolTable) *FactSet {
	t.Helper()
	res, err := w.QueryRule(rule, 0, testTrusted, syms)
	require.NoError(t, err)
	return res
}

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

	require.Equal(t, `allowed({"A", "B"})`, dbg.Predicate(Predicate{allowed, []Term{Set{b, a}}}))
	require.Equal(t, `allowed({,})`, dbg.Predicate(Predicate{allowed, []Term{Set{}}}))
	require.Equal(t, `{"A", "B"}.contains($op)`, dbg.Expression(Expression{
		Value{Set{a, b}},
		Value{op},
		BinaryOp{Contains{}},
	}))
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

	w.AddFact(testOrigin, Fact{Predicate{parent, []Term{a, b}}})
	w.AddFact(testOrigin, Fact{Predicate{parent, []Term{b, c}}})
	w.AddFact(testOrigin, Fact{Predicate{parent, []Term{c, d}}})

	r1 := Rule{
		Head: Predicate{grandparent, []Term{hashVar("grandparent"), hashVar("grandchild")}},
		Body: []Predicate{
			{parent, []Term{hashVar("grandparent"), hashVar("parent")}},
			{parent, []Term{hashVar("parent"), hashVar("grandchild")}},
		},
	}

	t.Logf("querying r1: %s", dbg.Rule(r1))
	queryRuleResult := mustQueryRule(t, w, r1, syms)
	t.Logf("r1 query: %s", dbg.FactSet(queryRuleResult))
	t.Logf("current world: %s", dbg.World(w))

	r2 := Rule{
		Head: Predicate{grandparent, []Term{hashVar("grandparent"), hashVar("grandchild")}},
		Body: []Predicate{
			{parent, []Term{hashVar("grandparent"), hashVar("parent")}},
			{parent, []Term{hashVar("parent"), hashVar("grandchild")}},
		},
	}

	t.Logf("adding r2: %s", dbg.Rule(r2))
	w.AddRule(0, testTrusted, r2)
	if err := w.Run(syms); err != nil {
		t.Error(err)
	}

	w.AddFact(testOrigin, Fact{Predicate{parent, []Term{c, e}}})
	if err := w.Run(syms); err != nil {
		t.Error(err)
	}

	res := w.Query(testTrusted, Predicate{grandparent, []Term{hashVar("grandparent"), hashVar("grandchild")}})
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

	w.AddFact(testOrigin, Fact{Predicate{t1, []Term{Integer(0), abc}}})
	w.AddFact(testOrigin, Fact{Predicate{t1, []Term{Integer(1), def}}})
	w.AddFact(testOrigin, Fact{Predicate{t1, []Term{Integer(2), ghi}}})
	w.AddFact(testOrigin, Fact{Predicate{t1, []Term{Integer(3), jkl}}})
	w.AddFact(testOrigin, Fact{Predicate{t1, []Term{Integer(4), mno}}})

	w.AddFact(testOrigin, Fact{Predicate{t2, []Term{Integer(0), aaa, Integer(0)}}})
	w.AddFact(testOrigin, Fact{Predicate{t2, []Term{Integer(1), bbb, Integer(0)}}})
	w.AddFact(testOrigin, Fact{Predicate{t2, []Term{Integer(2), ccc, Integer(1)}}})

	res := mustQueryRule(t, w, Rule{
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

	res = mustQueryRule(t, w, Rule{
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

	w.AddFact(testOrigin, Fact{Predicate{route, []Term{Integer(0), app0, syms.Insert("example.com")}}})
	w.AddFact(testOrigin, Fact{Predicate{route, []Term{Integer(1), app1, syms.Insert("test.com")}}})
	w.AddFact(testOrigin, Fact{Predicate{route, []Term{Integer(2), app2, syms.Insert("test.fr")}}})
	w.AddFact(testOrigin, Fact{Predicate{route, []Term{Integer(3), app0, syms.Insert("www.example.com")}}})
	w.AddFact(testOrigin, Fact{Predicate{route, []Term{Integer(4), app1, syms.Insert("mx.example.com")}}})

	testSuffix := func(suffix string, syms *SymbolTable) *FactSet {
		return mustQueryRule(t, w, Rule{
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

	w.AddFact(testOrigin, Fact{Predicate{x, []Term{Date(t1.Unix()), abc}}})
	w.AddFact(testOrigin, Fact{Predicate{x, []Term{Date(t3.Unix()), def}}})

	res := mustQueryRule(t, w, Rule{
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

	res = mustQueryRule(t, w, Rule{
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

	w.AddFact(testOrigin, Fact{Predicate{key, []Term{usr1, Bytes(k1)}}})
	w.AddFact(testOrigin, Fact{Predicate{key, []Term{usr2, Bytes(k2)}}})
	w.AddFact(testOrigin, Fact{Predicate{key, []Term{usr3, Bytes(k3)}}})

	res := mustQueryRule(t, w, Rule{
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

	res = mustQueryRule(t, w, Rule{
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

	res = mustQueryRule(t, w, Rule{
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

	w.AddFact(testOrigin, Fact{Predicate{resource, []Term{ambient, file2}}})
	w.AddFact(testOrigin, Fact{Predicate{operation, []Term{ambient, write}}})
	w.AddFact(testOrigin, Fact{Predicate{right, []Term{authority, file1, read}}})
	w.AddFact(testOrigin, Fact{Predicate{right, []Term{authority, file2, read}}})
	w.AddFact(testOrigin, Fact{Predicate{right, []Term{authority, file1, write}}})

	check1 := syms.Insert("check1")
	res := mustQueryRule(t, w, Rule{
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
	res = mustQueryRule(t, w, r2, syms)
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
	require.Equal(t, "read", s.Str(0))
	require.Equal(t, "a", s.Str(1024))
	require.Equal(t, "a", s.Var(1024))
	for _, index := range []String{String(len(DEFAULT_SYMBOLS)), 1023, 1025, math.MaxInt64, math.MaxInt64 + 1, math.MaxUint64} {
		require.Contains(t, s.Str(index), "invalid symbol")
	}
	require.Contains(t, s.Var(math.MaxUint32), "invalid variable")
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

	w.AddFact(testOrigin, Fact{Predicate{keys, []Term{Set{Bytes{0x01}, Bytes{0x02}}}}})
	w.AddFact(testOrigin, Fact{Predicate{keys, []Term{Set{Bytes{0x02}, Bytes{0x01}}}}})
	w.AddFact(testOrigin, Fact{Predicate{keys, []Term{Set{Bytes{0x03}}}}})
	require.Len(t, w.Facts()[0].Facts, 2)

	w.AddRule(0, testTrusted, Rule{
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
	have := w.Query(testTrusted, Predicate{keys, []Term{Variable(0)}})
	*have = append(*have, *w.Query(testTrusted, Predicate{first, []Term{Variable(0)}})...)
	require.True(t, expected.Equal(have), "have: %v", SymbolDebugger{syms}.FactSet(have))
}

// Query used to compare terms with ==, which panics on slice-backed terms.
// check all: every match must satisfy the expressions, and there must be one.
func TestWorldQueryMatchAll(t *testing.T) {
	syms := &SymbolTable{}
	operation := syms.Insert("operation")
	allowed := syms.Insert("allowed_operations")
	a, b, invalid := syms.Insert("A"), syms.Insert("B"), syms.Insert("invalid")

	rule := Rule{
		Head: Predicate{syms.Insert("ok"), nil},
		Body: []Predicate{
			{operation, []Term{Variable(0)}},
			{allowed, []Term{Variable(1)}},
		},
		Expressions: []Expression{{
			Value{Variable(1)},
			Value{Variable(0)},
			BinaryOp{Contains{}},
		}},
	}

	world := func(ops ...Term) *World {
		w := NewWorld()
		w.AddFact(testOrigin, Fact{Predicate{allowed, []Term{Set{a, b}}}})
		for _, op := range ops {
			w.AddFact(testOrigin, Fact{Predicate{operation, []Term{op}}})
		}
		return w
	}

	for _, tc := range []struct {
		desc string
		ops  []Term
		want bool
	}{
		{"all allowed", []Term{a, b}, true},
		{"one not allowed", []Term{a, invalid}, false},
		{"no match", nil, false},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got, err := world(tc.ops...).QueryMatchAll(rule, testTrusted, syms)
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}

	// Without body predicates the expressions are evaluated once.
	constant := Rule{Head: Predicate{syms.Insert("ok"), nil}, Expressions: []Expression{{Value{Bool(false)}}}}
	got, err := NewWorld().QueryMatchAll(constant, testTrusted, syms)
	require.NoError(t, err)
	require.False(t, got)
}

// A check and a policy need one match: the facts after the first match are
// not read, so an expression that fails on one of them does not stop the
// authorization. `check all` stops at the first match that does not hold. A
// query and a rule read all the facts. A check and a policy read the facts
// in the order of biscuit-rust: by origin, then by their terms.
func TestWorldQueryStopsAtFirstMatch(t *testing.T) {
	syms := &SymbolTable{}
	value := syms.Insert("value")
	// value($k, $x), 10 / $x > 4: true for 1 and 2, false for 5, an error
	// for 0.
	rule := Rule{
		Head: Predicate{syms.Insert("ok"), []Term{Variable(0)}},
		Body: []Predicate{{value, []Term{Variable(1), Variable(0)}}},
		Expressions: []Expression{{
			Value{Integer(10)}, Value{Variable(0)}, BinaryOp{Div{}},
			Value{Integer(4)}, BinaryOp{GreaterThan{}},
		}},
	}
	// The values are read in the order given: their position is the first
	// term of the fact. They are added last first.
	world := func(values ...Integer) *World {
		w := NewWorld()
		for i := len(values) - 1; i >= 0; i-- {
			w.AddFact(testOrigin, Fact{Predicate{value, []Term{Integer(i), values[i]}}})
		}
		return w
	}

	matched, err := world(1, 0).QueryMatch(rule, testTrusted, syms)
	require.NoError(t, err)
	require.True(t, matched)
	_, err = world(0, 1).QueryMatch(rule, testTrusted, syms)
	require.ErrorIs(t, err, ErrExprDivByZero)
	matched, err = world(5).QueryMatch(rule, testTrusted, syms)
	require.NoError(t, err)
	require.False(t, matched)

	// The origin comes before the terms: a fact of the authority block is
	// read before a fact of the authorizer.
	origins := NewWorld()
	origins.AddFact(NewOrigin(AuthorizerBlockID), Fact{Predicate{value, []Term{Integer(0), Integer(0)}}})
	origins.AddFact(testOrigin, Fact{Predicate{value, []Term{Integer(1), Integer(1)}}})
	matched, err = origins.QueryMatch(rule, testTrusted, syms)
	require.NoError(t, err)
	require.True(t, matched)

	// The facts are sorted one time for the checks that read them. A fact
	// that is added after that is read in its place, and a copy of the
	// world has its own facts.
	added := world(1)
	matched, err = added.QueryMatch(rule, testTrusted, syms)
	require.NoError(t, err)
	require.True(t, matched)
	other := added.Clone()
	added.AddFact(testOrigin, Fact{Predicate{value, []Term{Integer(-1), Integer(0)}}})
	_, err = added.QueryMatch(rule, testTrusted, syms)
	require.ErrorIs(t, err, ErrExprDivByZero)
	matched, err = other.QueryMatch(rule, testTrusted, syms)
	require.NoError(t, err)
	require.True(t, matched)

	all, err := world(1, 5, 0).QueryMatchAll(rule, testTrusted, syms)
	require.NoError(t, err)
	require.False(t, all)
	_, err = world(1, 0, 5).QueryMatchAll(rule, testTrusted, syms)
	require.ErrorIs(t, err, ErrExprDivByZero)
	all, err = world(1, 2).QueryMatchAll(rule, testTrusted, syms)
	require.NoError(t, err)
	require.True(t, all)

	_, err = world(1, 0).QueryRule(rule, 0, testTrusted, syms)
	require.ErrorIs(t, err, ErrExprDivByZero)
	facts, err := world(1, 5, 2).QueryRule(rule, 0, testTrusted, syms)
	require.NoError(t, err)
	require.Len(t, *facts, 2)
}

// A query whose head has a variable that the body does not bind has no
// match, as in biscuit-rust: a binding that cannot make the head is dropped.
// `check all` does not use the head. Only a token that no builder made has
// such a query.
func TestWorldQueryMatchUnboundHead(t *testing.T) {
	syms := &SymbolTable{}
	value, query := syms.Insert("value"), syms.Insert("query")
	w := NewWorld()
	w.AddFact(testOrigin, Fact{Predicate{value, []Term{Integer(1)}}})
	body := []Predicate{{value, []Term{Variable(0)}}}
	bound := Rule{Head: Predicate{query, []Term{Variable(0)}}, Body: body}
	unbound := Rule{Head: Predicate{query, []Term{Variable(1)}}, Body: body}

	matched, err := w.QueryMatch(bound, testTrusted, syms)
	require.NoError(t, err)
	require.True(t, matched)
	matched, err = w.QueryMatch(unbound, testTrusted, syms)
	require.NoError(t, err)
	require.False(t, matched)
	all, err := w.QueryMatchAll(unbound, testTrusted, syms)
	require.NoError(t, err)
	require.True(t, all)

	// The expressions are evaluated all the same.
	unbound.Expressions = []Expression{{
		Value{Integer(1)}, Value{Integer(0)}, BinaryOp{Div{}}, Value{Integer(1)}, BinaryOp{Equal{}},
	}}
	_, err = w.QueryMatch(unbound, testTrusted, syms)
	require.ErrorIs(t, err, ErrExprDivByZero)
}

// A string that an expression makes gets a symbol for one binding only: the
// table of the world does not grow, and the string does not change the order
// of a set of strings that is read later.
func TestExpressionStringIsTemporary(t *testing.T) {
	syms := &SymbolTable{}
	x, y := syms.Insert("x"), syms.Insert("y")
	value := syms.Insert("value")
	// value($v), "x" + "y" !== $v, $v.type() !== "x"
	rule := Rule{
		Head: Predicate{syms.Insert("ok"), []Term{Variable(0)}},
		Body: []Predicate{{value, []Term{Variable(0)}}},
		Expressions: []Expression{
			{Value{x}, Value{y}, BinaryOp{Add{}}, Value{Variable(0)}, BinaryOp{NotEqual{}}},
			{Value{Variable(0)}, UnaryOp{TypeOf{}}, Value{x}, BinaryOp{NotEqual{}}},
		},
	}
	// The test reads the clock of the machine: it has a long time limit.
	w := NewWorld(WithMaxDuration(time.Minute))
	w.AddFact(testOrigin, Fact{Predicate{value, []Term{x}}})
	w.AddFact(testOrigin, Fact{Predicate{value, []Term{y}}})
	w.AddRule(0, testTrusted, rule)
	before := slices.Clone(*syms)

	require.NoError(t, w.Run(syms))
	matched, err := w.QueryMatch(rule, testTrusted, syms)
	require.NoError(t, err)
	require.True(t, matched)
	all, err := w.QueryMatchAll(rule, testTrusted, syms)
	require.NoError(t, err)
	require.True(t, all)
	facts, err := w.QueryRule(rule, 0, testTrusted, syms)
	require.NoError(t, err)
	require.Len(t, *facts, 2)

	require.Equal(t, before, *syms)
}

// An expression of a rule that does not evaluate to a boolean is an error,
// as in biscuit-rust, and not a match that fails.
func TestWorldExpressionNotBool(t *testing.T) {
	syms := &SymbolTable{}
	rule := Rule{
		Head:        Predicate{syms.Insert("ok"), nil},
		Expressions: []Expression{{Value{Integer(1)}, Value{Integer(1)}, BinaryOp{Add{}}}},
	}
	w := NewWorld()

	_, err := w.QueryMatch(rule, testTrusted, syms)
	require.ErrorIs(t, err, ErrNotBool)
	_, err = w.QueryMatchAll(rule, testTrusted, syms)
	require.ErrorIs(t, err, ErrNotBool)
	_, err = w.QueryRule(rule, 0, testTrusted, syms)
	require.ErrorIs(t, err, ErrNotBool)

	w.AddRule(0, testTrusted, rule)
	require.ErrorIs(t, w.Run(syms), ErrNotBool)

	// An expression after one that is false is not evaluated.
	rule.Expressions = append([]Expression{{Value{Bool(false)}}}, rule.Expressions...)
	matched, err := NewWorld().QueryMatch(rule, testTrusted, syms)
	require.NoError(t, err)
	require.False(t, matched)
}

func TestWorldQueryBytesAndSetTerms(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	key := syms.Insert("key")
	keys := syms.Insert("keys")

	w.AddFact(testOrigin, Fact{Predicate{key, []Term{Bytes{0x01}}}})
	w.AddFact(testOrigin, Fact{Predicate{key, []Term{Bytes{0x02}}}})
	w.AddFact(testOrigin, Fact{Predicate{keys, []Term{Set{Bytes{0x01}, Bytes{0x02}}}}})

	res := w.Query(testTrusted, Predicate{key, []Term{Bytes{0x01}}})
	require.True(t, (&FactSet{{Predicate{key, []Term{Bytes{0x01}}}}}).Equal(res))

	res = w.Query(testTrusted, Predicate{key, []Term{Bytes{0x03}}})
	require.Empty(t, *res)

	res = w.Query(testTrusted, Predicate{keys, []Term{Set{Bytes{0x02}, Bytes{0x01}}}})
	require.Len(t, *res, 1)

	res = w.Query(testTrusted, Predicate{key, []Term{Variable(0)}})
	require.Len(t, *res, 2)
}

// A fact has no variables. One that has a variable, which only a token that
// was not made by a builder can carry, matches no predicate: it does not
// stand for every value.
func TestFactWithVariableMatchesNothing(t *testing.T) {
	w := NewWorld()
	syms := &SymbolTable{}
	approved := syms.Insert("approved")
	file := syms.Insert("file1")

	w.AddFact(testOrigin, Fact{Predicate{approved, []Term{Variable(1), Variable(2)}}})

	for _, body := range []Predicate{
		{approved, []Term{file, Integer(42)}},
		{approved, []Term{Variable(3), Integer(42)}},
		{approved, []Term{Variable(3), Variable(4)}},
	} {
		res, err := w.QueryRule(Rule{Head: Predicate{Name: syms.Insert("query")}, Body: []Predicate{body}}, 0, testTrusted, syms)
		require.NoError(t, err)
		require.Empty(t, *res)
	}

	// A fact without variables still matches.
	w.AddFact(testOrigin, Fact{Predicate{approved, []Term{file, Integer(42)}}})
	res, err := w.QueryRule(Rule{Head: Predicate{Name: syms.Insert("query")}, Body: []Predicate{{approved, []Term{Variable(3), Integer(42)}}}}, 0, testTrusted, syms)
	require.NoError(t, err)
	require.Len(t, *res, 1)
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

		w.AddFact(testOrigin, Fact{Predicate{parent, []Term{a, b}}})
		w.AddFact(testOrigin, Fact{Predicate{parent, []Term{b, c}}})
		w.AddFact(testOrigin, Fact{Predicate{parent, []Term{c, d}}})

		r1 := Rule{
			Head: Predicate{grandparent, []Term{hashVar("grandparent"), hashVar("grandchild")}},
			Body: []Predicate{
				{parent, []Term{hashVar("grandparent"), hashVar("parent")}},
				{parent, []Term{hashVar("parent"), hashVar("grandchild")}},
			},
		}

		w.AddRule(0, testTrusted, r1)
		require.Equal(t, tc.expectedErr, w.Run(syms))
	}
}

// The limits on the iterations and on the facts apply to an iteration that
// generated facts, and the iterations come first, as in biscuit-rust.
func TestWorldRunLimitsAfterNewFacts(t *testing.T) {
	syms := &SymbolTable{}
	p, q := syms.Insert("p"), syms.Insert("q")
	rule := Rule{Head: Predicate{q, []Term{Variable(0)}}, Body: []Predicate{{p, []Term{Variable(0)}}}}
	newWorld := func(opts ...WorldOption) *World {
		w := NewWorld(opts...)
		w.AddFact(testOrigin, Fact{Predicate{p, []Term{Integer(1)}}})
		w.AddFact(testOrigin, Fact{Predicate{p, []Term{Integer(2)}}})
		return w
	}

	// Nothing to generate: the world is complete.
	require.NoError(t, newWorld(WithMaxFacts(1), WithMaxIterations(0)).Run(syms))

	w := newWorld(WithMaxFacts(4))
	w.AddRule(0, testTrusted, rule)
	require.ErrorIs(t, w.Run(syms), ErrWorldRunLimitMaxFacts)

	w = newWorld(WithMaxFacts(4), WithMaxIterations(1))
	w.AddRule(0, testTrusted, rule)
	require.ErrorIs(t, w.Run(syms), ErrWorldRunLimitMaxIterations)

	w = newWorld(WithMaxFacts(5), WithMaxIterations(2))
	w.AddRule(0, testTrusted, rule)
	require.NoError(t, w.Run(syms))
}

func TestWorldRunTimeoutWithoutRules(t *testing.T) {
	syms := &SymbolTable{}
	p := syms.Insert("p")

	w := NewWorld(WithMaxDuration(0))
	w.AddFact(testOrigin, Fact{Predicate{p, []Term{Integer(1)}}})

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
	facts := []factWithOrigin{
		{testOrigin, Fact{Predicate{q, []Term{Integer(1)}}}},
		{testOrigin, Fact{Predicate{q, []Term{Integer(2)}}}},
	}

	for range 100 {
		err := r.apply(0, facts, syms, nil, nil, func(Origin, Fact) {})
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
		w.AddFact(testOrigin, Fact{Predicate{edge, []Term{Integer(i), Integer(i + 1)}}})
	}
	w.AddRule(0, testTrusted, Rule{
		Head: Predicate{path, []Term{Variable(0), Variable(1)}},
		Body: []Predicate{{edge, []Term{Variable(0), Variable(1)}}},
	})
	w.AddRule(0, testTrusted, Rule{
		Head: Predicate{path, []Term{Variable(0), Variable(2)}},
		Body: []Predicate{
			{path, []Term{Variable(0), Variable(1)}},
			{edge, []Term{Variable(1), Variable(2)}},
		},
	})

	require.ErrorIs(t, w.Run(syms), ErrWorldRunLimitTimeout)
	// Exposes a race condition under -race if Run left a goroutine still writing facts.
	_ = len(w.Facts())
}

// The rules, the checks and the policies of an authorization share one time
// limit, as in biscuit-rust: QueryMatch and QueryMatchAll have the time
// that is left of the last Run. Without it a check with a join, which a
// block of a token can have, has no limit.
func TestWorldQueryMatchTimeLimit(t *testing.T) {
	syms := &SymbolTable{}
	// a($x), b($x), c($x) has no match: the join reads each combination of
	// the facts.
	const n = 20
	join := Rule{Head: Predicate{syms.Insert("q"), nil}}
	w := NewWorld()
	for i, name := range []String{syms.Insert("a"), syms.Insert("b"), syms.Insert("c")} {
		join.Body = append(join.Body, Predicate{name, []Term{Variable(0)}})
		for j := range n {
			w.AddFact(testOrigin, Fact{Predicate{name, []Term{Integer(i*n + j)}}})
		}
	}
	start := time.Unix(0, 0)
	polls := 0
	// expireAfter makes the clock go past the time limit after n readings.
	expireAfter := func(n int) {
		polls = 0
		w.clock = func() time.Time {
			if polls++; polls > n {
				return start.Add(time.Hour)
			}
			return start
		}
	}

	// A world that was not run has no time limit.
	expireAfter(0)
	matched, err := w.QueryMatch(join, testTrusted, syms)
	require.NoError(t, err)
	require.False(t, matched)

	// The time limit starts with Run. The join reads the clock as it does
	// work.
	w.clock = func() time.Time { return start }
	require.NoError(t, w.Run(syms))
	expireAfter(2)
	_, err = w.QueryMatch(join, testTrusted, syms)
	require.ErrorIs(t, err, ErrWorldRunLimitTimeout)
	require.Equal(t, 3, polls)
	expireAfter(2)
	_, err = w.QueryMatchAll(join, testTrusted, syms)
	require.ErrorIs(t, err, ErrWorldRunLimitTimeout)
	require.Equal(t, 3, polls)

	// A query that does little work does not read the clock: a moment in
	// which the process does not run must not fail a small authorization.
	expireAfter(0)
	small := Rule{Head: join.Head, Body: []Predicate{{join.Body[0].Name, []Term{Integer(0)}}}}
	matched, err = w.QueryMatch(small, testTrusted, syms)
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, 0, polls)
	_, err = w.QueryMatch(join, testTrusted, syms)
	require.ErrorIs(t, err, ErrWorldRunLimitTimeout)
	require.Equal(t, 1, polls)

	// With time left, the query reads all the combinations.
	w.clock = func() time.Time { return start }
	matched, err = w.QueryMatch(join, testTrusted, syms)
	require.NoError(t, err)
	require.False(t, matched)
}

// One expression has the time limit of the run also: a closure reads the
// clock as it does work. Without it, closures in closures have no limit:
// three levels of .all() on 200 elements apply a closure 8 000 000 times,
// and a block of a token can have such a check.
func TestWorldClosureTimeLimit(t *testing.T) {
	syms := &SymbolTable{}
	const n = 40
	list := make(Array, n)
	for i := range list {
		list[i] = Integer(i)
	}
	all := BinaryOp{BinaryOpFunc: All{}}
	isTrue := Expression{Value{Bool(true)}}
	// [0, .., n-1].all($x -> [0, .., n-1].all($y -> true))
	nested := Expression{
		Value{list},
		Closure{Params: []Variable{1}, Body: Expression{Value{list}, Closure{Params: []Variable{2}, Body: isTrue}, all}},
		all,
	}
	f := syms.Insert("f")
	fact := Predicate{f, []Term{Integer(1)}}
	query := func(e Expression) Rule {
		return Rule{Head: Predicate{syms.Insert("q"), nil}, Body: []Predicate{fact}, Expressions: []Expression{e}}
	}
	w := NewWorld()
	w.AddFact(testOrigin, Fact{fact})
	start := time.Unix(0, 0)
	polls := 0
	// expireAfter makes the clock go past the time limit after n readings.
	expireAfter := func(w *World, n int) {
		polls = 0
		w.clock = func() time.Time {
			if polls++; polls > n {
				return start.Add(time.Hour)
			}
			return start
		}
	}

	// A world that was not run has no time limit.
	expireAfter(w, 0)
	matched, err := w.QueryMatch(query(nested), testTrusted, syms)
	require.NoError(t, err)
	require.True(t, matched)

	// The time limit starts with Run. The closures read the clock as they
	// do work. The error is that of a join: it is not wrapped as an error of
	// the expression.
	w.clock = func() time.Time { return start }
	require.NoError(t, w.Run(syms))
	expireAfter(w, 2)
	_, err = w.QueryMatch(query(nested), testTrusted, syms)
	require.Equal(t, ErrWorldRunLimitTimeout, err)
	require.Equal(t, 3, polls)
	expireAfter(w, 2)
	_, err = w.QueryMatchAll(query(nested), testTrusted, syms)
	require.ErrorIs(t, err, ErrWorldRunLimitTimeout)
	require.Equal(t, 3, polls)

	// .try_or() does not replace the time limit with its other value, and
	// && and || have the limit for their right side.
	for name, e := range map[string]Expression{
		"try_or": {Closure{Body: nested}, Value{Bool(true)}, BinaryOp{BinaryOpFunc: TryOr{}}},
		"and":    {Value{Bool(true)}, Closure{Body: nested}, BinaryOp{BinaryOpFunc: LazyAnd{}}},
		"or":     {Value{Bool(false)}, Closure{Body: nested}, BinaryOp{BinaryOpFunc: LazyOr{}}},
	} {
		expireAfter(w, 2)
		_, err = w.QueryMatch(query(e), testTrusted, syms)
		require.ErrorIs(t, err, ErrWorldRunLimitTimeout, name)
	}

	// An expression that does little work does not read the clock.
	expireAfter(w, 0)
	small := Expression{Value{Array{Integer(1)}}, Closure{Params: []Variable{1}, Body: isTrue}, all}
	matched, err = w.QueryMatch(query(small), testTrusted, syms)
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, 0, polls)

	// With time left, the closure is applied to all the elements.
	w.clock = func() time.Time { return start }
	matched, err = w.QueryMatch(query(nested), testTrusted, syms)
	require.NoError(t, err)
	require.True(t, matched)

	// The expression of a rule has the limit in Run. Run reads the clock
	// 3 times for this world when the closures do not read it.
	run := NewWorld()
	run.AddFact(testOrigin, Fact{fact})
	rule := query(nested)
	rule.Head = Predicate{syms.Insert("g"), []Term{Integer(1)}}
	run.AddRule(0, testTrusted, rule)
	expireAfter(run, 10)
	require.ErrorIs(t, run.Run(syms), ErrWorldRunLimitTimeout)
	require.Equal(t, 11, polls)
	run.clock = func() time.Time { return start }
	require.NoError(t, run.Run(syms))
}

// A timeout must leave the world exactly as some completed iteration left it,
// never with part of the facts the interrupted iteration derived. The clock
// is faked to expire at every poll in turn, so every point where Run can
// observe the deadline is exercised.
func TestWorldRunTimeoutLeavesCompleteIteration(t *testing.T) {
	syms := &SymbolTable{}
	q := syms.Insert("q")
	p := syms.Insert("p")
	r := syms.Insert("r")

	// Each rule belongs to a block of its own, so the n facts it derives land
	// in an origin that the merge has to create. Merging them takes n²/2
	// ticks, several times budgetCheckEvery, so the clock is polled while the
	// new origin holds only part of its facts.
	const n = 100
	rules := []scopedRule{
		{
			blockID: 1,
			trusted: NewTrustedOrigins(0, 1),
			rule: Rule{
				Head: Predicate{p, []Term{Variable(0)}},
				Body: []Predicate{{q, []Term{Variable(0)}}},
			},
		},
		{
			blockID: 2,
			trusted: NewTrustedOrigins(0, 1, 2),
			rule: Rule{
				Head: Predicate{r, []Term{Variable(0)}},
				Body: []Predicate{
					{p, []Term{Variable(0)}},
					{q, []Term{Integer(0)}},
				},
			},
		},
	}
	newWorld := func(opts ...WorldOption) *World {
		w := NewWorld(append([]WorldOption{WithMaxFacts(1 << 20), WithMaxIterations(1 << 20)}, opts...)...)
		for i := range n {
			w.AddFact(testOrigin, Fact{Predicate{q, []Term{Integer(i)}}})
		}
		for _, sr := range rules {
			w.AddRule(sr.blockID, sr.trusted, sr.rule)
		}
		return w
	}
	sameFacts := func(a, b []OriginFacts) bool {
		return slices.EqualFunc(a, b, func(x, y OriginFacts) bool {
			return x.Origin.Equal(y.Origin) && x.Facts.Equal(&y.Facts)
		})
	}

	// the facts after each completed iteration
	iterations := [][]OriginFacts{newWorld().Facts()}
	for k := 1; ; k++ {
		w := newWorld(WithMaxIterations(k), WithMaxDuration(time.Minute))
		err := w.Run(syms)
		iterations = append(iterations, w.Facts())
		if err == nil {
			break
		}
		require.ErrorIs(t, err, ErrWorldRunLimitMaxIterations)
	}
	require.Len(t, iterations[len(iterations)-1], 1+len(rules), "each rule should derive facts under an origin of its own")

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
		complete := slices.ContainsFunc(iterations, func(it []OriginFacts) bool { return sameFacts(it, got) })
		require.True(t, complete, "expired on poll %d: %d facts match no completed iteration", polls, w.factCount())
	}
}

func TestWorldRunTimeoutWithinRule(t *testing.T) {
	syms := &SymbolTable{}
	p := syms.Insert("p")
	q := syms.Insert("q")
	none := syms.Insert("none")

	w := NewWorld(WithMaxDuration(10 * time.Millisecond))
	for i := range 200 {
		w.AddFact(testOrigin, Fact{Predicate{q, []Term{Integer(i)}}})
	}
	// The last predicate never matches, so combine walks ~200^4 tuples in one apply.
	w.AddRule(0, testTrusted, Rule{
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

func TestWorldQueryRuleTimeout(t *testing.T) {
	syms := &SymbolTable{}
	p := syms.Insert("p")
	q := syms.Insert("q")
	none := syms.Insert("none")

	w := NewWorld(WithMaxDuration(10 * time.Millisecond))
	for i := range 200 {
		w.AddFact(testOrigin, Fact{Predicate{q, []Term{Integer(i)}}})
	}
	if err := w.Run(syms); err != nil {
		t.Fatalf("Run: %v", err)
	}

	rule := Rule{
		Head: Predicate{p, []Term{Variable(0)}},
		Body: []Predicate{
			{q, []Term{Variable(0)}},
			{q, []Term{Variable(1)}},
			{q, []Term{Variable(2)}},
			{none, []Term{Variable(3)}},
		},
	}

	start := time.Now()
	_, err := w.QueryRule(rule, AuthorizerBlockID, testTrusted, syms)
	if !errors.Is(err, ErrWorldRunLimitTimeout) {
		t.Fatalf("QueryRule: got %v, want %v", err, ErrWorldRunLimitTimeout)
	}
	if time.Since(start) >= time.Second {
		t.Fatalf("QueryRule took too long: %v", time.Since(start))
	}
}

func TestWorldQueryFactWithVariableMatchesNothing(t *testing.T) {
	syms := &SymbolTable{}
	p := syms.Insert("p")
	x := Variable(syms.Insert("x"))

	w := NewWorld()
	w.AddFact(testOrigin, Fact{Predicate{p, []Term{x}}})
	w.AddFact(testOrigin, Fact{Predicate{p, []Term{Integer(1)}}})

	got := w.Query(testTrusted, Predicate{p, []Term{x}})
	if len(*got) != 1 || !(*got)[0].Equal(Predicate{p, []Term{Integer(1)}}) {
		t.Fatalf("World.Query matched variable fact: got %v", *got)
	}
}
