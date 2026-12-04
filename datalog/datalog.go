// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

type TermType byte

const (
	TermTypeVariable TermType = iota
	TermTypeInteger
	TermTypeString
	TermTypeDate
	TermTypeBytes
	TermTypeBool
	TermTypeSet
	// TermTypeNull, TermTypeArray and TermTypeMap are datalog v3.3.
	TermTypeNull
	TermTypeArray
	TermTypeMap
)

// Term is a value in a predicate. Implementations are value types and
// Equal compares by value, using a type assertion on the concrete type.
// Do not store a pointer to a term (such as *Bytes) in a Term: the
// pointer would still satisfy the interface, but Equal would not match it.
type Term interface {
	Type() TermType
	Equal(Term) bool
	String() string
}

// Keep the value types implementing Term; a pointer receiver on any of them would break Equal.
var (
	_ Term = Variable(0)
	_ Term = Integer(0)
	_ Term = String(0)
	_ Term = Date(0)
	_ Term = Bytes(nil)
	_ Term = Bool(false)
	_ Term = Set(nil)
	_ Term = Null{}
	_ Term = Array(nil)
	_ Term = Map(nil)
)

// Set is a set of terms. NewSet makes it in the form that biscuit-rust
// keeps: the elements in order, each one once. A Set that is made in another
// way can have its elements in any order: Equal, the print and the closures
// of .any() and .all() do not depend on it. An element that is in it twice
// is counted twice.
type Set []Term

func (Set) Type() TermType { return TermTypeSet }

// Bytes is a slice and cannot be a map key, so look up elements with Equal.
func (s Set) contains(t Term) bool {
	for _, e := range s {
		if e.Equal(t) {
			return true
		}
	}
	return false
}

func (s Set) Equal(t Term) bool {
	c, ok := t.(Set)
	if !ok || len(c) != len(s) {
		return false
	}

	// Both directions: a duplicate on one side could otherwise hide a missing element.
	for _, e := range s {
		if !c.contains(e) {
			return false
		}
	}
	for _, e := range c {
		if !s.contains(e) {
			return false
		}
	}
	return true
}
func (s Set) String() string {
	if len(s) == 0 {
		return "{,}"
	}
	eltStr := make([]string, 0, len(s))
	for _, e := range sortedSet(s) {
		eltStr = append(eltStr, e.String())
	}
	return fmt.Sprintf("{%s}", strings.Join(eltStr, ", "))
}
func (s Set) Intersect(t Set) Set {
	result := Set{}

	for _, e := range s {
		if t.contains(e) {
			result = append(result, e)
		}
	}
	return result
}
func (s Set) Union(t Set) Set {
	result := Set{}
	result = append(result, s...)

	for _, e := range t {
		if !s.contains(e) {
			result = append(result, e)
		}
	}

	return result
}

type Variable uint32

func (Variable) Type() TermType      { return TermTypeVariable }
func (v Variable) Equal(t Term) bool { c, ok := t.(Variable); return ok && v == c }
func (v Variable) String() string {
	return fmt.Sprintf("$%d", v)
}

type Integer int64

func (Integer) Type() TermType      { return TermTypeInteger }
func (i Integer) Equal(t Term) bool { c, ok := t.(Integer); return ok && i == c }
func (i Integer) String() string {
	return fmt.Sprintf("%d", i)
}

type String uint64

func (String) Type() TermType      { return TermTypeString }
func (s String) Equal(t Term) bool { c, ok := t.(String); return ok && s == c }
func (s String) String() string {
	return fmt.Sprintf("#%d", s)
}

type Date uint64

func (Date) Type() TermType      { return TermTypeDate }
func (d Date) Equal(t Term) bool { c, ok := t.(Date); return ok && d == c }
func (d Date) String() string {
	return time.Unix(int64(d), 0).UTC().Format(time.RFC3339)
}

type Bytes []byte

func (Bytes) Type() TermType      { return TermTypeBytes }
func (b Bytes) Equal(t Term) bool { c, ok := t.(Bytes); return ok && bytes.Equal(b, c) }
func (b Bytes) String() string {
	return fmt.Sprintf("hex:%s", hex.EncodeToString(b))
}

type Bool bool

func (Bool) Type() TermType      { return TermTypeBool }
func (b Bool) Equal(t Term) bool { c, ok := t.(Bool); return ok && b == c }
func (b Bool) String() string {
	return fmt.Sprintf("%t", b)
}

// Null is the absence of a value (datalog v3.3). It equals only itself;
// `==` with another type is false, `===` is a type error.
type Null struct{}

func (Null) Type() TermType    { return TermTypeNull }
func (Null) Equal(t Term) bool { _, ok := t.(Null); return ok }
func (Null) String() string    { return "null" }

type Predicate struct {
	Name  String
	Terms []Term
}

func (p Predicate) Equal(p2 Predicate) bool {
	if p.Name != p2.Name || len(p.Terms) != len(p2.Terms) {
		return false
	}
	for i, id := range p.Terms {
		if !id.Equal(p2.Terms[i]) {
			return false
		}
	}

	return true
}

// Match reports whether the predicate of a fact matches p2, the predicate of
// a rule body: a variable of p2 matches every term, the other terms must be
// equal. A fact does not contain variables; one that does matches nothing,
// as in biscuit-rust, so that it cannot stand for every value.
func (p Predicate) Match(p2 Predicate) bool {
	if p.Name != p2.Name || len(p.Terms) != len(p2.Terms) {
		return false
	}
	for i, id := range p.Terms {
		if _, ok := id.(Variable); ok {
			return false
		}
		if _, ok := p2.Terms[i].(Variable); ok {
			continue
		}
		if !id.Equal(p2.Terms[i]) {
			return false
		}
	}
	return true
}

func (p Predicate) Clone() Predicate {
	res := Predicate{Name: p.Name, Terms: make([]Term, len(p.Terms))}
	copy(res.Terms, p.Terms)
	return res
}

type Fact struct {
	Predicate
}

type Rule struct {
	Head        Predicate
	Body        []Predicate
	Expressions []Expression
	// Scopes is the `trusting` clause; empty means the scopes of the block.
	Scopes []Scope
}

type InvalidRuleError struct {
	Rule            Rule
	MissingVariable Variable
}

func (e InvalidRuleError) Error() string {
	return fmt.Sprintf("datalog: variable %d in head is missing from body and/or constraints", e.MissingVariable)
}

// Validate returns an InvalidRuleError if the head of the rule has a variable
// that no predicate of the body binds: such a rule cannot generate a fact.
func (r Rule) Validate() error {
	bound := r.variables()
	for _, term := range r.Head.Terms {
		if v, ok := term.(Variable); ok {
			if _, ok := bound[v]; !ok {
				return InvalidRuleError{r, v}
			}
		}
	}
	return nil
}

// variables lists the variables of the body, unbound.
func (r Rule) variables() MatchedVariables {
	variables := make(MatchedVariables)
	for _, predicate := range r.Body {
		for _, term := range predicate.Terms {
			if v, ok := term.(Variable); ok {
				variables[v] = nil
			}
		}
	}
	return variables
}

// apply derives the facts of the rule from the visible facts and calls emit
// for each, with its origin: the origins of the matched facts plus blockID,
// the block the rule belongs to. It returns ErrWorldRunLimitTimeout once the
// budget's deadline passes. A nil budget disables the limit.
func (r Rule) apply(blockID BlockID, facts []factWithOrigin, syms *SymbolTable, externs ExternFuncs, budget *runBudget, emit func(Origin, Fact)) error {
	return combine(r.variables(), r.Body, facts, budget, func(res match) (bool, error) {
		ok, err := holds(r.Expressions, res.vars, syms, externs, budget)
		if err != nil || !ok {
			return true, err
		}

		predicate := r.Head.Clone()
		for i, term := range predicate.Terms {
			k, ok := term.(Variable)
			if !ok {
				continue
			}
			v, ok := res.vars[k]
			if !ok {
				return false, InvalidRuleError{r, k}
			}

			predicate.Terms[i] = *v
		}
		// emit does not scan for duplicates, Run pays for that when it merges;
		// building the fact and its origin is charged like a binding
		if err := budget.tick(tupleCost); err != nil {
			return false, err
		}
		emit(res.origin.With(blockID), Fact{predicate})
		return true, nil
	})
}

// CheckKind selects how the queries of a Check are evaluated.
type CheckKind byte

const (
	// CheckKindOne passes when one query has at least one match.
	CheckKindOne CheckKind = iota
	// CheckKindAll passes when one query has at least one match and every
	// match of that query satisfies its expressions.
	CheckKindAll
	// CheckKindReject (`reject if`) passes when no query has a match.
	CheckKindReject
)

type Check struct {
	Queries []Rule
	Kind    CheckKind
}

type FactSet []Fact

func (s *FactSet) Insert(f Fact) bool {
	for _, v := range *s {
		if v.Equal(f.Predicate) {
			return false
		}
	}
	*s = append(*s, f)
	return true
}

func (s *FactSet) InsertAll(facts []Fact) {
	for _, f := range facts {
		s.Insert(f)
	}
}

func (s *FactSet) Equal(x *FactSet) bool {
	if len(*s) != len(*x) {
		return false
	}
	for _, f1 := range *x {
		found := false
		for _, f2 := range *s {
			if f1.Equal(f2.Predicate) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

type runLimits struct {
	maxFacts      int
	maxIterations int
	maxDuration   time.Duration
}

var defaultRunLimits = runLimits{
	maxFacts:      1000,
	maxIterations: 100,
	maxDuration:   2 * time.Millisecond,
}

// runBudget: loops on the Run path report work through tick; the clock is
// read once per budgetCheckEvery units.
type runBudget struct {
	now      func() time.Time
	deadline time.Time
	left     int
}

const (
	// in units of one Match or Equal call; a clock read costs about 10 units
	budgetCheckEvery = 1024
	// a full binding (map clone + expressions) costs about this many units
	tupleCost = 32
)

// tick is a no-op on a nil budget, so a query without a time limit pays only the nil check.
func (b *runBudget) tick(work int) error {
	if b == nil {
		return nil
	}
	if b.left -= work; b.left > 0 {
		return nil
	}
	b.left = budgetCheckEvery
	if b.now().After(b.deadline) {
		return ErrWorldRunLimitTimeout
	}
	return nil
}

var (
	ErrWorldRunLimitMaxFacts      = errors.New("datalog: world runtime limit: too many facts")
	ErrWorldRunLimitMaxIterations = errors.New("datalog: world runtime limit: too many iterations")
	ErrWorldRunLimitTimeout       = errors.New("datalog: world runtime limit: timeout")
)

type WorldOption func(w *World)

// WithExternFuncs registers the functions that extern::name calls resolve
// to, in addition to the ones the world has. A function replaces an earlier
// one that has its name.
func WithExternFuncs(externs ExternFuncs) WorldOption {
	return func(w *World) {
		merged := make(ExternFuncs, len(w.externs)+len(externs))
		maps.Copy(merged, w.externs)
		maps.Copy(merged, externs)
		w.externs = merged
	}
}

func WithMaxFacts(maxFacts int) WorldOption {
	return func(w *World) {
		w.runLimits.maxFacts = maxFacts
	}
}

func WithMaxIterations(maxIterations int) WorldOption {
	return func(w *World) {
		w.runLimits.maxIterations = maxIterations
	}
}

// WithMaxDuration sets the time limit of Run. QueryRule, QueryMatch and
// QueryMatchAll have the time that is left of the last Run: the rules,
// queries, checks and policies share one time limit, as in biscuit-rust.
// The limit stops a join, and the closures of an expression.
func WithMaxDuration(maxDuration time.Duration) WorldOption {
	return func(w *World) {
		w.runLimits.maxDuration = maxDuration
	}
}

type factWithOrigin struct {
	origin Origin
	fact   Fact
}

// originFacts is the set of facts sharing one origin.
type originFacts struct {
	origin Origin
	facts  FactSet
}

type scopedRule struct {
	blockID BlockID
	trusted TrustedOrigins
	rule    Rule
}

// World holds the facts and rules of an authorization, each fact with the
// origin it derives from and each rule with the origins it trusts.
type World struct {
	// facts is kept sorted by origin so that iteration is deterministic.
	facts []originFacts
	// ordered is a copy of facts with the facts of each origin in the order
	// of candidates. It is nil until a check or a policy reads the facts,
	// and after a fact is added.
	ordered atomic.Pointer[[]originFacts]
	rules   []scopedRule

	runLimits runLimits
	// deadline is the time limit of the last Run, which QueryMatch and
	// QueryMatchAll share. timed is false until the world is run.
	deadline time.Time
	timed    bool
	externs  ExternFuncs
	// clock is read by the run limits; nil means time.Now and tests inject a fake one
	clock func() time.Time
}

func NewWorld(opts ...WorldOption) *World {
	w := &World{
		runLimits: defaultRunLimits,
	}

	for _, opt := range opts {
		opt(w)
	}

	return w
}

// AddFact adds a fact stated by the blocks of origin. Returns false when the
// world already had it under that origin.
func (w *World) AddFact(origin Origin, f Fact) bool {
	return w.factsOf(origin).Insert(f)
}

// factsOf returns the facts of origin, adding the origin when the world has
// none. The pointer is valid until the next origin is added. The caller
// adds a fact: the sorted copy of the facts is dropped.
func (w *World) factsOf(origin Origin) *FactSet {
	w.ordered.Store(nil)
	i, found := slices.BinarySearchFunc(w.facts, origin, func(of originFacts, o Origin) int {
		return of.origin.Compare(o)
	})
	if !found {
		w.facts = slices.Insert(w.facts, i, originFacts{origin: origin.With()})
	}
	return &w.facts[i].facts
}

// Facts returns the facts of the world grouped by origin, in origin order.
func (w *World) Facts() []OriginFacts {
	res := make([]OriginFacts, 0, len(w.facts))
	for _, of := range w.facts {
		if len(of.facts) == 0 {
			continue
		}
		facts := make(FactSet, len(of.facts))
		copy(facts, of.facts)
		res = append(res, OriginFacts{Origin: of.origin.With(), Facts: facts})
	}
	return res
}

// OriginFacts is a group of facts sharing an origin.
type OriginFacts struct {
	Origin Origin
	Facts  FactSet
}

func (w *World) factCount() int {
	n := 0
	for _, of := range w.facts {
		n += len(of.facts)
	}
	return n
}

// visibleFacts flattens the facts whose origin is trusted.
func (w *World) visibleFacts(trusted TrustedOrigins) []factWithOrigin {
	return flattenTrusted(w.facts, trusted)
}

func flattenTrusted(groups []originFacts, trusted TrustedOrigins) []factWithOrigin {
	var res []factWithOrigin
	for _, of := range groups {
		if !trusted.Contains(of.origin) {
			continue
		}
		for _, f := range of.facts {
			res = append(res, factWithOrigin{origin: of.origin, fact: f})
		}
	}
	return res
}

// candidates returns the visible facts in the order in which biscuit-rust
// reads the facts that can match a predicate: by origin, then by their
// terms. The specification does not give an order. A check or a policy
// stops at its first match, so the order decides if a later fact that makes
// an expression fail is read: with the order of biscuit-rust, the two
// implementations give the same result.
//
// The facts are sorted one time, when a check or a policy first reads them,
// and again only after a fact is added: the checks and the policies of an
// authorization read the same sorted facts.
func (w *World) candidates(trusted TrustedOrigins) []factWithOrigin {
	ordered := w.ordered.Load()
	if ordered == nil {
		groups := make([]originFacts, len(w.facts))
		for i, of := range w.facts {
			facts := slices.Clone(of.facts)
			slices.SortStableFunc(facts, func(a, b Fact) int {
				if c := cmp.Compare(a.Name, b.Name); c != 0 {
					return c
				}
				return slices.CompareFunc(a.Terms, b.Terms, compareTerms)
			})
			groups[i] = originFacts{origin: of.origin, facts: facts}
		}
		ordered = &groups
		w.ordered.Store(ordered)
	}
	return flattenTrusted(*ordered, trusted)
}

// AddRule adds a rule from block blockID, reading the facts of the trusted
// origins.
func (w *World) AddRule(blockID BlockID, trusted TrustedOrigins, r Rule) {
	w.rules = append(w.rules, scopedRule{blockID: blockID, trusted: trusted.With(), rule: r})
}

func (w *World) ResetRules() {
	w.rules = nil
}

// BlockRule is a rule with the block it belongs to.
type BlockRule struct {
	BlockID BlockID
	Rule    Rule
}

// Rules returns the rules of the world with their block, in insertion order.
func (w *World) Rules() []BlockRule {
	res := make([]BlockRule, len(w.rules))
	for i, sr := range w.rules {
		res[i] = BlockRule{BlockID: sr.blockID, Rule: sr.rule}
	}
	return res
}

func (w *World) now() time.Time {
	if w.clock == nil {
		return time.Now()
	}
	return w.clock()
}

// Run applies the rules until no new fact appears or a limit is reached.
//
// The limits on the iterations and on the facts apply to an iteration that
// generated facts, as in biscuit-rust: a world that is already complete is
// not an error, however many facts it has.
//
// The time limit starts here. QueryRule, QueryMatch and QueryMatchAll, which
// the authorizer calls after Run, have the time that is left of it.
func (w *World) Run(syms *SymbolTable) error {
	deadline := w.now().Add(w.runLimits.maxDuration)
	w.deadline, w.timed = deadline, true
	budget := &runBudget{now: w.now, deadline: deadline, left: budgetCheckEvery}
	for i := 1; ; i++ {
		// Checked here as well so the limit applies to a world without rules.
		if w.now().After(deadline) {
			return ErrWorldRunLimitTimeout
		}
		var newFacts []factWithOrigin
		for _, sr := range w.rules {
			if w.now().After(deadline) {
				return ErrWorldRunLimitTimeout
			}
			visible := w.visibleFacts(sr.trusted)
			err := sr.rule.apply(sr.blockID, visible, syms, w.externs, budget, func(origin Origin, f Fact) {
				newFacts = append(newFacts, factWithOrigin{origin, f})
			})
			if err != nil {
				return err
			}
		}

		// The merge only appends to the facts of an origin or adds an origin,
		// so the slice headers saved here still describe the previous
		// iteration: restoring them on a timeout rolls the merge back, and the
		// world never holds part of an iteration.
		prevFacts := slices.Clone(w.facts)
		prevCount := w.factCount()
		for _, nf := range newFacts {
			facts := w.factsOf(nf.origin)
			// Insert scans the facts of the origin
			if err := budget.tick(len(*facts) + 1); err != nil {
				w.facts = prevFacts
				w.ordered.Store(nil)
				return err
			}
			facts.Insert(nf.fact)
		}

		// last iteration did not generate any new facts, so we can stop here
		newCount := w.factCount()
		if newCount == prevCount {
			return nil
		}
		if i >= w.runLimits.maxIterations {
			return ErrWorldRunLimitMaxIterations
		}
		if newCount >= w.runLimits.maxFacts {
			return ErrWorldRunLimitMaxFacts
		}
	}
}

// Query returns the facts of the trusted origins matching the predicate,
// where a variable in pred matches any non-variable term.
func (w *World) Query(trusted TrustedOrigins, pred Predicate) *FactSet {
	res := &FactSet{}
	for _, fo := range w.visibleFacts(trusted) {
		if fo.fact.Match(pred) {
			res.Insert(fo.fact)
		}
	}
	return res
}

// QueryRule returns the facts the rule, from block blockID, derives from the
// facts of the trusted origins. An error from an expression (overflow,
// division by zero, type mismatch) is returned rather than treated as a
// non-match. After a Run, QueryRule has the time left of the run limit and
// returns ErrWorldRunLimitTimeout if a join or closure exceeds it; a world
// that was not run has no time limit.
func (w *World) QueryRule(rule Rule, blockID BlockID, trusted TrustedOrigins, syms *SymbolTable) (*FactSet, error) {
	newFacts := &FactSet{}
	err := rule.apply(blockID, w.visibleFacts(trusted), syms, w.externs, w.queryBudget(), func(_ Origin, f Fact) {
		newFacts.Insert(f)
	})
	if err != nil {
		return nil, err
	}
	return newFacts, nil
}

// QueryMatch reports whether the rule has a match in the facts of the
// trusted origins: its body matches and its expressions hold. It stops at
// the first match, as the specification asks for the queries of a check or
// a policy: the facts after it are not read, so an expression that would
// fail on one of them does not. The facts are read in the order of
// biscuit-rust: by origin, then by their terms.
//
// A rule whose head has a variable that the body does not bind has no
// match, as in biscuit-rust, where a binding that cannot make the head is
// dropped. Its expressions are evaluated all the same. Only a token that is
// not made by a builder has a query with such a head.
//
// After a Run, the query has the time that is left of the time limit of
// that Run: it returns ErrWorldRunLimitTimeout when its join or a closure
// of its expressions is still at work after it. A world that was not run
// has no time limit.
func (w *World) QueryMatch(rule Rule, trusted TrustedOrigins, syms *SymbolTable) (bool, error) {
	headBound := rule.Validate() == nil
	found := false
	budget := w.queryBudget()
	err := combine(rule.variables(), rule.Body, w.candidates(trusted), budget, func(res match) (bool, error) {
		ok, err := holds(rule.Expressions, res.vars, syms, w.externs, budget)
		if err != nil {
			return false, err
		}
		found = ok && headBound
		return !found, nil
	})
	if err != nil {
		return false, err
	}
	return found, nil
}

// QueryMatchAll reports whether the body of the rule matches at least once
// in the facts of the trusted origins and its expressions hold for every
// match (the semantics of `check all`). It stops at the first match whose
// expressions do not hold. It has the time limit of QueryMatch.
func (w *World) QueryMatchAll(rule Rule, trusted TrustedOrigins, syms *SymbolTable) (bool, error) {
	found, all := false, true
	budget := w.queryBudget()
	err := combine(rule.variables(), rule.Body, w.candidates(trusted), budget, func(res match) (bool, error) {
		found = true
		ok, err := holds(rule.Expressions, res.vars, syms, w.externs, budget)
		if err != nil {
			return false, err
		}
		all = ok
		return all, nil
	})
	if err != nil {
		return false, err
	}
	return found && all, nil
}

// queryBudget returns the time that a query of a check or a policy has: what
// is left of the time limit of the last Run. The rules, the checks and the
// policies of an authorization share one time limit, as in biscuit-rust.
//
// The clock is read as the join and the closures of the expressions do
// work, and not when the query starts: a query that does little work never
// reads it. The limit is there to stop a join or an expression that is too
// long. An authorization with small queries must not fail because the
// process did not run for a moment between two of them.
//
// Each query has a budget of its own, so that it does not change the world.
func (w *World) queryBudget() *runBudget {
	if !w.timed {
		return nil
	}
	return &runBudget{now: w.now, deadline: w.deadline, left: budgetCheckEvery}
}

func (w *World) Clone() *World {
	facts := make([]originFacts, len(w.facts))
	for i, of := range w.facts {
		facts[i] = originFacts{origin: of.origin.With(), facts: slices.Clone(of.facts)}
	}
	return &World{
		facts:     facts,
		rules:     slices.Clone(w.rules),
		runLimits: w.runLimits,
		externs:   w.externs,
		clock:     w.clock,
	}
}

type MatchedVariables map[Variable]*Term

func (m MatchedVariables) Insert(k Variable, v Term) bool {
	existing := m[k]
	if existing == nil {
		m[k] = &v
		return true
	}
	return v.Equal(*existing)
}

func (m MatchedVariables) Complete() map[Variable]*Term {
	for _, v := range m {
		if v == nil {
			return nil
		}
	}
	return (map[Variable]*Term)(m)
}

func (m MatchedVariables) Clone() MatchedVariables {
	res := make(MatchedVariables, len(m))
	maps.Copy(res, m)
	return res
}

// match is one binding of the variables of a rule body, with the origin of
// the facts it was built from.
type match struct {
	origin Origin
	vars   MatchedVariables
}

// combine enumerates the bindings of variables for which every predicate
// matches a fact, in the order of the facts, and calls yield for each. yield
// returns false to stop the enumeration: a check needs one binding, not all
// of them. The expressions of the rule are for yield to evaluate.
func combine(
	variables MatchedVariables,
	predicates []Predicate,
	facts []factWithOrigin,
	budget *runBudget,
	yield func(match) (bool, error),
) error {
	current := 0
	indexes := make([]int, len(predicates))

	// cannot apply a rule on an empty list of facts
	if len(predicates) > 0 && len(facts) == 0 {
		return nil
	}

	// main loop
	for {
		if len(predicates) > 0 && len(facts) > 0 {
			// look for the next matching set of facts
			// current indicates which predicate we are looking at, and indexes contains
			// a list of indexes in the facts list, for each predicate
			// when we are done looking at a set of facts, the last index is incremented
			// and if that one reached the max number of facts, the previous one, etc
			for {
				if facts[indexes[current]].fact.Match(predicates[current]) {
					if current == len(predicates)-1 {
						// extract and check variables, send variables
						break
					} else {
						current += 1
						// a descent starts a scan of at most |facts| steps; ticking
						// them here keeps the check out of the inner loop
						if err := budget.tick(len(facts)); err != nil {
							return err
						}
					}
				} else {
					// did not match, we either increase the current index or the previous one
					// then we check again for a match
					if !advanceIndexes(&current, &indexes, len(facts)) {
						return nil
					}
				}
			}
		}

		// extract and check variables, send variables
		if err := budget.tick(tupleCost); err != nil {
			return err
		}
		var vars = variables.Clone()
		var origin Origin
		var matching = true

	match:
		for i, pred := range predicates {
			fo := facts[indexes[i]]
			origin = origin.Union(fo.origin)

			for j := 0; j < len(pred.Terms); j++ {
				term := pred.Terms[j]
				k, ok := term.(Variable)
				if !ok {
					continue
				}
				v := fo.fact.Terms[j]
				if !vars.Insert(k, v) {
					matching = false
					break match
				}

			}
		}

		if matching {
			complete_vars := vars.Complete()
			if complete_vars == nil {
				// if all predicates match but variables are not complete, it means
				// variables appearing in the head do not appear in the body,
				// so we should stop here because there's no way to get a correct match
				return nil
			}
			more, err := yield(match{origin, complete_vars})
			if err != nil {
				return err
			}
			if !more {
				return nil
			}
		}

		// this was a rule or check with expressions but no predicates, no need to
		// update the indexes, an single execution is enough
		if len(predicates) == 0 {
			return nil
		}

		// next index
		if !advanceIndexes(&current, &indexes, len(facts)) {
			return nil
		}
	}
}

// ErrNotBool is returned when an expression of a rule, a check or a policy
// evaluates to a term that is not a boolean.
var ErrNotBool = errors.New("datalog: expression does not evaluate to a boolean")

// holds evaluates the expressions of a rule for one binding, in order, up to
// the first one that is false. An expression that does not evaluate to a
// boolean is an error, as in biscuit-rust: it is not a binding that fails.
//
// A string that an expression makes, with +, .type() or an extern function,
// gets a symbol for this binding only, as in biscuit-rust. The table of the
// world does not grow with each result, and the string does not change the
// order of a set of strings that is read later.
//
// budget is the time limit of the run or of the query, for the closures of
// the expressions. A nil budget is no limit.
func holds(expressions []Expression, vars map[Variable]*Term, syms *SymbolTable, externs ExternFuncs, budget *runBudget) (bool, error) {
	if len(expressions) == 0 {
		return true, nil
	}
	scratch := syms.scratch()
	for _, e := range expressions {
		res, err := e.evaluate(vars, scratch, externs, budget)
		if err != nil {
			return false, err
		}
		b, ok := res.(Bool)
		if !ok {
			return false, fmt.Errorf("%w: %s", ErrNotBool, e.Print(syms))
		}
		if !b {
			return false, nil
		}
	}
	return true, nil
}

func advanceIndexes(current *int, indexes *[]int, factCount int) bool {
	for i := *current; i >= 0; i-- {
		if (*indexes)[i] < factCount-1 {
			(*indexes)[i] += 1
			break
		} else {
			if i > 0 {
				(*indexes)[i] = 0
				*current -= 1
			} else {
				// we reached the first predicate, we cannot generate more
				// combinations, so we stop the task
				return false
			}
		}
	}
	return true
}
