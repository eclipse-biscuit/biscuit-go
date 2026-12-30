// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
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

// NewSet builds a deduplicated Set from terms.
func NewSet(terms ...Term) Set {
	out := make(Set, 0, len(terms))
	for _, t := range terms {
		if !out.contains(t) {
			out = append(out, t)
		}
	}
	return out
}

func (s Set) Equal(t Term) bool {
	c, ok := t.(Set)
	if !ok {
		return false
	}

	// Both directions so duplicate elements in either slice still compare as sets.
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
	for _, e := range s {
		eltStr = append(eltStr, e.String())
	}
	sort.Strings(eltStr)
	return fmt.Sprintf("{%s}", strings.Join(eltStr, ", "))
}

func (s Set) Intersect(t Set) Set {
	result := Set{}

	for _, e := range s {
		if t.contains(e) && !result.contains(e) {
			result = append(result, e)
		}
	}
	return result
}

func (s Set) Union(t Set) Set {
	result := NewSet(s...)

	for _, e := range t {
		if !result.contains(e) {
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
	Scopes      []Scope
}

type InvalidRuleError struct {
	Rule            Rule
	MissingVariable Variable
}

func (e InvalidRuleError) Error() string {
	return fmt.Sprintf("datalog: variable %d is missing from body predicates", e.MissingVariable)
}

// ValidateVariables verifies that every Variable in the rule head and
// expressions (excluding parameters bound by enclosing closures) appears in
// at least one body predicate.
func (r Rule) ValidateVariables() error {
	bound := make(map[Variable]struct{})
	for _, p := range r.Body {
		for _, term := range p.Terms {
			if v, ok := term.(Variable); ok {
				bound[v] = struct{}{}
			}
		}
	}
	for _, term := range r.Head.Terms {
		if v, ok := term.(Variable); ok {
			if _, ok := bound[v]; !ok {
				return InvalidRuleError{Rule: r, MissingVariable: v}
			}
		}
	}
	for _, expr := range r.Expressions {
		if missing, ok := validateExprVariables(expr, bound); !ok {
			return InvalidRuleError{Rule: r, MissingVariable: missing}
		}
	}
	return nil
}

func validateExprVariables(expr Expression, bound map[Variable]struct{}) (Variable, bool) {
	for _, op := range expr {
		switch o := op.(type) {
		case Value:
			if v, ok := o.ID.(Variable); ok {
				if _, exists := bound[v]; !exists {
					return v, false
				}
			}
		case Closure:
			var added []Variable
			for _, p := range o.Params {
				if _, exists := bound[p]; !exists {
					bound[p] = struct{}{}
					added = append(added, p)
				}
			}
			missing, ok := validateExprVariables(o.Ops, bound)
			for _, p := range added {
				delete(bound, p)
			}
			if !ok {
				return missing, false
			}
		}
	}
	return 0, true
}

func (r Rule) Apply(facts *FactSet, newFacts *FactSet, syms *SymbolTable) error {
	return r.apply(facts, newFacts, syms, nil)
}

// apply returns ErrWorldRunLimitTimeout once the budget's deadline passes. A nil budget disables the limit.
func (r Rule) apply(facts *FactSet, newFacts *FactSet, syms *SymbolTable, budget *runBudget) error {
	if err := r.ValidateVariables(); err != nil {
		return err
	}
	origin := NewOrigin(0)
	allFacts := make([]factWithOrigin, len(*facts))
	for i, f := range *facts {
		allFacts[i] = factWithOrigin{fact: f, origin: origin}
	}
	ev := newEvaluator(r.Body, r.Expressions, allFacts, syms, nil, budget)
	derived, err := ev.getNewFacts(r, 0)
	if err != nil {
		return err
	}
	for _, fo := range derived {
		if err := budget.tick(len(*newFacts) + 1); err != nil {
			return err
		}
		newFacts.Insert(fo.fact)
	}
	return nil
}

// CheckKind defines how a Check evaluates its queries.
type CheckKind uint

const (
	// CheckKindOne (`check if`): passes if at least one match satisfies all expressions.
	CheckKindOne CheckKind = iota
	// CheckKindAll (`check all`): passes if at least one match exists and all matches satisfy all expressions.
	CheckKindAll
	// CheckKindReject (`reject if`): passes if no match satisfies all expressions.
	CheckKindReject
)

type Check struct {
	Kind    CheckKind
	Queries []Rule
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

// OriginFacts groups facts that share the same Origin.
type OriginFacts struct {
	Origin Origin
	Facts  FactSet
}

type scopedRule struct {
	blockID BlockID
	trusted TrustedOrigin
	rule    Rule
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
	left     atomic.Int64
}

func newRunBudget(now func() time.Time, deadline time.Time, left int64) *runBudget {
	b := &runBudget{now: now, deadline: deadline}
	b.left.Store(left)
	return b
}

const (
	// in units of one Match or Equal call; a clock read costs about 10 units
	budgetCheckEvery = 1024
	// a full binding (map clone + expressions) costs about this many units
	tupleCost = 32
)

// tick is a no-op on a nil budget, so Rule.Apply and QueryRule pay only the nil check.
func (b *runBudget) tick(work int) error {
	if b == nil {
		return nil
	}
	if b.left.Add(-int64(work)) > 0 {
		return nil
	}
	b.left.Store(budgetCheckEvery)
	if !b.now().Before(b.deadline) {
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

func WithMaxDuration(maxDuration time.Duration) WorldOption {
	return func(w *World) {
		w.runLimits.maxDuration = maxDuration
	}
}

type World struct {
	originFacts []OriginFacts
	rules       []scopedRule
	externs     ExternFuncs

	runLimits runLimits
	// clock is read by the run limits; nil means time.Now and tests inject a fake one
	clock func() time.Time
	// deadline is the end of the time limit of the last Run.
	deadline time.Time
	timed    bool
	budget   *runBudget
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

func (w *World) originGroup(origin Origin) *FactSet {
	for i := range w.originFacts {
		if w.originFacts[i].Origin.Equal(origin) {
			return &w.originFacts[i].Facts
		}
	}
	w.originFacts = append(w.originFacts, OriginFacts{Origin: slices.Clone(origin)})
	return &w.originFacts[len(w.originFacts)-1].Facts
}

// AddFact inserts a fact under the authority block origin (0).
func (w *World) AddFact(f Fact) {
	w.AddFactWithOrigin(NewOrigin(0), f)
}

// AddFactWithOrigin inserts a fact under origin and reports whether it was new.
func (w *World) AddFactWithOrigin(origin Origin, f Fact) bool {
	return w.originGroup(origin).Insert(f)
}

// Facts returns all facts across all origins (deduplicated).
func (w *World) Facts() *FactSet {
	res := &FactSet{}
	for _, g := range w.originFacts {
		res.InsertAll(g.Facts)
	}
	return res
}

// OriginFacts returns facts grouped by origin, sorted by origin order.
func (w *World) OriginFacts() []OriginFacts {
	out := make([]OriginFacts, 0, len(w.originFacts))
	for _, g := range w.originFacts {
		if len(g.Facts) == 0 {
			continue
		}
		out = append(out, OriginFacts{
			Origin: slices.Clone(g.Origin),
			Facts:  slices.Clone(g.Facts),
		})
	}
	slices.SortFunc(out, func(a, b OriginFacts) int {
		return a.Origin.Compare(b.Origin)
	})
	return out
}

func (w *World) factCount() int {
	n := 0
	for _, g := range w.originFacts {
		n += len(g.Facts)
	}
	return n
}

func (w *World) visibleFacts(trusted TrustedOrigin) []factWithOrigin {
	var facts []factWithOrigin
	for _, g := range w.originFacts {
		if !trusted.Contains(g.Origin) {
			continue
		}
		for _, f := range g.Facts {
			facts = append(facts, factWithOrigin{fact: f, origin: g.Origin})
		}
	}
	return facts
}

type visibleFactsEntry struct {
	trusted TrustedOrigin
	facts   []factWithOrigin
}

type visibleFactsCache struct {
	world   *World
	entries []visibleFactsEntry
}

func (c *visibleFactsCache) get(trusted TrustedOrigin) []factWithOrigin {
	for i := range c.entries {
		if c.entries[i].trusted.Equal(trusted) {
			return c.entries[i].facts
		}
	}
	facts := c.world.visibleFacts(trusted)
	c.entries = append(c.entries, visibleFactsEntry{
		trusted: trusted,
		facts:   facts,
	})
	return facts
}

// AddRule adds a rule executing in the authority block (0) with default trusted origins.
func (w *World) AddRule(r Rule) {
	w.AddRuleWithOrigin(0, DefaultTrustedOrigin(), r)
}

// AddRuleWithOrigin adds a rule belonging to blockID that reads facts matching trusted.
func (w *World) AddRuleWithOrigin(blockID BlockID, trusted TrustedOrigin, r Rule) {
	w.rules = append(w.rules, scopedRule{
		blockID: blockID,
		trusted: trusted,
		rule:    r,
	})
}

func (w *World) ResetRules() {
	w.rules = nil
}

func (w *World) Rules() []Rule {
	out := make([]Rule, len(w.rules))
	for i, sr := range w.rules {
		out[i] = sr.rule
	}
	return out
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
func (w *World) Run(syms *SymbolTable) error {
	for _, sr := range w.rules {
		if err := sr.rule.ValidateVariables(); err != nil {
			return err
		}
	}

	deadline := w.now().Add(w.runLimits.maxDuration)
	w.deadline = deadline
	w.timed = true
	budget := newRunBudget(w.now, deadline, budgetCheckEvery)
	w.budget = budget

	for i := 1; ; i++ {
		if !w.now().Before(deadline) {
			return ErrWorldRunLimitTimeout
		}

		visible := visibleFactsCache{world: w}
		var newFacts []factWithOrigin
		for _, sr := range w.rules {
			if !w.now().Before(deadline) {
				return ErrWorldRunLimitTimeout
			}
			ev := newEvaluator(sr.rule.Body, sr.rule.Expressions, visible.get(sr.trusted), syms, w.externs, budget)
			derived, err := ev.getNewFacts(sr.rule, sr.blockID)
			if err != nil {
				return err
			}
			newFacts = append(newFacts, derived...)
		}

		// Snapshot group lengths so a timeout during merge rolls back to the
		// previous completed iteration.
		prevGroups := len(w.originFacts)
		prevLens := make([]int, prevGroups)
		prevCount := 0
		for gi := range w.originFacts {
			prevLens[gi] = len(w.originFacts[gi].Facts)
			prevCount += prevLens[gi]
		}
		rollback := func() {
			w.originFacts = w.originFacts[:prevGroups]
			for gi, l := range prevLens {
				w.originFacts[gi].Facts = w.originFacts[gi].Facts[:l]
			}
		}

		for _, fo := range newFacts {
			group := w.originGroup(fo.origin)
			if err := budget.tick(len(*group) + 1); err != nil {
				rollback()
				return err
			}
			group.Insert(fo.fact)
		}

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

func (w *World) Query(pred Predicate) *FactSet {
	res := &FactSet{}
	for _, g := range w.originFacts {
		for _, f := range g.Facts {
			if f.Match(pred) {
				res.Insert(f)
			}
		}
	}
	return res
}

// QueryRule evaluates rule against the world's facts under the remaining
// time limit of the last Run. Errors are discarded to preserve the v2 API;
// use QueryRuleWithError or QueryRuleWithOrigin when errors must be observed.
func (w *World) QueryRule(rule Rule, syms *SymbolTable) *FactSet {
	newFacts, err := w.QueryRuleWithError(rule, syms)
	if err != nil {
		return &FactSet{}
	}
	return newFacts
}

// QueryRuleWithError evaluates rule against all facts in the world under the
// remaining time limit of the last Run.
func (w *World) QueryRuleWithError(rule Rule, syms *SymbolTable) (*FactSet, error) {
	if err := rule.ValidateVariables(); err != nil {
		return nil, err
	}
	all := make([]factWithOrigin, 0, w.factCount())
	for _, g := range w.originFacts {
		for _, f := range g.Facts {
			all = append(all, factWithOrigin{fact: f, origin: g.Origin})
		}
	}
	return w.evalQueryRule(rule, all, syms)
}

// QueryRuleWithOrigin evaluates rule against facts visible to trusted under
// the remaining time limit of the last Run.
func (w *World) QueryRuleWithOrigin(rule Rule, trusted TrustedOrigin, syms *SymbolTable) (*FactSet, error) {
	if err := rule.ValidateVariables(); err != nil {
		return nil, err
	}
	return w.evalQueryRule(rule, w.visibleFacts(trusted), syms)
}

func (w *World) evalQueryRule(rule Rule, facts []factWithOrigin, syms *SymbolTable) (*FactSet, error) {
	budget := w.queryBudget()
	ev := newEvaluator(rule.Body, rule.Expressions, facts, syms, w.externs, budget)
	derived, err := ev.getNewFacts(rule, AuthorizerBlockID)
	if err != nil {
		return nil, err
	}
	res := &FactSet{}
	for _, fo := range derived {
		if err := budget.tick(len(*res) + 1); err != nil {
			return nil, err
		}
		res.Insert(fo.fact)
	}
	return res, nil
}

// QueryMatch reports whether rule has at least one matching binding whose
// expressions all evaluate to true, stopping at the first match.
func (w *World) QueryMatch(rule Rule, trusted TrustedOrigin, syms *SymbolTable) (bool, error) {
	if err := rule.ValidateVariables(); err != nil {
		return false, err
	}
	budget := w.queryBudget()
	if err := budget.tick(tupleCost); err != nil {
		return false, err
	}
	ev := newEvaluator(rule.Body, rule.Expressions, w.visibleFacts(trusted), syms, w.externs, budget)
	return ev.verifyAnyMatches()
}

// VerifyCheck evaluates check according to its CheckKind (One, All, or Reject),
// resolving per-query scopes against blockScopes, blockID, and signatureRegistry.
func (w *World) VerifyCheck(
	check Check,
	blockScopes []Scope,
	blockID BlockID,
	signatureRegistry SignatureRegistry,
	syms *SymbolTable,
) (bool, error) {
	if err := ValidateScopes(blockScopes); err != nil {
		return false, err
	}
	switch check.Kind {
	case CheckKindOne, CheckKindAll, CheckKindReject:
	default:
		return false, fmt.Errorf("datalog: unsupported check kind %d", check.Kind)
	}
	if len(check.Queries) == 0 {
		return false, nil
	}
	for _, q := range check.Queries {
		if err := ValidateScopes(q.Scopes); err != nil {
			return false, err
		}
		if err := q.ValidateVariables(); err != nil {
			return false, err
		}
	}
	budget := w.queryBudget()
	for _, q := range check.Queries {
		if err := budget.tick(tupleCost); err != nil {
			return false, err
		}
		trusted := NewTrustedOriginFromScopes(blockScopes, q.Scopes, blockID, signatureRegistry)
		ev := newEvaluator(q.Body, q.Expressions, w.visibleFacts(trusted), syms, w.externs, budget)
		switch check.Kind {
		case CheckKindAll:
			ok, err := ev.verifyAllMatches()
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		case CheckKindReject:
			ok, err := ev.verifyNoMatches()
			if err != nil {
				return false, err
			}
			if !ok {
				return false, nil
			}
		case CheckKindOne:
			matched, err := ev.verifyAnyMatches()
			if err != nil {
				return false, err
			}
			if matched {
				return true, nil
			}
		}
	}
	return check.Kind == CheckKindReject, nil
}

// queryBudget returns the shared runBudget from the last Run so cumulative
// work across checks and policies enforces maxDuration without polling the
// clock on every small query.
func (w *World) queryBudget() *runBudget {
	if !w.timed {
		return nil
	}
	return w.budget
}

func (w *World) Clone() *World {
	originFacts := make([]OriginFacts, len(w.originFacts))
	for i, g := range w.originFacts {
		originFacts[i] = OriginFacts{
			Origin: slices.Clone(g.Origin),
			Facts:  slices.Clone(g.Facts),
		}
	}
	clone := &World{
		originFacts: originFacts,
		rules:       slices.Clone(w.rules),
		externs:     maps.Clone(w.externs),
		runLimits:   w.runLimits,
		clock:       w.clock,
		deadline:    w.deadline,
		timed:       w.timed,
	}
	if w.timed {
		left := int64(budgetCheckEvery)
		if w.budget != nil {
			left = w.budget.left.Load()
		}
		clone.budget = newRunBudget(clone.now, w.deadline, left)
	}
	return clone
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
