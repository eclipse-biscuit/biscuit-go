// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"fmt"
	"iter"
)

// Three-layer Datalog evaluator:
//
//   Layer 1: advanceCombination - odometer Cartesian product over fact indexes
//            with prefix pruning.
//   Layer 2: combineIt          - matches predicates against facts, unifies
//            variables, and yields (origin, variables) pairs without evaluating
//            expressions.
//   Layer 3: evaluator          - evaluates expressions over bindings for rule
//            derivation and check quantifiers (CheckKindOne, CheckKindAll,
//            CheckKindReject), while enforcing the runBudget deadline.

type factWithOrigin struct {
	fact   Fact
	origin Origin
}

func newMatchedVariables(predicates []Predicate) MatchedVariables {
	result := make(MatchedVariables)
	for _, predicate := range predicates {
		for _, term := range predicate.Terms {
			if v, ok := term.(Variable); ok {
				result[v] = nil
			}
		}
	}
	return result
}

type matchResult struct {
	variables MatchedVariables
	origin    Origin
}

type evaluator struct {
	combineIt   *combineIt
	expressions []Expression
	symbols     *SymbolTable
	externs     ExternFuncs
	budget      *runBudget
}

func newEvaluator(
	predicates []Predicate,
	expressions []Expression,
	facts []factWithOrigin,
	symbols *SymbolTable,
	externs ExternFuncs,
	budget *runBudget,
) *evaluator {
	return &evaluator{
		combineIt:   newCombineIt(predicates, facts, budget),
		expressions: expressions,
		symbols:     symbols,
		externs:     externs,
		budget:      budget,
	}
}

func (e *evaluator) evalExpressions(vars MatchedVariables) (bool, error) {
	if len(e.expressions) == 0 {
		return true, nil
	}
	scratch := e.symbols.scratch()
	for _, expr := range e.expressions {
		if err := e.budget.tick(1); err != nil {
			return false, err
		}
		res, err := expr.evaluate(vars, scratch, e.externs, e.budget)
		if err != nil {
			return false, err
		}
		if res == nil {
			return false, fmt.Errorf("%w: got nil", ErrNotBool)
		}
		b, ok := res.(Bool)
		if !ok {
			return false, fmt.Errorf("%w: got type %d", ErrNotBool, res.Type())
		}
		if !b {
			return false, nil
		}
	}
	return true, nil
}

// getNewFacts derives facts for rule, combining blockID with each match's origin.
func (e *evaluator) getNewFacts(rule Rule, blockID BlockID) ([]factWithOrigin, error) {
	var derived []factWithOrigin
	baseOrigin := NewOrigin(blockID)

	for match, err := range e.getValidMatches() {
		if err != nil {
			return nil, err
		}

		origin := baseOrigin
		if len(match.origin) > 0 {
			origin = baseOrigin.Union(match.origin)
		}

		predicate := rule.Head.Clone()
		for i, term := range predicate.Terms {
			if variable, ok := term.(Variable); ok {
				matchedTerm, ok := match.variables[variable]
				if !ok {
					return nil, InvalidRuleError{rule, variable}
				}
				predicate.Terms[i] = *matchedTerm
			}
		}

		if err := e.budget.tick(1); err != nil {
			return nil, err
		}
		derived = append(derived, factWithOrigin{
			fact:   Fact{Predicate: predicate},
			origin: origin,
		})
	}

	return derived, nil
}

func (e *evaluator) getValidMatches() iter.Seq2[matchResult, error] {
	return func(yield func(matchResult, error) bool) {
		for m, err := range e.combineIt.matches() {
			if err != nil {
				yield(matchResult{}, err)
				return
			}
			valid, err := e.evalExpressions(m.variables)
			if err != nil {
				yield(matchResult{}, err)
				return
			}
			if valid && !yield(m, nil) {
				return
			}
		}
	}
}

// verifyAnyMatches implements CheckKindOne: true if at least one binding
// satisfies every expression.
func (e *evaluator) verifyAnyMatches() (bool, error) {
	for m, err := range e.combineIt.matches() {
		if err != nil {
			return false, err
		}
		ok, err := e.evalExpressions(m.variables)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}
	return false, nil
}

// verifyAllMatches implements CheckKindAll: true if at least one binding
// exists and every binding satisfies all expressions.
func (e *evaluator) verifyAllMatches() (bool, error) {
	found := false
	for m, err := range e.combineIt.matches() {
		if err != nil {
			return false, err
		}
		found = true
		ok, err := e.evalExpressions(m.variables)
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
	}
	return found, nil
}

// verifyNoMatches implements CheckKindReject: true when no binding satisfies
// all expressions.
func (e *evaluator) verifyNoMatches() (bool, error) {
	matched, err := e.verifyAnyMatches()
	if err != nil {
		return false, err
	}
	return !matched, nil
}

type combineIt struct {
	variables  MatchedVariables
	predicates []Predicate
	allFacts   []factWithOrigin
	budget     *runBudget
}

func newCombineIt(predicates []Predicate, facts []factWithOrigin, budget *runBudget) *combineIt {
	return &combineIt{
		variables:  newMatchedVariables(predicates),
		predicates: predicates,
		allFacts:   facts,
		budget:     budget,
	}
}

func (ci *combineIt) matches() iter.Seq2[matchResult, error] {
	return func(yield func(matchResult, error) bool) {
		predicateCount := len(ci.predicates)
		factCount := len(ci.allFacts)
		if predicateCount == 0 {
			if err := ci.budget.tick(tupleCost); err != nil {
				yield(matchResult{}, err)
				return
			}
			yield(matchResult{variables: ci.variables.Clone()}, nil)
			return
		}
		if factCount == 0 {
			return
		}

		indexes := make([]int, predicateCount)
		scanned := 0
		for {
			failedAt := -1
			for predicateIndex, factIndex := range indexes {
				scanned++
				if scanned >= 64 {
					if err := ci.budget.tick(scanned); err != nil {
						yield(matchResult{}, err)
						return
					}
					scanned = 0
				}
				if !ci.allFacts[factIndex].fact.Match(ci.predicates[predicateIndex]) {
					failedAt = predicateIndex
					break
				}
			}
			if failedAt >= 0 {
				if !advanceCombination(indexes, failedAt, factCount) {
					return
				}
				continue
			}

			if err := ci.budget.tick(scanned + tupleCost); err != nil {
				yield(matchResult{}, err)
				return
			}
			scanned = 0

			variables := ci.variables.Clone()
			for predicateIndex, predicate := range ci.predicates {
				fact := ci.allFacts[indexes[predicateIndex]].fact
				for termIndex, predicateTerm := range predicate.Terms {
					if variable, ok := predicateTerm.(Variable); ok {
						if !variables.Insert(variable, fact.Terms[termIndex]) {
							failedAt = predicateIndex
							break
						}
					}
				}
				if failedAt >= 0 {
					break
				}
			}
			if failedAt >= 0 {
				if !advanceCombination(indexes, failedAt, factCount) {
					return
				}
				continue
			}

			if completedVars := variables.Complete(); completedVars != nil {
				origin := ci.allFacts[indexes[0]].origin
				for i := 1; i < len(indexes); i++ {
					origin = origin.Union(ci.allFacts[indexes[i]].origin)
				}
				if !yield(matchResult{variables: completedVars, origin: origin}, nil) {
					return
				}
			}

			if !advanceCombination(indexes, predicateCount-1, factCount) {
				return
			}
		}
	}
}

// advanceCombination advances indexes at pos in base factCount, resetting all
// later positions to 0. It returns false when all combinations are exhausted.
func advanceCombination(indexes []int, pos, factCount int) bool {
	if factCount <= 0 || pos < 0 || pos >= len(indexes) {
		return false
	}
	for i := pos + 1; i < len(indexes); i++ {
		indexes[i] = 0
	}
	for i := pos; i >= 0; i-- {
		if indexes[i] < factCount-1 {
			indexes[i]++
			return true
		}
		indexes[i] = 0
	}
	return false
}
