// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

var (
	ErrMissingSymbols   = errors.New("biscuit: missing symbols")
	ErrPolicyDenied     = errors.New("biscuit: denied by policy")
	ErrNoMatchingPolicy = errors.New("biscuit: denied by no matching policies")
	ErrExecution        = errors.New("biscuit: expression execution error")
)

func wrapRunErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, datalog.ErrWorldRunLimitTimeout) ||
		errors.Is(err, datalog.ErrWorldRunLimitMaxFacts) ||
		errors.Is(err, datalog.ErrWorldRunLimitMaxIterations) {
		return err
	}
	var inv datalog.InvalidRuleError
	if errors.As(err, &inv) {
		return fmt.Errorf("biscuit: verification failed: failed to verify rule: %w", err)
	}
	return fmt.Errorf("%w: %w", ErrExecution, err)
}

type Authorizer interface {
	AddAuthorizer(a ParsedAuthorizer)
	AddBlock(b ParsedBlock)
	AddFact(fact Fact)
	AddRule(rule Rule)
	AddCheck(check Check)
	AddPolicy(policy Policy)
	AddScope(scope Scope)
	Authorize() error
	Query(rule Rule) (FactSet, error)
	Biscuit() *Biscuit
	Reset()
	PrintWorld() string
	LoadPolicies([]byte) error
	SerializePolicies() ([]byte, error)
}

type authorizer struct {
	biscuit     *Biscuit
	worldOpts   []datalog.WorldOption
	baseWorld   *datalog.World
	world       *datalog.World
	baseSymbols *datalog.SymbolTable
	symbols     *datalog.SymbolTable
	publicKeys  *datalog.PublicKeyTable
	sigRegistry datalog.SignatureRegistry

	facts    []Fact
	checks   []Check
	policies []Policy
	rules    []Rule
	scopes   []Scope

	dirty bool
}

var _ Authorizer = (*authorizer)(nil)

type AuthorizerOption func(w *authorizer)

// ExternFunc implements a host-provided extern:: function on an Authorizer.
// right is nil for unary calls (`$x.extern::name()`).
type ExternFunc func(left, right Term) (Term, error)

func WithWorldOptions(opts ...datalog.WorldOption) AuthorizerOption {
	return func(a *authorizer) {
		a.worldOpts = append(a.worldOpts, opts...)
	}
}

// WithExternFuncs registers host extern:: functions on the Authorizer.
func WithExternFuncs(funcs map[string]ExternFunc) AuthorizerOption {
	dlFuncs := make(datalog.ExternFuncs, len(funcs))
	for name, fn := range funcs {
		if fn == nil {
			dlFuncs[name] = nil
			continue
		}
		f := fn
		dlFuncs[name] = func(syms *datalog.SymbolTable, left, right datalog.Term) (datalog.Term, error) {
			l, err := fromDatalogID(syms, left)
			if err != nil {
				return nil, err
			}
			var r Term
			if right != nil {
				r, err = fromDatalogID(syms, right)
				if err != nil {
					return nil, err
				}
			}
			out, err := f(l, r)
			if err != nil {
				return nil, err
			}
			if hasNilTerm(out) {
				return nil, errors.New("biscuit: extern function returned nil term")
			}
			return out.convert(syms), nil
		}
	}
	return WithWorldOptions(datalog.WithExternFuncs(dlFuncs))
}

func hasNilTerm(t Term) bool {
	if t == nil {
		return true
	}
	switch v := t.(type) {
	case Set:
		for _, e := range v {
			if hasNilTerm(e) {
				return true
			}
		}
	case Array:
		for _, e := range v {
			if hasNilTerm(e) {
				return true
			}
		}
	case Map:
		for _, e := range v {
			if hasNilTerm(e.Key) || hasNilTerm(e.Value) {
				return true
			}
		}
	}
	return false
}

func NewVerifier(b *Biscuit, opts ...AuthorizerOption) (Authorizer, error) {
	a := &authorizer{
		biscuit:     b,
		baseSymbols: defaultSymbolTable.Clone(),
		publicKeys:  datalog.NewPublicKeyTable(),
		checks:      []Check{},
		policies:    []Policy{},
	}

	for _, opt := range opts {
		opt(a)
	}

	a.baseWorld = datalog.NewWorld(a.worldOpts...)
	a.world = a.baseWorld.Clone()
	a.symbols = a.baseSymbols.Clone()

	return a, nil
}

func (v *authorizer) AddAuthorizer(a ParsedAuthorizer) {
	v.AddBlock(a.Block)
	for _, p := range a.Policies {
		v.AddPolicy(p)
	}
}

func (v *authorizer) AddBlock(block ParsedBlock) {
	for _, f := range block.Facts {
		v.AddFact(f)
	}
	for _, r := range block.Rules {
		v.AddRule(r)
	}
	for _, c := range block.Checks {
		v.AddCheck(c)
	}
	for _, s := range block.Scopes {
		v.AddScope(s)
	}
}

func (v *authorizer) AddFact(fact Fact) {
	v.facts = append(v.facts, fact)
	if !v.dirty {
		v.world.AddFactWithOrigin(datalog.NewOrigin(datalog.AuthorizerBlockID), fact.convert(v.symbols))
	}
}

func (v *authorizer) AddRule(rule Rule) {
	v.rules = append(v.rules, rule)
}

func (v *authorizer) AddCheck(check Check) {
	v.checks = append(v.checks, check)
}

func (v *authorizer) AddPolicy(policy Policy) {
	v.policies = append(v.policies, policy)
}

func (v *authorizer) AddScope(scope Scope) {
	v.scopes = append(v.scopes, scope)
}

// load populates the origin-tracked world with the authorizer's facts and rules
// and every block's facts and rules, translating symbols and public keys into
// a fresh copy of the authorizer's base world and tables.
func (v *authorizer) load() error {
	v.dirty = true
	v.world = v.baseWorld.Clone()
	v.symbols = v.baseSymbols.Clone()
	v.publicKeys = datalog.NewPublicKeyTable()
	v.sigRegistry = make(datalog.SignatureRegistry)

	authOrigin := datalog.NewOrigin(datalog.AuthorizerBlockID)
	for _, fact := range v.facts {
		v.world.AddFactWithOrigin(authOrigin, fact.convert(v.symbols))
	}

	// Build signature registry in authorizer's public key table.
	if v.biscuit != nil {
		for i, blk := range v.biscuit.blocks {
			if blk.externalKey != nil {
				idx := v.publicKeys.Insert(*blk.externalKey)
				v.sigRegistry.Insert(idx, datalog.BlockID(i+1))
			}
		}
	}

	authBlockScopes := convertScopes(v.scopes, v.publicKeys)
	if err := datalog.ValidateScopes(authBlockScopes); err != nil {
		return err
	}
	for _, rule := range v.rules {
		dlRule := rule.convertWithKeys(v.symbols, v.publicKeys)
		if err := datalog.ValidateScopes(dlRule.Scopes); err != nil {
			return err
		}
		trusted := datalog.NewTrustedOriginFromScopes(authBlockScopes, dlRule.Scopes, datalog.AuthorizerBlockID, v.sigRegistry)
		v.world.AddRuleWithOrigin(datalog.AuthorizerBlockID, trusted, dlRule)
	}

	if v.biscuit == nil || v.biscuit.authority == nil {
		return nil
	}

	if err := v.loadBlock(0, v.biscuit.authority, v.biscuit.symbols, v.biscuit.publicKeys); err != nil {
		return err
	}
	for i, blk := range v.biscuit.blocks {
		syms := v.biscuit.symbols
		pks := v.biscuit.publicKeys
		if blk.externalSignature != nil {
			syms = blk.symbols
			pks = blk.publicKeys
		}
		if err := v.loadBlock(datalog.BlockID(i+1), blk, syms, pks); err != nil {
			return err
		}
	}
	return nil
}

func (v *authorizer) loadBlock(blockID datalog.BlockID, blk *Block, srcSyms *datalog.SymbolTable, srcPKs *datalog.PublicKeyTable) error {
	origin := datalog.NewOrigin(blockID)
	for _, fact := range *blk.facts {
		f, err := fromDatalogFact(srcSyms, fact)
		if err != nil {
			return fmt.Errorf("biscuit: verification failed: %w", err)
		}
		v.world.AddFactWithOrigin(origin, f.convert(v.symbols))
	}

	blockScopes, err := v.remapScopes(blk.scopes, srcPKs)
	if err != nil {
		return fmt.Errorf("biscuit: verification failed: %w", err)
	}

	for _, rule := range blk.rules {
		r, err := fromDatalogRuleWithKeys(srcSyms, srcPKs, rule)
		if err != nil {
			return fmt.Errorf("biscuit: verification failed: %w", err)
		}
		dlRule := r.convertWithKeys(v.symbols, v.publicKeys)
		trusted := datalog.NewTrustedOriginFromScopes(blockScopes, dlRule.Scopes, blockID, v.sigRegistry)
		v.world.AddRuleWithOrigin(blockID, trusted, dlRule)
	}
	return nil
}

func (v *authorizer) remapScopes(scopes []datalog.Scope, srcPKs *datalog.PublicKeyTable) ([]datalog.Scope, error) {
	if len(scopes) == 0 {
		return nil, nil
	}
	high, err := fromDatalogScopes(srcPKs, scopes)
	if err != nil {
		return nil, err
	}
	return convertScopes(high, v.publicKeys), nil
}

func (v *authorizer) Authorize() error {
	if err := v.load(); err != nil {
		return err
	}

	if err := v.world.Run(v.symbols); err != nil {
		return wrapRunErr(err)
	}

	var errs []error
	debug := datalog.SymbolDebugger{SymbolTable: v.symbols}
	authBlockScopes := convertScopes(v.scopes, v.publicKeys)

	for i, check := range v.checks {
		c := check.convertWithKeys(v.symbols, v.publicKeys)
		ok, err := v.world.VerifyCheck(c, authBlockScopes, datalog.AuthorizerBlockID, v.sigRegistry, v.symbols)
		if err != nil {
			return wrapRunErr(err)
		}
		if !ok {
			errs = append(errs, fmt.Errorf("failed to verify check #%d: %s", i, debug.CheckWithKeys(c, v.publicKeys)))
		}
	}

	if v.biscuit != nil && v.biscuit.authority != nil {
		authScopes, err := v.remapScopes(v.biscuit.authority.scopes, v.biscuit.publicKeys)
		if err != nil {
			return fmt.Errorf("biscuit: verification failed: %w", err)
		}
		for i, check := range v.biscuit.authority.checks {
			ch, err := fromDatalogCheckWithKeys(v.biscuit.symbols, v.biscuit.publicKeys, check)
			if err != nil {
				return fmt.Errorf("biscuit: verification failed: %w", err)
			}
			c := ch.convertWithKeys(v.symbols, v.publicKeys)
			ok, err := v.world.VerifyCheck(c, authScopes, 0, v.sigRegistry, v.symbols)
			if err != nil {
				return wrapRunErr(err)
			}
			if !ok {
				errs = append(errs, fmt.Errorf("failed to verify block 0 check #%d: %s", i, debug.CheckWithKeys(c, v.publicKeys)))
			}
		}

		for i, block := range v.biscuit.blocks {
			blockID := datalog.BlockID(i + 1)
			syms := v.biscuit.symbols
			pks := v.biscuit.publicKeys
			if block.externalSignature != nil {
				syms = block.symbols
				pks = block.publicKeys
			}
			blockScopes, err := v.remapScopes(block.scopes, pks)
			if err != nil {
				return fmt.Errorf("biscuit: verification failed: %w", err)
			}
			for j, check := range block.checks {
				ch, err := fromDatalogCheckWithKeys(syms, pks, check)
				if err != nil {
					return fmt.Errorf("biscuit: verification failed: %w", err)
				}
				c := ch.convertWithKeys(v.symbols, v.publicKeys)
				ok, err := v.world.VerifyCheck(c, blockScopes, blockID, v.sigRegistry, v.symbols)
				if err != nil {
					return wrapRunErr(err)
				}
				if !ok {
					errs = append(errs, fmt.Errorf("failed to verify block #%d check #%d: %s", i+1, j, debug.CheckWithKeys(c, v.publicKeys)))
				}
			}
		}
	}

	dlPolicies := make([][]datalog.Rule, len(v.policies))
	for i, policy := range v.policies {
		switch policy.Kind {
		case PolicyKindAllow, PolicyKindDeny:
		default:
			return fmt.Errorf("biscuit: unsupported policy kind %d", policy.Kind)
		}
		queries := make([]datalog.Rule, len(policy.Queries))
		for j, query := range policy.Queries {
			dlQuery := query.convertWithKeys(v.symbols, v.publicKeys)
			if err := datalog.ValidateScopes(dlQuery.Scopes); err != nil {
				return err
			}
			if err := dlQuery.ValidateVariables(); err != nil {
				return wrapRunErr(err)
			}
			queries[j] = dlQuery
		}
		dlPolicies[i] = queries
	}

	policyMatched := false
	policyResult := ErrPolicyDenied
	for i, policy := range v.policies {
		if policyMatched {
			break
		}
		for _, dlQuery := range dlPolicies[i] {
			trusted := datalog.NewTrustedOriginFromScopes(authBlockScopes, dlQuery.Scopes, datalog.AuthorizerBlockID, v.sigRegistry)
			matched, err := v.world.QueryMatch(dlQuery, trusted, v.symbols)
			if err != nil {
				return wrapRunErr(err)
			}
			if matched {
				switch policy.Kind {
				case PolicyKindAllow:
					policyResult = nil
					policyMatched = true
				case PolicyKindDeny:
					policyResult = ErrPolicyDenied
					policyMatched = true
				}
				break
			}
		}
	}

	if len(errs) > 0 {
		errMsg := make([]string, len(errs))
		for i, e := range errs {
			errMsg[i] = e.Error()
		}
		return fmt.Errorf("biscuit: verification failed: %s", strings.Join(errMsg, ", "))
	}

	if policyMatched {
		return policyResult
	}
	return ErrNoMatchingPolicy
}

func (v *authorizer) Query(rule Rule) (FactSet, error) {
	if err := v.load(); err != nil {
		return nil, err
	}
	if err := v.world.Run(v.symbols); err != nil {
		return nil, wrapRunErr(err)
	}

	dlRule := rule.convertWithKeys(v.symbols, v.publicKeys)
	if err := datalog.ValidateScopes(dlRule.Scopes); err != nil {
		return nil, err
	}
	// Queries default to authority + authorizer origins rather than inheriting
	// authorizer-level trusting scopes, matching biscuit-rust.
	trusted := datalog.NewTrustedOriginFromScopes(nil, dlRule.Scopes, datalog.AuthorizerBlockID, v.sigRegistry)

	facts, err := v.world.QueryRuleWithOrigin(dlRule, trusted, v.symbols)
	if err != nil {
		return nil, wrapRunErr(err)
	}

	result := make([]Fact, 0, len(*facts))
	for _, fact := range *facts {
		f, err := fromDatalogFact(v.symbols, fact)
		if err != nil {
			return nil, err
		}
		result = append(result, *f)
	}

	return result, nil
}

func (v *authorizer) Biscuit() *Biscuit {
	return v.biscuit
}

// PrintWorld returns the content of the Datalog environment visible to the
// default authorizer/authority origin.
func (v *authorizer) PrintWorld() string {
	syms := v.symbols.Clone()
	pks := v.publicKeys.Clone()
	debug := datalog.SymbolDebugger{
		SymbolTable: syms,
	}
	defaultOrigin := datalog.DefaultTrustedOrigin()
	var facts []string
	for _, g := range v.world.OriginFacts() {
		if !defaultOrigin.Contains(g.Origin) {
			continue
		}
		for _, f := range g.Facts {
			facts = append(facts, debug.Predicate(f.Predicate))
		}
	}
	var rules []string
	for _, r := range v.rules {
		rules = append(rules, debug.RuleWithKeys(r.convertWithKeys(syms, pks), pks))
	}
	if v.biscuit != nil && v.biscuit.authority != nil {
		authDebug := datalog.SymbolDebugger{SymbolTable: v.biscuit.symbols}
		for _, r := range v.biscuit.authority.rules {
			rules = append(rules, authDebug.RuleWithKeys(r, v.biscuit.publicKeys))
		}
	}
	sort.Strings(facts)
	sort.Strings(rules)
	return fmt.Sprintf("World {{\n\tfacts: %v\n\trules: %v\n}}", facts, rules)
}

func (v *authorizer) Reset() {
	v.world = v.baseWorld.Clone()
	v.symbols = v.baseSymbols.Clone()
	v.publicKeys = datalog.NewPublicKeyTable()
	v.sigRegistry = nil
	v.facts = nil
	v.rules = nil
	v.checks = []Check{}
	v.policies = []Policy{}
	v.scopes = nil
	v.dirty = false
}

func (v *authorizer) LoadPolicies(authorizerPolicies []byte) error {
	pbPolicies := &pb.AuthorizerPolicies{}
	if err := proto.Unmarshal(authorizerPolicies, pbPolicies); err != nil {
		return fmt.Errorf("verifier: failed to load policies: %w", err)
	}

	ver := pbPolicies.GetVersion()
	if ver < MinSchemaVersion || ver > MaxSchemaVersion {
		return fmt.Errorf("verifier: unsupported policies version %d", ver)
	}
	return v.loadPoliciesV2(pbPolicies)
}

func (v *authorizer) loadPoliciesV2(pbPolicies *pb.AuthorizerPolicies) error {
	if err := checkUTF8(pbPolicies.Symbols, ""); err != nil {
		return fmt.Errorf("verifier: load policies v1: %w", err)
	}
	symbols := datalog.SymbolTable(pbPolicies.Symbols)
	publicKeys := datalog.NewPublicKeyTable()

	facts := make([]Fact, len(pbPolicies.Facts))
	dlFacts := make(datalog.FactSet, len(pbPolicies.Facts))
	for i, pbFact := range pbPolicies.Facts {
		dlFact, err := protoFactToTokenFactV2(pbFact)
		if err != nil {
			return fmt.Errorf("verifier: load policies v1: failed to convert datalog fact: %w", err)
		}
		dlFacts[i] = *dlFact
		fact, err := fromDatalogFact(&symbols, *dlFact)
		if err != nil {
			return fmt.Errorf("verifier: load policies v1: failed to convert fact: %w", err)
		}
		facts[i] = *fact
	}

	rules := make([]Rule, len(pbPolicies.Rules))
	dlRules := make([]datalog.Rule, len(pbPolicies.Rules))
	for i, pbRule := range pbPolicies.Rules {
		dlRule, err := protoRuleToTokenRuleV2(pbRule)
		if err != nil {
			return fmt.Errorf("verifier: load policies v1: failed to convert datalog rule: %w", err)
		}
		dlRules[i] = *dlRule
		rule, err := fromDatalogRuleWithKeys(&symbols, publicKeys, *dlRule)
		if err != nil {
			return fmt.Errorf("verifier: load policies v1: failed to convert rule: %w", err)
		}
		rules[i] = *rule
	}

	checks := make([]Check, len(pbPolicies.Checks))
	dlChecks := make([]datalog.Check, len(pbPolicies.Checks))
	for i, pbCheck := range pbPolicies.Checks {
		dlCheck, err := protoCheckToTokenCheckV2(pbCheck)
		if err != nil {
			return fmt.Errorf("verifier: load policies v1: failed to convert datalog check: %w", err)
		}
		dlChecks[i] = *dlCheck
		check, err := fromDatalogCheckWithKeys(&symbols, publicKeys, *dlCheck)
		if err != nil {
			return fmt.Errorf("verifier: load policies v1: failed to convert check: %w", err)
		}
		checks[i] = *check
	}

	policies := make([]Policy, len(pbPolicies.Policies))
	var dlPolicyQueries []datalog.Rule
	for i, pbPolicy := range pbPolicies.Policies {
		if pbPolicy == nil || pbPolicy.Kind == nil {
			return errors.New("verifier: load policies v1: missing policy kind")
		}
		policy := Policy{}
		switch *pbPolicy.Kind {
		case pb.Policy_Allow:
			policy.Kind = PolicyKindAllow
		case pb.Policy_Deny:
			policy.Kind = PolicyKindDeny
		default:
			return fmt.Errorf("verifier: load policies v1: unsupported proto policy kind %v", pbPolicy.Kind)
		}

		policy.Queries = make([]Rule, len(pbPolicy.Queries))
		for j, pbRule := range pbPolicy.Queries {
			dlRule, err := protoRuleToTokenRuleV2(pbRule)
			if err != nil {
				return fmt.Errorf("verifier: load policies v1: failed to convert datalog policy rule: %w", err)
			}
			dlPolicyQueries = append(dlPolicyQueries, *dlRule)
			rule, err := fromDatalogRuleWithKeys(&symbols, publicKeys, *dlRule)
			if err != nil {
				return fmt.Errorf("verifier: load policies v1: failed to convert policy rule: %w", err)
			}
			policy.Queries[j] = *rule
		}
		policies[i] = policy
	}

	if err := checkPoliciesVersionFeatures(pbPolicies, dlFacts, dlRules, dlChecks, dlPolicyQueries); err != nil {
		return fmt.Errorf("verifier: load policies v1: %w", err)
	}

	for _, fact := range facts {
		v.AddFact(fact)
	}
	for _, rule := range rules {
		v.AddRule(rule)
	}
	v.checks = checks
	v.policies = policies

	return nil
}

func (v *authorizer) SerializePolicies() ([]byte, error) {
	if v.dirty {
		return nil, errors.New("verifier: can't serialize after world has been run")
	}
	if len(v.scopes) > 0 {
		return nil, errors.New("verifier: cannot serialize authorizer scopes")
	}

	symbols := v.symbols.Clone()
	publicKeys := datalog.NewPublicKeyTable()
	version := MinSchemaVersion

	facts := *v.world.Facts()
	protoFacts := make([]*pb.Fact, len(facts))
	for i, fact := range facts {
		version = max(version, predMinVersion(fact.Predicate))
		protoFact, err := tokenFactToProtoFactV2(fact)
		if err != nil {
			return nil, fmt.Errorf("verifier: failed to convert fact: %w", err)
		}
		protoFacts[i] = protoFact
	}

	protoRules := make([]*pb.Rule, len(v.rules))
	for i, rule := range v.rules {
		dlRule := rule.convertWithKeys(symbols, publicKeys)
		version = max(version, ruleMinVersion(dlRule))
		protoRule, err := tokenRuleToProtoRuleV2(dlRule)
		if err != nil {
			return nil, fmt.Errorf("verifier: failed to convert rule: %w", err)
		}
		protoRules[i] = protoRule
	}

	protoChecks := make([]*pb.Check, len(v.checks))
	for i, check := range v.checks {
		dlCheck := check.convertWithKeys(symbols, publicKeys)
		version = max(version, checkMinVersion(dlCheck))
		protoCheck, err := tokenCheckToProtoCheckV2(dlCheck)
		if err != nil {
			return nil, fmt.Errorf("verifier: failed to convert check: %w", err)
		}
		protoChecks[i] = protoCheck
	}

	protoPolicies := make([]*pb.Policy, len(v.policies))
	for i, policy := range v.policies {
		protoPolicy := &pb.Policy{}
		switch policy.Kind {
		case PolicyKindAllow:
			kind := pb.Policy_Allow
			protoPolicy.Kind = &kind
		case PolicyKindDeny:
			kind := pb.Policy_Deny
			protoPolicy.Kind = &kind
		default:
			return nil, fmt.Errorf("verifier: unsupported policy kind %v", policy.Kind)
		}

		protoPolicy.Queries = make([]*pb.Rule, len(policy.Queries))
		for j, rule := range policy.Queries {
			dlRule := rule.convertWithKeys(symbols, publicKeys)
			version = max(version, ruleMinVersion(dlRule))
			protoRule, err := tokenRuleToProtoRuleV2(dlRule)
			if err != nil {
				return nil, fmt.Errorf("verifier: failed to convert policy rule: %w", err)
			}
			protoPolicy.Queries[j] = protoRule
		}

		protoPolicies[i] = protoPolicy
	}

	if len(*publicKeys) > 0 {
		return nil, errors.New("verifier: cannot serialize public key scopes")
	}

	if err := checkUTF8(*symbols, ""); err != nil {
		return nil, fmt.Errorf("verifier: serialize policies: %w", err)
	}

	return proto.Marshal(&pb.AuthorizerPolicies{
		Symbols:  *symbols,
		Version:  proto.Uint32(version),
		Facts:    protoFacts,
		Rules:    protoRules,
		Checks:   protoChecks,
		Policies: protoPolicies,
	})
}
