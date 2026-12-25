// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

func tokenBlockToProtoBlock(input *Block) (*pb.Block, error) {
	if err := checkUTF8(*input.symbols, input.context); err != nil {
		return nil, fmt.Errorf("biscuit: failed to convert token block to proto block: %w", err)
	}
	out := &pb.Block{
		Symbols: *input.symbols,
		Context: proto.String(input.context),
		Version: proto.Uint32(input.version),
	}

	facts := input.facts
	if facts != nil {
		out.Facts = make([]*pb.Fact, len(*facts))
		var err error
		for i, fact := range *facts {
			out.Facts[i], err = tokenFactToProtoFactV2(fact)
			if err != nil {
				return nil, err
			}
		}
	}

	rules := input.rules
	if rules != nil {
		out.Rules = make([]*pb.Rule, len(rules))
		for i, rule := range rules {
			r, err := tokenRuleToProtoRuleV2(rule)
			if err != nil {
				return nil, err
			}
			out.Rules[i] = r
		}
	}

	checks := input.checks
	if checks != nil {
		out.Checks = make([]*pb.Check, len(checks))
		for i, check := range checks {
			c, err := tokenCheckToProtoCheckV2(check)
			if err != nil {
				return nil, err
			}
			out.Checks[i] = c
		}
	}

	if len(input.scopes) > 0 {
		pbScopes, err := tokenScopesToProtoScopes(input.scopes)
		if err != nil {
			return nil, err
		}
		out.Scope = pbScopes
	}

	if input.publicKeys != nil && len(*input.publicKeys) > 0 {
		out.PublicKeys = make([]*pb.PublicKey, len(*input.publicKeys))
		for i, pk := range *input.publicKeys {
			out.PublicKeys[i] = tokenPublicKeyToProtoPublicKey(pk)
		}
	}

	return out, nil
}

// checkUTF8 refuses the symbols and the context of a block, or the symbols
// of saved policies, that are not valid UTF-8. The schema is a proto2
// schema, and the protobuf library does not check a string of such a
// schema. biscuit-rust refuses a block with a string that is not UTF-8. The
// builders refuse what Unmarshal refuses, so that the tokens that they make
// can be read.
func checkUTF8(symbols []string, context string) error {
	for _, symbol := range symbols {
		if !utf8.ValidString(symbol) {
			return errors.New("a symbol is not valid UTF-8")
		}
	}
	if !utf8.ValidString(context) {
		return errors.New("the context is not valid UTF-8")
	}
	return nil
}

func protoBlockToTokenBlock(input *pb.Block) (*Block, error) {
	if err := checkUTF8(input.Symbols, input.GetContext()); err != nil {
		return nil, fmt.Errorf("biscuit: failed to convert proto block to token block: %w", err)
	}

	symbols := datalog.SymbolTable(input.Symbols)
	for _, s := range input.Symbols {
		for _, def := range datalog.DEFAULT_SYMBOLS {
			if s == def {
				return nil, ErrSymbolTableOverlap
			}
		}
	}

	var facts datalog.FactSet
	var rules []datalog.Rule
	var checks []datalog.Check

	if input.GetVersion() < MinSchemaVersion {
		return nil, fmt.Errorf(
			"biscuit: failed to convert proto block to token block: block version: %d < library version %d",
			input.GetVersion(),
			MinSchemaVersion,
		)
	}
	if input.GetVersion() > MaxSchemaVersion {
		return nil, fmt.Errorf(
			"biscuit: failed to convert proto block to token block: block version: %d > library version %d",
			input.GetVersion(),
			MaxSchemaVersion,
		)
	}

	facts = make(datalog.FactSet, len(input.Facts))
	rules = make([]datalog.Rule, len(input.Rules))
	checks = make([]datalog.Check, len(input.Checks))

	for i, pbFact := range input.Facts {
		f, err := protoFactToTokenFactV2(pbFact)
		if err != nil {
			return nil, err
		}
		facts[i] = *f
	}

	for i, pbRule := range input.Rules {
		r, err := protoRuleToTokenRuleV2(pbRule)
		if err != nil {
			return nil, err
		}
		rules[i] = *r
	}

	for i, pbCheck := range input.Checks {
		c, err := protoCheckToTokenCheckV2(pbCheck)
		if err != nil {
			return nil, err
		}
		checks[i] = *c
	}

	scopes, err := protoScopesToTokenScopes(input.Scope)
	if err != nil {
		return nil, err
	}

	var publicKeys *datalog.PublicKeyTable
	if len(input.PublicKeys) > 0 {
		publicKeys = datalog.NewPublicKeyTable()
		for _, pbPK := range input.PublicKeys {
			pk, err := protoPublicKeyToTokenPublicKey(pbPK)
			if err != nil {
				return nil, err
			}
			if _, exists := publicKeys.Index(pk); exists {
				return nil, ErrPublicKeyTableOverlap
			}
			*publicKeys = append(*publicKeys, pk)
		}
	}

	block := &Block{
		symbols:    &symbols,
		facts:      &facts,
		rules:      rules,
		checks:     checks,
		scopes:     scopes,
		publicKeys: publicKeys,
		context:    input.GetContext(),
		version:    input.GetVersion(),
	}
	if err := checkBlockVersionFeatures(input, block); err != nil {
		return nil, err
	}
	return block, nil
}

func checkBlockVersionFeatures(input *pb.Block, block *Block) error {
	ver := block.version
	if ver < 4 {
		if len(input.Scope) > 0 {
			return fmt.Errorf("biscuit: block version %d does not support scopes", ver)
		}
		for _, r := range input.Rules {
			if len(r.GetScope()) > 0 {
				return fmt.Errorf("biscuit: block version %d does not support scopes", ver)
			}
		}
		for _, c := range input.Checks {
			if c.Kind != nil {
				return fmt.Errorf("biscuit: block version %d does not support check kinds", ver)
			}
			for _, q := range c.GetQueries() {
				if len(q.GetScope()) > 0 {
					return fmt.Errorf("biscuit: block version %d does not support scopes", ver)
				}
			}
		}
	}
	if ver < 6 {
		for _, c := range block.checks {
			if c.Kind == datalog.CheckKindReject {
				return fmt.Errorf("biscuit: block version %d does not support reject if", ver)
			}
		}
	}
	if req := blockReadMinVersion(block); ver < req {
		return fmt.Errorf("biscuit: block version %d does not support v%d features", ver, req)
	}
	return nil
}

func checkPoliciesVersionFeatures(
	pbPolicies *pb.AuthorizerPolicies,
	facts datalog.FactSet,
	rules []datalog.Rule,
	checks []datalog.Check,
	policyQueries []datalog.Rule,
) error {
	var allRules []*pb.Rule
	allRules = append(allRules, pbPolicies.Rules...)
	for _, p := range pbPolicies.Policies {
		allRules = append(allRules, p.GetQueries()...)
	}
	allDL := make([]datalog.Rule, 0, len(rules)+len(policyQueries))
	allDL = append(allDL, rules...)
	allDL = append(allDL, policyQueries...)
	return checkBlockVersionFeatures(
		&pb.Block{
			Version: pbPolicies.Version,
			Rules:   allRules,
			Checks:  pbPolicies.Checks,
		},
		&Block{
			version: pbPolicies.GetVersion(),
			facts:   &facts,
			rules:   allDL,
			checks:  checks,
		},
	)
}

// blockReadMinVersion returns the minimum block version required on decode for
// terms and expressions in block, matching biscuit-rust's read-side validation.
func blockReadMinVersion(block *Block) uint32 {
	ver := MinSchemaVersion
	if block.facts != nil {
		for _, f := range *block.facts {
			ver = max(ver, predReadMinVersion(f.Predicate))
		}
	}
	for _, r := range block.rules {
		ver = max(ver, ruleReadMinVersion(r))
	}
	for _, c := range block.checks {
		for _, q := range c.Queries {
			ver = max(ver, ruleReadMinVersion(q))
		}
	}
	return ver
}

func ruleReadMinVersion(r datalog.Rule) uint32 {
	ver := predReadMinVersion(r.Head)
	for _, p := range r.Body {
		ver = max(ver, predReadMinVersion(p))
	}
	for _, e := range r.Expressions {
		ver = max(ver, exprReadMinVersion(e))
	}
	return ver
}

func predReadMinVersion(p datalog.Predicate) uint32 {
	ver := MinSchemaVersion
	for _, t := range p.Terms {
		ver = max(ver, termReadMinVersion(t))
	}
	return ver
}

func termReadMinVersion(t datalog.Term) uint32 {
	switch v := t.(type) {
	case datalog.Null:
		return 6
	case datalog.Set:
		ver := MinSchemaVersion
		for _, e := range v {
			ver = max(ver, termReadMinVersion(e))
		}
		return ver
	default:
		return MinSchemaVersion
	}
}

func exprReadMinVersion(e datalog.Expression) uint32 {
	ver := MinSchemaVersion
	for _, op := range e {
		switch op := op.(type) {
		case datalog.Value:
			ver = max(ver, termReadMinVersion(op.ID))
		case datalog.UnaryOp:
			if t := op.UnaryOpFunc.Type(); t == datalog.UnaryTypeOf || t == datalog.UnaryFfi {
				ver = max(ver, 6)
			}
		case datalog.Closure:
			ver = max(ver, 6)
		case datalog.BinaryOp:
			switch op.BinaryOpFunc.Type() {
			case datalog.BinaryNotEqual, datalog.BinaryBitwiseAnd, datalog.BinaryBitwiseOr, datalog.BinaryBitwiseXor:
				ver = max(ver, 4)
			case datalog.BinaryHeterogeneousEqual, datalog.BinaryHeterogeneousNotEqual,
				datalog.BinaryLazyAnd, datalog.BinaryLazyOr, datalog.BinaryAll, datalog.BinaryAny, datalog.BinaryFfi:
				ver = max(ver, 6)
			}
		}
	}
	return ver
}

/*func tokenSignatureToProtoSignature(ts *sig.TokenSignature) *pb.Signature {
	params, z := ts.Encode()
	return &pb.Signature{
		Parameters: params,
		Z:          z,
	}
}

func protoSignatureToTokenSignature(ps *pb.Signature) (*sig.TokenSignature, error) {
	return sig.Decode(ps.Parameters, ps.Z)
}*/
