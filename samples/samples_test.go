// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuittest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"
	"github.com/stretchr/testify/require"
)

type Samples struct {
	RootPrivateKey string     `json:"root_private_key"`
	RootPublicKey  string     `json:"root_public_key"`
	TestCases      []TestCase `json:"testcases"`
}

type TestCase struct {
	Title       string                `json:"title"`
	Filename    string                `json:"filename"`
	Token       []Block               `json:"token"`
	Validations map[string]Validation `json:"validations"`
}

type Block struct {
	Symbols     []string `json:"symbols"`
	PublicKeys  []any    `json:"public_keys"`
	ExternalKey any      `json:"external_key"`
	Code        string   `json:"code"`
	Version     uint32   `json:"version"`
}

type Result struct {
	Ok  *int          `json:"Ok"`
	Err *BiscuitError `json:"Err"`
}

type BiscuitError struct {
	FailedLogic *struct {
		Unauthorized *struct {
			Policy struct {
				Allow int `json:"Allow"`
			} `json:"policy"`
			Checks []struct {
				Block struct {
					BlockID int    `json:"block_id"`
					CheckID int    `json:"check_id"`
					Rule    string `json:"rule"`
				} `json:"Block"`
			} `json:"checks"`
		} `json:"Unauthorized"`
		InvalidBlockRule []any `json:"InvalidBlockRule"`
	} `json:"FailedLogic"`
	Format *struct {
		Signature *struct {
			InvalidSignature string `json:"InvalidSignature"`
		} `json:"Signature"`
	} `json:"Format"`
	Execution any `json:"Execution"`
}

type World struct {
	Facts    []ScopedFact `json:"facts"`
	Rules    []ScopedRule `json:"rules"`
	Checks   []any        `json:"checks"`
	Policies []string     `json:"policies"`
}

type ScopedFact struct {
	Facts []string   `json:"facts"`
	Scope [](*int32) `json:"origin"`
}

type ScopedRule struct {
	Rules []string `json:"rules"`
	Scope *int32   `json:"origin"`
}

func (w World) String() string {
	facts := []string{}
	for _, f := range w.Facts {
		visible := true
		for _, s := range f.Scope {

			if s != nil && *s != 0 {
				visible = false
				break
			}
		}

		if visible {
			facts = append(facts, f.Facts...)
		}
	}
	sort.Strings(facts)
	rules := []string{}
	for _, r := range w.Rules {
		if r.Scope == nil || *r.Scope == 0 {
			rules = append(rules, r.Rules...)
		}
	}
	sort.Strings(rules)

	return fmt.Sprintf("World {{\n\tfacts: %v\n\trules: %v\n}}", facts, rules)
}

type Validation struct {
	World          World    `json:"world"`
	Result         Result   `json:"result"`
	AuthorizerCode string   `json:"authorizer_code"`
	RevocationIds  []string `json:"revocation_ids"`
}

func CheckSample(root_key ed25519.PublicKey, c TestCase, t *testing.T) {
	for _, b := range c.Token {
		if b.Version > biscuit.MaxSchemaVersion {
			t.SkipNow()
		}
	}
	fmt.Printf("Checking sample %s\n", c.Filename)
	b, err := os.ReadFile("./data/current/" + c.Filename)
	require.NoError(t, err)
	token, err := biscuit.Unmarshal(b)

	if err == nil {
		fmt.Printf("  Parsed file %s\n", c.Filename)
		// Skip block-rebuild comparison for tampered tokens.
		if c.Filename != "test006_reordered_blocks.bc" {
			CompareBlocks(*token, c.Token, t)
		}

		for _, v := range c.Validations {
			CompareResult(root_key, c.Filename, *token, v, t)
		}

	} else {
		fmt.Println(err)
		fmt.Println("  Parsing failed, all validations must be errors")
		for _, v := range c.Validations {
			require.Nil(t, v.Result.Ok)
		}
	}
}

func CompareBlocks(token biscuit.Biscuit, blocks []Block, t *testing.T) {
	sample := token.Code()
	p := parser.New()

	rng := rand.Reader
	_, privateRoot, _ := ed25519.GenerateKey(rng)
	authority, err := p.Block(blocks[0].Code, nil)
	require.NoError(t, err)
	builder := biscuit.NewBuilder(privateRoot)
	require.NoError(t, builder.AddBlock(authority))
	r, err := builder.Build()
	require.NoError(t, err)
	rebuilt := *r

	for _, b := range blocks[1:] {
		parsed, err := p.Block(b.Code, nil)
		require.NoError(t, err)
		if b.ExternalKey != nil {
			req, err := rebuilt.ThirdPartyBlockRequest()
			require.NoError(t, err)
			tpBuilder := biscuit.NewThirdPartyBlockBuilder()
			require.NoError(t, tpBuilder.AddBlock(parsed))
			var (
				extSigner crypto.Signer
				extPub    crypto.PublicKey
			)
			if extKey, ok := b.ExternalKey.(string); ok && strings.HasPrefix(extKey, "secp256r1/") {
				p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rng)
				require.NoError(t, err)
				extSigner = p256Key
				extPub = &p256Key.PublicKey
			} else {
				edPub, edPriv, err := ed25519.GenerateKey(rng)
				require.NoError(t, err)
				extSigner = edPriv
				extPub = edPub
			}
			contents, err := req.SignRequest(extSigner, tpBuilder)
			require.NoError(t, err)
			r, err := rebuilt.AppendThirdPartyBlock(rng, extPub, contents)
			require.NoError(t, err)
			rebuilt = *r
			continue
		}
		builder := rebuilt.CreateBlock()
		require.NoError(t, builder.AddBlock(parsed))
		r, err := rebuilt.Append(rng, builder.Build())
		require.NoError(t, err)
		rebuilt = *r
	}

	require.Equal(t, sample, rebuilt.Code())
}

func CompareResult(root_key ed25519.PublicKey, filename string, token biscuit.Biscuit, v Validation, t *testing.T) {
	p := parser.New()
	authorizer_code, err := p.Authorizer(v.AuthorizerCode, nil)
	require.NoError(t, err)
	opts := []biscuit.AuthorizerOption{
		biscuit.WithWorldOptions(datalog.WithMaxDuration(time.Second)),
	}
	if filename == "test035_ffi.bc" {
		opts = append(opts, biscuit.WithExternFuncs(map[string]biscuit.ExternFunc{
			"test": func(left, right biscuit.Term) (biscuit.Term, error) {
				if right == nil {
					if b, ok := left.(biscuit.Bool); ok {
						return b, nil
					}
					return biscuit.Bool(false), nil
				}
				ls, lok := left.(biscuit.String)
				rs, rok := right.(biscuit.String)
				if lok && rok && ls == rs {
					return biscuit.String("equal strings"), nil
				}
				return biscuit.String("different"), nil
			},
		}))
	}
	authorizer, err := token.Authorizer(root_key, opts...)

	if err != nil {
		CompareError(err, v.Result.Err, t)
	} else {
		authorizer.AddAuthorizer(authorizer_code)
		err = authorizer.Authorize()
		if err != nil {
			CompareError(err, v.Result.Err, t)
		} else {
			require.NotNil(t, v.Result.Ok)
		}
		require.Equal(t, v.World.String(), authorizer.PrintWorld())
	}
}

func CompareError(authorization_error error, sample_error *BiscuitError, t *testing.T) {
	require.NotNil(t, sample_error, "unexpected error: %v", authorization_error)
	error_string := authorization_error.Error()
	if sample_error.Format != nil {
		require.Equal(t, error_string, "biscuit: invalid signature")
	} else if sample_error.Execution != nil {
		require.ErrorIs(t, authorization_error, biscuit.ErrExecution)
	} else if sample_error.FailedLogic != nil {
		if sample_error.FailedLogic.Unauthorized != nil {
			// todo check the block and check ids (if there is a single failed check, because the lib only reports one)
			require.Regexp(t, "^biscuit: verification failed: failed to verify", error_string)
		} else if sample_error.FailedLogic.InvalidBlockRule != nil {
			// todo extract the block number
			require.Regexp(t, "^biscuit: verification failed: failed to verify", error_string)
		} else {
			require.Fail(t, error_string)
		}
	} else {
		fmt.Println(sample_error)
		require.Fail(t, error_string)
	}
}

func TestReadSamples(t *testing.T) {
	b, err := os.ReadFile("./data/current/samples.json")
	require.NoError(t, err)
	var samples Samples
	err = json.Unmarshal(b, &samples)
	require.NoError(t, err)

	root_key, err := hex.DecodeString(samples.RootPublicKey)
	require.NoError(t, err)
	fmt.Printf("Checking %d samples\n", len(samples.TestCases))
	for _, v := range samples.TestCases {
		t.Run(v.Filename, func(t *testing.T) { CheckSample(root_key, v, t) })
	}

}
