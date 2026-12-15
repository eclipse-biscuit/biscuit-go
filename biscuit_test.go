// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestBiscuit(t *testing.T) {
	rng := rand.Reader
	const rootKeyID = 123
	const contextText = "current_context"
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(
		privateRoot,
		WithRNG(rng),
		WithRootKeyID(rootKeyID))

	require.NoError(t, builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "right", IDs: []Term{String("/a/file1"), String("read")}},
	}))
	require.NoError(t, builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "right", IDs: []Term{String("/a/file1"), String("write")}},
	}))
	require.NoError(t, builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "right", IDs: []Term{String("/a/file2"), String("read")}},
	}))

	builder.SetContext(contextText)

	b1, err := builder.Build()
	require.NoError(t, err)
	require.EqualValues(t, contextText, b1.GetContext(), "context authority")
	{
		keyID := b1.RootKeyID()
		require.NotNil(t, keyID, "root key ID present")
		require.EqualValues(t, rootKeyID, *keyID, "root key ID")
	}

	b1ser, err := b1.Serialize()
	require.NoError(t, err)
	require.NotEmpty(t, b1ser)

	b1deser, err := Unmarshal(b1ser)
	require.NoError(t, err)
	{
		keyID := b1deser.RootKeyID()
		require.NotNil(t, keyID, "root key ID present after round trip")
		require.EqualValues(t, rootKeyID, *keyID, "root key ID after round trip")
	}

	block2 := b1deser.CreateBlock()
	require.NoError(t, block2.AddCheck(Check{
		Queries: []Rule{
			{
				Head: Predicate{Name: "caveat", IDs: []Term{Variable("0")}},
				Body: []Predicate{
					{Name: "resource", IDs: []Term{Variable("0")}},
					{Name: "operation", IDs: []Term{String("read")}},
					{Name: "right", IDs: []Term{Variable("0"), String("read")}},
				},
			},
		},
	}))

	b2, err := b1deser.Append(rng, block2.Build())
	require.NoError(t, err)

	b2ser, err := b2.Serialize()
	require.NoError(t, err)
	require.NotEmpty(t, b2ser)

	b2deser, err := Unmarshal(b2ser)
	require.NoError(t, err)

	block3 := b2deser.CreateBlock()
	require.NoError(t, block3.AddCheck(Check{
		Queries: []Rule{
			{
				Head: Predicate{Name: "caveat2", IDs: []Term{String("/a/file1")}},
				Body: []Predicate{
					{Name: "resource", IDs: []Term{String("/a/file1")}},
				},
			},
		},
	}))

	b3, err := b2deser.Append(rng, block3.Build())
	require.NoError(t, err)

	b3ser, err := b3.Serialize()
	require.NoError(t, err)
	require.NotEmpty(t, b3ser)

	b3deser, err := Unmarshal(b3ser)
	require.NoError(t, err)

	v3, err := b3deser.AuthorizerFor(WithSingularRootPublicKey(publicRoot))
	require.NoError(t, err)

	v3.AddFact(Fact{Predicate: Predicate{Name: "resource", IDs: []Term{String("/a/file1")}}})
	v3.AddFact(Fact{Predicate: Predicate{Name: "operation", IDs: []Term{String("read")}}})
	v3.AddPolicy(DefaultAllowPolicy)
	require.NoError(t, v3.Authorize())

	v3, err = b3deser.AuthorizerFor(WithSingularRootPublicKey(publicRoot))
	require.NoError(t, err)
	v3.AddFact(Fact{Predicate: Predicate{Name: "resource", IDs: []Term{String("/a/file2")}}})
	v3.AddFact(Fact{Predicate: Predicate{Name: "operation", IDs: []Term{String("read")}}})
	v3.AddPolicy(DefaultAllowPolicy)
	require.Error(t, v3.Authorize())

	v3, err = b3deser.AuthorizerFor(WithSingularRootPublicKey(publicRoot))
	require.NoError(t, err)
	v3.AddFact(Fact{Predicate: Predicate{Name: "resource", IDs: []Term{String("/a/file1")}}})
	v3.AddFact(Fact{Predicate: Predicate{Name: "operation", IDs: []Term{String("write")}}})
	v3.AddPolicy(DefaultAllowPolicy)
	require.Error(t, v3.Authorize())
}

func TestSealedBiscuit(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)

	require.NoError(t, builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "right", IDs: []Term{String("/a/file1"), String("read")}},
	}))
	require.NoError(t, builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "right", IDs: []Term{String("/a/file1"), String("write")}},
	}))
	require.NoError(t, builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "right", IDs: []Term{String("/a/file2"), String("read")}},
	}))

	b1, err := builder.Build()
	require.NoError(t, err)

	b1ser, err := b1.Serialize()
	require.NoError(t, err)
	require.NotEmpty(t, b1ser)

	b1deser, err := Unmarshal(b1ser)
	require.NoError(t, err)

	block2 := b1deser.CreateBlock()
	require.NoError(t, block2.AddCheck(Check{
		Queries: []Rule{
			{
				Head: Predicate{Name: "caveat", IDs: []Term{Variable("0")}},
				Body: []Predicate{
					{Name: "resource", IDs: []Term{Variable("0")}},
					{Name: "operation", IDs: []Term{String("read")}},
					{Name: "right", IDs: []Term{Variable("0"), String("read")}},
				},
			},
		},
	}))

	b2, err := b1deser.Append(rng, block2.Build())
	require.NoError(t, err)

	b2Seal, err := b2.Seal(rng)
	require.NoError(t, err)

	b2ser, err := b2Seal.Serialize()
	require.NoError(t, err)
	require.NotEmpty(t, b2ser)

	b2deser, err := Unmarshal(b2ser)
	require.NoError(t, err)

	_, err = b2deser.AuthorizerFor(WithSingularRootPublicKey(publicRoot))
	require.NoError(t, err)
}

func TestBiscuitRules(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)

	require.NoError(t, builder.AddAuthorityRule(Rule{
		Head: Predicate{Name: "right", IDs: []Term{Variable("1"), String("read")}},
		Body: []Predicate{
			{Name: "resource", IDs: []Term{Variable("1")}},
			{Name: "owner", IDs: []Term{Variable("0"), Variable("1")}},
		},
	}))
	require.NoError(t, builder.AddAuthorityRule(Rule{
		Head: Predicate{Name: "right", IDs: []Term{Variable("1"), String("write")}},
		Body: []Predicate{
			{Name: "resource", IDs: []Term{Variable("1")}},
			{Name: "owner", IDs: []Term{Variable("0"), Variable("1")}},
		},
	}))
	require.NoError(t, builder.AddAuthorityCheck(Check{Queries: []Rule{
		{
			Head: Predicate{Name: "allowed_users", IDs: []Term{Variable("0")}},
			Body: []Predicate{
				{Name: "owner", IDs: []Term{Variable("0"), Variable("1")}},
			},
			Expressions: []Expression{
				{
					Value{Set{String("alice"), String("bob")}},
					Value{Variable("0")},
					BinaryContains,
				},
			},
		},
	}}))

	b1, err := builder.Build()
	require.NoError(t, err)

	// b1 should allow alice & bob only
	// v, err := b1.Verify(publicRoot)
	// require.NoError(t, err)
	verifyOwner(t, *b1, publicRoot, map[string]bool{"alice": true, "bob": true, "eve": false})

	block := b1.CreateBlock()
	require.NoError(t, block.AddCheck(Check{
		Queries: []Rule{
			{
				Head: Predicate{Name: "caveat1", IDs: []Term{Variable("0"), Variable("1")}},
				Body: []Predicate{
					{Name: "right", IDs: []Term{Variable("0"), Variable("1")}},
					{Name: "resource", IDs: []Term{Variable("0")}},
					{Name: "operation", IDs: []Term{Variable("1")}},
				},
			},
		},
	}))
	require.NoError(t, block.AddCheck(Check{
		Queries: []Rule{
			{
				Head: Predicate{Name: "caveat2", IDs: []Term{Variable("0")}},
				Body: []Predicate{
					{Name: "resource", IDs: []Term{Variable("0")}},
					{Name: "owner", IDs: []Term{String("alice"), Variable("0")}},
				},
			},
		},
	}))

	b2, err := b1.Append(rng, block.Build())
	require.NoError(t, err)

	// b2 should now only allow alice
	// v, err = b2.Verify(publicRoot)
	// require.NoError(t, err)
	verifyOwner(t, *b2, publicRoot, map[string]bool{"alice": true, "bob": false, "eve": false})
}

// A check that compares two sets of byte arrays used to crash the authorizer.
func TestBiscuitBytesSetEquality(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)
	require.NoError(t, builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "keys", IDs: []Term{Set{Bytes{0x01}, Bytes{0x02}}}},
	}))
	require.NoError(t, builder.AddAuthorityCheck(Check{Queries: []Rule{
		{
			Head: Predicate{Name: "known_keys", IDs: []Term{Variable("k")}},
			Body: []Predicate{{Name: "keys", IDs: []Term{Variable("k")}}},
			Expressions: []Expression{
				{
					Value{Variable("k")},
					Value{Set{Bytes{0x02}, Bytes{0x01}}},
					BinaryEqual,
				},
			},
		},
	}}))

	b, err := builder.Build()
	require.NoError(t, err)

	ser, err := b.Serialize()
	require.NoError(t, err)
	deser, err := Unmarshal(ser)
	require.NoError(t, err)

	v, err := deser.AuthorizerFor(WithSingularRootPublicKey(publicRoot))
	require.NoError(t, err)
	v.AddPolicy(DefaultAllowPolicy)
	require.NoError(t, v.Authorize())
}

func verifyOwner(t *testing.T, b Biscuit, publicRoot ed25519.PublicKey, owners map[string]bool) {
	for user, valid := range owners {
		v, err := b.AuthorizerFor(WithSingularRootPublicKey(publicRoot))
		require.NoError(t, err)

		t.Run(fmt.Sprintf("verify owner %s", user), func(t *testing.T) {
			v.AddFact(Fact{Predicate: Predicate{Name: "resource", IDs: []Term{String("file1")}}})
			v.AddFact(Fact{Predicate: Predicate{Name: "operation", IDs: []Term{String("write")}}})
			v.AddFact(Fact{
				Predicate: Predicate{
					Name: "owner",
					IDs: []Term{
						String(user),
						String("file1"),
					},
				},
			})
			v.AddPolicy(DefaultAllowPolicy)

			if valid {
				require.NoError(t, v.Authorize())
			} else {
				require.Error(t, v.Authorize())
			}
		})
	}
}

func TestCheckRootKey(t *testing.T) {
	rng := rand.Reader
	const rootKeyID = 123
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot, WithRootKeyID(rootKeyID))

	b, err := builder.Build()
	require.NoError(t, err)

	_, err = b.AuthorizerFor(WithRootPublicKeys(map[uint32]ed25519.PublicKey{
		rootKeyID: publicRoot,
	}, nil))
	require.NoError(t, err)

	_, err = b.AuthorizerFor(WithRootPublicKeys(map[uint32]ed25519.PublicKey{
		rootKeyID + 1: publicRoot,
	}, nil))
	require.ErrorIs(t, err, ErrNoPublicKeyAvailable)

	_, err = b.AuthorizerFor(WithRootPublicKeys(map[uint32]ed25519.PublicKey{
		rootKeyID: nil,
	}, nil))
	require.ErrorIs(t, err, ErrNoPublicKeyAvailable)

	publicNotRoot, _, _ := ed25519.GenerateKey(rng)
	_, err = b.AuthorizerFor(WithSingularRootPublicKey(publicNotRoot))
	require.Equal(t, ErrInvalidSignature, err)
}

func TestGenerateWorld(t *testing.T) {
	rng := rand.Reader
	_, privateRoot, _ := ed25519.GenerateKey(rng)

	build := NewBuilder(privateRoot)

	authorityFact1 := Fact{Predicate: Predicate{Name: "fact1", IDs: []Term{String("file1")}}}
	authorityFact2 := Fact{Predicate: Predicate{Name: "fact2", IDs: []Term{String("file2")}}}

	authorityRule1 := Rule{
		Head: Predicate{Name: "right", IDs: []Term{Variable("1"), String("read")}},
		Body: []Predicate{
			{Name: "resource", IDs: []Term{Variable("1")}},
			{Name: "owner", IDs: []Term{Variable("0"), Variable("1")}},
		},
	}
	authorityRule2 := Rule{
		Head: Predicate{Name: "right", IDs: []Term{Variable("1"), String("write")}},
		Body: []Predicate{
			{Name: "resource", IDs: []Term{Variable("1")}},
			{Name: "owner", IDs: []Term{Variable("0"), Variable("1")}},
		},
	}

	require.NoError(t, build.AddAuthorityFact(authorityFact1))
	require.NoError(t, build.AddAuthorityFact(authorityFact2))
	require.NoError(t, build.AddAuthorityRule(authorityRule1))
	require.NoError(t, build.AddAuthorityRule(authorityRule2))

	b, err := build.Build()
	require.NoError(t, err)

	StringTable := (build.(*builderOptions)).symbols
	world, err := b.generateWorld(defaultSymbolTable.Clone())
	require.NoError(t, err)

	expectedWorld := datalog.NewWorld()
	expectedWorld.AddFact(authorityFact1.convert(StringTable))
	expectedWorld.AddFact(authorityFact2.convert(StringTable))
	expectedWorld.AddRule(authorityRule1.convert(StringTable))
	expectedWorld.AddRule(authorityRule2.convert(StringTable))
	require.Equal(t, expectedWorld.Facts(), world.Facts())
	require.Equal(t, expectedWorld.Rules(), world.Rules())

	blockBuild := b.CreateBlock()
	blockRule := Rule{
		Head: Predicate{Name: "blockRule", IDs: []Term{Variable("1")}},
		Body: []Predicate{
			{Name: "resource", IDs: []Term{Variable("1")}},
			{Name: "owner", IDs: []Term{String("alice"), Variable("1")}},
		},
	}
	require.NoError(t, blockBuild.AddRule(blockRule))

	blockFact := Fact{Predicate{Name: "resource", IDs: []Term{String("file1")}}}
	require.NoError(t, blockBuild.AddFact(blockFact))

	b2, err := b.Append(rng, blockBuild.Build())
	require.NoError(t, err)

	allStrings := b2.symbols.Clone()
	world, err = b2.generateWorld(allStrings)
	require.NoError(t, err)

	expectedWorld = datalog.NewWorld()
	expectedWorld.AddFact(authorityFact1.convert(allStrings))
	expectedWorld.AddFact(authorityFact2.convert(allStrings))
	expectedWorld.AddFact(blockFact.convert(allStrings))
	expectedWorld.AddRule(authorityRule1.convert(allStrings))
	expectedWorld.AddRule(authorityRule2.convert(allStrings))
	expectedWorld.AddRule(
		blockRule.convert(allStrings),
	)
	require.Equal(t, expectedWorld.Facts(), world.Facts())
	require.Equal(t, expectedWorld.Rules(), world.Rules())
}

func TestAppendErrors(t *testing.T) {
	rng := rand.Reader
	_, privateRoot, _ := ed25519.GenerateKey(rng)
	builder := NewBuilder(privateRoot)
	require.NoError(t, builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "newfact", IDs: []Term{String("/a/file1"), String("read")}},
	}))

	t.Run("Strings overlap", func(t *testing.T) {
		b, err := builder.Build()
		require.NoError(t, err)

		_, err = b.Append(rng, &Block{
			symbols: &datalog.SymbolTable{"newfact"},
		})
		require.Equal(t, ErrSymbolTableOverlap, err)
	})

	t.Run("biscuit is sealed", func(t *testing.T) {
		b, err := builder.Build()
		require.NoError(t, err)

		_, err = b.Append(rng, &Block{
			symbols: &datalog.SymbolTable{},
			facts:   &datalog.FactSet{},
		})
		require.NoError(t, err)

		b.container = nil
		_, err = b.Append(rng, &Block{
			symbols: &datalog.SymbolTable{},
		})
		require.Error(t, err)
	})
}

func TestNewErrors(t *testing.T) {
	rng := rand.Reader

	t.Run("authority block Strings overlap", func(t *testing.T) {
		_, privateRoot, _ := ed25519.GenerateKey(rng)
		_, err := New(rng, privateRoot, &datalog.SymbolTable{"String1", "String2"}, &Block{
			symbols: &datalog.SymbolTable{"String1"},
		})
		require.Equal(t, ErrSymbolTableOverlap, err)
	})
}

func TestBiscuitVerifyErrors(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)
	b, err := builder.Build()
	require.NoError(t, err)

	_, err = b.AuthorizerFor(WithSingularRootPublicKey(publicRoot))
	require.NoError(t, err)

	publicTest, _, _ := ed25519.GenerateKey(rng)
	_, err = b.AuthorizerFor(WithSingularRootPublicKey(publicTest))
	require.Error(t, err)
}

/*FIXME
func TestBiscuitSha256Sum(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, err := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)
	b, err := builder.Build()
	require.NoError(t, err)

	require.Equal(t, 0, b.BlockCount())
	h0, err := b.SHA256Sum(0)
	require.NoError(t, err)
	require.NotEmpty(t, h0)

	_, err = b.SHA256Sum(1)
	require.Error(t, err)
	_, err = b.SHA256Sum(-1)
	require.Error(t, err)

	blockBuilder := b.CreateBlock()
	b, err = b.Append(rng, root, blockBuilder.Build())
	require.NoError(t, err)
	require.Equal(t, 1, b.BlockCount())
p
	h10, err := b.SHA256Sum(0)
	require.NoError(t, err)
	require.Equal(t, h0, h10)
	h11, err := b.SHA256Sum(1)
	require.NoError(t, err)
	require.NotEmpty(t, h11)

	blockBuilder = b.CreateBlock()
	b, err = b.Append(rng, root, blockBuilder.Build())
	require.NoError(t, err)
	require.Equal(t, 2, b.BlockCount())

	h20, err := b.SHA256Sum(0)
	require.NoError(t, err)
	require.Equal(t, h0, h20)
	h21, err := b.SHA256Sum(1)
	require.NoError(t, err)
	require.Equal(t, h11, h21)
	h22, err := b.SHA256Sum(2)
	require.NoError(t, err)
	require.NotEmpty(t, h22)
}
*/

func TestGetBlockID(t *testing.T) {
	rng := rand.Reader
	_, privateRoot, _ := ed25519.GenerateKey(rng)
	builder := NewBuilder(privateRoot)

	// add 3 facts authority_0_fact_{0,1,2} in authority block
	for i := range 3 {
		require.NoError(t, builder.AddAuthorityFact(Fact{Predicate: Predicate{
			Name: fmt.Sprintf("authority_0_fact_%d", i),
			IDs:  []Term{Integer(i)},
		}}))
	}

	b, err := builder.Build()
	require.NoError(t, err)
	// add 2 extra blocks each containing 3 facts block_{0,1}_fact_{0,1,2}
	for i := range 2 {
		blockBuilder := b.CreateBlock()
		for j := range 3 {
			require.NoError(t, blockBuilder.AddFact(Fact{Predicate: Predicate{
				Name: fmt.Sprintf("block_%d_fact_%d", i, j),
				IDs:  []Term{String("block"), Integer(i), Integer(j)},
			}}))
		}
		b, err = b.Append(rng, blockBuilder.Build())
		require.NoError(t, err)
	}

	idx, err := b.GetBlockID(Fact{Predicate{
		Name: "authority_0_fact_0",
		IDs:  []Term{Integer(0)},
	}})
	require.NoError(t, err)
	require.Equal(t, 0, idx)
	idx, err = b.GetBlockID(Fact{Predicate{
		Name: "authority_0_fact_2",
		IDs:  []Term{Integer(2)},
	}})
	require.NoError(t, err)
	require.Equal(t, 0, idx)

	idx, err = b.GetBlockID(Fact{Predicate{
		Name: "block_0_fact_2",
		IDs:  []Term{String("block"), Integer(0), Integer(2)},
	}})
	require.NoError(t, err)
	require.Equal(t, 1, idx)
	idx, err = b.GetBlockID(Fact{Predicate{
		Name: "block_1_fact_1",
		IDs:  []Term{String("block"), Integer(1), Integer(1)},
	}})
	require.NoError(t, err)
	require.Equal(t, 2, idx)

	_, err = b.GetBlockID(Fact{Predicate{
		Name: "block_1_fact_3",
		IDs:  []Term{String("block"), Integer(1), Integer(3)},
	}})
	require.Equal(t, ErrFactNotFound, err)
	_, err = b.GetBlockID(Fact{Predicate{
		Name: "block_2_fact_1",
		IDs:  []Term{String("block"), Integer(2), Integer(1)},
	}})
	require.Equal(t, ErrFactNotFound, err)
	_, err = b.GetBlockID(Fact{Predicate{
		Name: "block_1_fact_1",
		IDs:  []Term{Integer(1), Integer(1)},
	}})
	require.Equal(t, ErrFactNotFound, err)
}

func TestInvalidRuleGeneration(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)
	builder := NewBuilder(privateRoot)
	require.NoError(t, builder.AddAuthorityCheck(Check{Queries: []Rule{
		{
			Head: Predicate{Name: "check1"},
			Body: []Predicate{
				{Name: "operation", IDs: []Term{String("read")}},
			},
		},
	}}))

	b, err := builder.Build()
	require.NoError(t, err)
	t.Log(b.String())

	blockBuilder := b.CreateBlock()
	require.NoError(t, blockBuilder.AddRule(Rule{
		Head: Predicate{Name: "operation", IDs: []Term{Variable("sym"), String("read")}},
		Body: []Predicate{
			{Name: "operation", IDs: []Term{Variable("sym"), Variable("operation")}},
		},
	}))

	block := blockBuilder.Build()
	b, err = b.Append(rng, block)
	require.NoError(t, err)
	t.Log(b.String())

	verifier, err := b.AuthorizerFor(WithSingularRootPublicKey(publicRoot))
	require.NoError(t, err)

	verifier.AddFact(Fact{Predicate: Predicate{
		Name: "operation",
		IDs:  []Term{String("write")},
	}})

	err = verifier.Authorize()
	t.Log(verifier.PrintWorld())
	require.Error(t, err)
}

func littleEndian(b []byte) *big.Int {
	reversed := slices.Clone(b)
	slices.Reverse(reversed)
	return new(big.Int).SetBytes(reversed)
}

// The table of the points of small order, checked on the curve
// -x^2 + y^2 = 1 + d x^2 y^2: eight times each point is the neutral element,
// and the table covers all eight points for which that holds.
func TestEd25519SmallOrderTable(t *testing.T) {
	one := big.NewInt(1)
	p := new(big.Int).Sub(new(big.Int).Lsh(one, 255), big.NewInt(19))
	mul := func(a, b *big.Int) *big.Int { m := new(big.Int).Mul(a, b); return m.Mod(m, p) }
	div := func(a, b *big.Int) *big.Int { return mul(a, new(big.Int).ModInverse(new(big.Int).Mod(b, p), p)) }
	d := div(big.NewInt(-121665), big.NewInt(121666))

	type point struct{ x, y *big.Int }
	double := func(a point) point {
		k := mul(d, mul(mul(a.x, a.x), mul(a.y, a.y)))
		return point{
			x: div(new(big.Int).Add(mul(a.x, a.y), mul(a.x, a.y)), new(big.Int).Add(one, k)),
			y: div(new(big.Int).Add(mul(a.y, a.y), mul(a.x, a.x)), new(big.Int).Sub(one, k)),
		}
	}

	points := map[string]bool{}
	for _, encoded := range ed25519SmallOrderY {
		y := littleEndian(encoded[:])
		y.Mod(y, p)
		yy := mul(y, y)
		x := new(big.Int).ModSqrt(div(new(big.Int).Sub(yy, one), new(big.Int).Add(mul(d, yy), one)), p)
		if x == nil {
			t.Fatalf("%x is not on the curve", encoded)
		}

		eight := double(double(double(point{x, y})))
		if eight.x.Sign() != 0 || eight.y.Cmp(one) != 0 {
			t.Fatalf("8 * %x is not the neutral element", encoded)
		}

		points[x.String()+","+y.String()] = true
		points[new(big.Int).Mod(new(big.Int).Neg(x), p).String()+","+y.String()] = true
	}
	if len(points) != 8 {
		t.Fatalf("got %d small-order points, want 8", len(points))
	}
}

// crypto/ed25519 accepts a public key of small order and a signature whose
// point R has small order. biscuit-rust refuses both, and so must verifyEd25519.
func TestEd25519StrictVerification(t *testing.T) {
	for _, y := range ed25519SmallOrderY {
		for _, sign := range []byte{0, 0x80} {
			key := slices.Clone(y[:])
			key[31] |= sign
			for i := range 32 {
				for _, r := range ed25519SmallOrderY {
					signature := append(slices.Clone(r[:]), make([]byte, 32)...)
					if verifyEd25519(key, []byte{byte(i)}, signature) {
						t.Fatalf("verifyEd25519 accepted small-order key %x R %x", key, r)
					}
				}
			}
		}
	}
	neutral := ed25519SmallOrderY[1]
	if !ed25519.Verify(neutral[:], []byte("payload"), append(slices.Clone(neutral[:]), make([]byte, 32)...)) {
		t.Fatal("expected stdlib ed25519.Verify to accept neutral point")
	}

	// Valid key signing with neutral element as R.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	h := sha512.Sum512(priv.Seed())
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	scalar := littleEndian(h[:32])
	payload := []byte("payload")
	digest := sha512.Sum512(append(append(slices.Clone(neutral[:]), pub...), payload...))
	k := littleEndian(digest[:])
	order, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	s := new(big.Int).Mul(k, scalar)
	s.Mod(s, order)
	sBytes := s.FillBytes(make([]byte, 32))
	slices.Reverse(sBytes)
	signature := append(slices.Clone(neutral[:]), sBytes...)

	if !ed25519.Verify(pub, payload, signature) {
		t.Fatal("expected stdlib ed25519.Verify to accept small-order R")
	}
	if verifyEd25519(pub, payload, signature) {
		t.Fatal("verifyEd25519 accepted signature with small-order R")
	}
	if !verifyEd25519(pub, payload, ed25519.Sign(priv, payload)) {
		t.Fatal("verifyEd25519 rejected valid signature")
	}

	// Forged (A, a) signature under neutral public key.
	aBytes := new(big.Int).Mod(scalar, order).FillBytes(make([]byte, 32))
	slices.Reverse(aBytes)
	forged := append(slices.Clone(pub), aBytes...)
	if !ed25519.Verify(neutral[:], payload, forged) {
		t.Fatal("expected stdlib ed25519.Verify to accept forged signature under neutral key")
	}
	if verifyEd25519(neutral[:], payload, forged) {
		t.Fatal("verifyEd25519 accepted forged signature under neutral key")
	}

	// Wrong-sized keys and signatures are rejected without panicking.
	for _, size := range []int{0, 3, 31, 32, 63, 65} {
		if verifyEd25519(pub, payload, make([]byte, size)) {
			t.Fatalf("verifyEd25519 accepted signature of size %d", size)
		}
	}
	tok, err := NewBuilder(priv).Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if _, err := tok.Authorizer(ed25519.PublicKey{1, 2, 3}); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("Authorizer(short key) = %v, want %v", err, ErrInvalidKeySize)
	}
}

func TestUnmarshalProofFormat(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tok, err := NewBuilder(priv).Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	cases := []struct {
		name      string
		proof     *pb.Proof
		wantErrIs error
	}{
		{
			name:  "empty proof",
			proof: &pb.Proof{},
		},
		{
			name:      "short next secret",
			proof:     &pb.Proof{Content: &pb.Proof_NextSecret{NextSecret: []byte{1, 2, 3}}},
			wantErrIs: ErrInvalidKeySize,
		},
		{
			name:      "short final signature",
			proof:     &pb.Proof{Content: &pb.Proof_FinalSignature{FinalSignature: make([]byte, 63)}},
			wantErrIs: ErrInvalidSignatureSize,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			container := proto.Clone(tok.container).(*pb.Biscuit)
			container.Proof = tc.proof
			raw, err := proto.Marshal(container)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			_, err = Unmarshal(raw)
			if err == nil {
				t.Fatalf("Unmarshal(%s): expected error, got nil", tc.name)
			}
			if tc.wantErrIs != nil && !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("Unmarshal(%s): got %v, want %v", tc.name, err, tc.wantErrIs)
			}
		})
	}
}

// The root key id identifies the verification key for the whole token; it
// must survive attenuation and sealing.
func TestRootKeyIDSurvivesAppendAndSeal(t *testing.T) {
	_, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	b1, err := NewBuilder(privateRoot, WithRootKeyID(42)).Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	b2, err := b1.Append(rand.Reader, b1.CreateBlock().Build())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if b2.RootKeyID() == nil || *b2.RootKeyID() != 42 {
		t.Fatalf("Append RootKeyID = %v, want 42", b2.RootKeyID())
	}

	sealed, err := b2.Seal(rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if sealed.RootKeyID() == nil || *sealed.RootKeyID() != 42 {
		t.Fatalf("Seal RootKeyID = %v, want 42", sealed.RootKeyID())
	}

	raw, err := sealed.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	deser, err := Unmarshal(raw)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if deser.RootKeyID() == nil || *deser.RootKeyID() != 42 {
		t.Fatalf("Unmarshal RootKeyID = %v, want 42", deser.RootKeyID())
	}
}

// Build does not mutate a Builder or BlockBuilder, so calling Build multiple
// times works and does not alter previously built tokens.
func TestBuilderBuildDoesNotMutate(t *testing.T) {
	_, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	fact := func(name string) Fact {
		return Fact{Predicate{Name: "likes", IDs: []Term{String(name)}}}
	}
	roundTrip := func(tok *Biscuit) string {
		t.Helper()
		raw, err := tok.Serialize()
		if err != nil {
			t.Fatalf("Serialize: %v", err)
		}
		deser, err := Unmarshal(raw)
		if err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		return deser.String()
	}

	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(fact("alice")); err != nil {
		t.Fatalf("AddAuthorityFact(alice): %v", err)
	}
	first, err := builder.Build()
	if err != nil {
		t.Fatalf("first Build: %v", err)
	}
	printed := first.String()

	if err := builder.AddAuthorityFact(fact("bob")); err != nil {
		t.Fatalf("AddAuthorityFact(bob): %v", err)
	}
	second, err := builder.Build()
	if err != nil {
		t.Fatalf("second Build: %v", err)
	}
	secondText := roundTrip(second)
	if !strings.Contains(secondText, `likes("alice")`) || !strings.Contains(secondText, `likes("bob")`) {
		t.Fatalf("second token missing expected facts:\n%s", secondText)
	}
	if first.String() != printed {
		t.Fatalf("first token mutated after second Build:\ngot:\n%s\nwant:\n%s", first.String(), printed)
	}

	block := first.CreateBlock()
	if err := block.AddFact(fact("carol")); err != nil {
		t.Fatalf("block.AddFact(carol): %v", err)
	}
	appended1, err := first.Append(rand.Reader, block.Build())
	if err != nil {
		t.Fatalf("first Append: %v", err)
	}
	appended2, err := first.Append(rand.Reader, block.Build())
	if err != nil {
		t.Fatalf("second Append from same BlockBuilder: %v", err)
	}
	for i, tok := range []*Biscuit{appended1, appended2} {
		if text := roundTrip(tok); !strings.Contains(text, `likes("carol")`) {
			t.Fatalf("appended token %d missing fact:\n%s", i+1, text)
		}
	}
}
