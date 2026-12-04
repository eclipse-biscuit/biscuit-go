// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	stdcrypto "crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2/internal/crypto"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// A token built from an ECDSA root key, appended, sealed and verified.
func TestBiscuitSecp256r1(t *testing.T) {
	privateRoot, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	builder := NewBuilderWithSigner(privateRoot)
	require.NoError(t, builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "right", IDs: []Term{String("/a/file1"), String("read")}},
	}))
	b1, err := builder.Build()
	require.NoError(t, err)

	b1deser, err := Unmarshal(mustSerialize(t, b1))
	require.NoError(t, err)

	// Non-Ed25519 keys require the v1 signature payload.
	require.EqualValues(t, 1, b1deser.container.Authority.GetVersion())
	require.Equal(t, pb.PublicKey_SECP256R1, b1deser.container.Authority.GetNextKey().GetAlgorithm())

	block := b1deser.CreateBlock()
	require.NoError(t, block.AddFact(Fact{Predicate: Predicate{Name: "appended", IDs: []Term{Integer(1)}}}))
	b2, err := b1deser.Append(rand.Reader, block.Build())
	require.NoError(t, err)

	b2deser, err := Unmarshal(mustSerialize(t, b2))
	require.NoError(t, err)
	_, err = b2deser.AuthorizerFrom(RootKey(&privateRoot.PublicKey))
	require.NoError(t, err)

	sealed, err := b2deser.Seal(rand.Reader)
	require.NoError(t, err)
	sealedDeser, err := Unmarshal(mustSerialize(t, sealed))
	require.NoError(t, err)
	_, err = sealedDeser.AuthorizerFrom(RootKey(&privateRoot.PublicKey))
	require.NoError(t, err)

	otherRoot, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, err = b2deser.AuthorizerFrom(RootKey(&otherRoot.PublicKey))
	require.ErrorIs(t, err, ErrInvalidSignature)

	// An ECDSA signature does not have the size of an Ed25519 signature.
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	_, err = b2deser.AuthorizerFrom(RootKey(edPub))
	require.ErrorIs(t, err, ErrInvalidSignatureSize)
}

// The key that signs a block is the next key of the block before it, or the
// root key: it can use another algorithm than the next key of the block.
// biscuit-rust makes such tokens: the blocks it appends have an Ed25519 key,
// also when the root key is ECDSA.
func TestUnmarshalMixedAlgorithms(t *testing.T) {
	privateRoot, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootSigner, err := crypto.NewSigner(privateRoot)
	require.NoError(t, err)
	_, edPrivate, _ := ed25519.GenerateKey(rand.Reader)
	edSigner, err := crypto.NewSigner(edPrivate)
	require.NoError(t, err)

	block, err := proto.Marshal(&pb.Block{Version: proto.Uint32(MinSchemaVersion)})
	require.NoError(t, err)

	// sign makes a token with one block signed by signer, with a next key of
	// the other algorithm.
	sign := func(signer crypto.Signer, next pb.PublicKey_Algorithm) *pb.Biscuit {
		signed, proof, err := signBlock(signer, next, block, MinSchemaVersion, nil, nil, rand.Reader)
		require.NoError(t, err)
		return &pb.Biscuit{Authority: signed, Proof: proof}
	}
	unmarshal := func(container *pb.Biscuit) (*Biscuit, error) {
		serialized, err := proto.Marshal(container)
		require.NoError(t, err)
		return Unmarshal(serialized)
	}

	t.Run("ECDSA root key, Ed25519 next key", func(t *testing.T) {
		token, err := unmarshal(sign(rootSigner, pb.PublicKey_Ed25519))
		require.NoError(t, err)
		_, err = token.AuthorizerFrom(RootKey(&privateRoot.PublicKey))
		require.NoError(t, err)

		// The Ed25519 next key signs the block after it, and a signature of
		// that key has a fixed size.
		appended, err := token.Append(rand.Reader, token.CreateBlock().Build())
		require.NoError(t, err)
		_, err = unmarshal(appended.container)
		require.NoError(t, err)
		appended.container.Blocks[0].Signature = appended.container.Blocks[0].Signature[:63]
		_, err = unmarshal(appended.container)
		require.ErrorIs(t, err, ErrInvalidSignatureSize)
	})

	t.Run("Ed25519 root key, ECDSA next key", func(t *testing.T) {
		container := sign(edSigner, pb.PublicKey_SECP256R1)
		token, err := unmarshal(container)
		require.NoError(t, err)
		_, err = token.AuthorizerFrom(RootKey(edPrivate.Public()))
		require.NoError(t, err)

		// The root key is not known when the token is read: the size of the
		// signature of the authority block is checked with the signature.
		container.Authority.Signature = container.Authority.Signature[:63]
		token, err = unmarshal(container)
		require.NoError(t, err)
		_, err = token.AuthorizerFrom(RootKey(edPrivate.Public()))
		require.ErrorIs(t, err, ErrInvalidSignatureSize)
	})
}

// Ed25519-only tokens keep the v0 payload, so they are byte compatible with
// tokens produced before signature payload v1 existed.
func TestBiscuitSignatureVersionEd25519(t *testing.T) {
	_, privateRoot, _ := ed25519.GenerateKey(rand.Reader)
	b1, err := NewBuilder(privateRoot).Build()
	require.NoError(t, err)
	require.EqualValues(t, 0, b1.container.Authority.GetVersion())

	b2, err := b1.Append(rand.Reader, b1.CreateBlock().Build())
	require.NoError(t, err)
	require.EqualValues(t, 0, b2.container.Blocks[0].GetVersion())
}

func TestBuilderUnsupportedRootKey(t *testing.T) {
	_, err := NewBuilderWithSigner(nil).Build()
	require.ErrorIs(t, err, ErrUnsupportedAlgorithm)

	_, err = NewBuilderWithSigner(&ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}}).Build()
	if !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("malformed P-256 root key: got %v, want %v", err, ErrInvalidKeySize)
	}

	if _, err := PublicKeyFrom(&ecdsa.PublicKey{Curve: elliptic.P256()}); !errors.Is(err, ErrInvalidKeySize) {
		t.Fatalf("malformed P-256 public key: got %v, want %v", err, ErrInvalidKeySize)
	}
}

func TestAuthorizerFromTypedNilECDSAKey(t *testing.T) {
	privateRoot, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	token, err := NewBuilderWithSigner(privateRoot).Build()
	if err != nil {
		t.Fatalf("build token: %v", err)
	}

	var nilECDSA *ecdsa.PublicKey
	_, err = token.AuthorizerFrom(func(*uint32) (stdcrypto.PublicKey, error) {
		return nilECDSA, nil
	})
	if !errors.Is(err, ErrNoPublicKeyAvailable) {
		t.Fatalf("typed nil *ecdsa.PublicKey: got %v, want %v", err, ErrNoPublicKeyAvailable)
	}
}

func TestUnmarshalProofFormat(t *testing.T) {
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	edToken, err := NewBuilder(edPriv).Build()
	if err != nil {
		t.Fatalf("build ed25519 token: %v", err)
	}

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p256 key: %v", err)
	}
	ecToken, err := NewBuilderWithSigner(ecPriv).Build()
	if err != nil {
		t.Fatalf("build p256 token: %v", err)
	}

	cases := []struct {
		name      string
		base      *pb.Biscuit
		proof     *pb.Proof
		wantErrIs error
	}{
		{
			name:  "empty proof",
			base:  edToken.container,
			proof: &pb.Proof{},
		},
		{
			name:      "short ed25519 next secret",
			base:      edToken.container,
			proof:     &pb.Proof{Content: &pb.Proof_NextSecret{NextSecret: []byte{1, 2, 3}}},
			wantErrIs: ErrInvalidKeySize,
		},
		{
			name:      "short ed25519 final signature",
			base:      edToken.container,
			proof:     &pb.Proof{Content: &pb.Proof_FinalSignature{FinalSignature: make([]byte, 63)}},
			wantErrIs: ErrInvalidSignatureSize,
		},
		{
			name:      "zero p256 next secret",
			base:      ecToken.container,
			proof:     &pb.Proof{Content: &pb.Proof_NextSecret{NextSecret: make([]byte, 32)}},
			wantErrIs: ErrInvalidKeySize,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			container := proto.Clone(tc.base).(*pb.Biscuit)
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

// Each block verifies with the previous block's key; a tampered previous
// signature breaks a v1 block even when its own signature is intact.
func TestBiscuitV1PreviousSignatureBinding(t *testing.T) {
	privateRoot, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	b1, err := NewBuilderWithSigner(privateRoot).Build()
	require.NoError(t, err)
	b2, err := b1.Append(rand.Reader, b1.CreateBlock().Build())
	require.NoError(t, err)

	_, err = b2.AuthorizerFrom(RootKey(&privateRoot.PublicKey))
	require.NoError(t, err)

	// Re-sign the authority with the root key over the same content: the
	// signature stays valid on its own, but block 1 bound the old one.
	authority := b2.container.Authority
	rootSigner, err := crypto.NewSigner(privateRoot)
	require.NoError(t, err)
	resigned, err := rootSigner.Sign(blockSignaturePayload(authority, nil))
	require.NoError(t, err)
	require.NotEqual(t, authority.Signature, resigned)
	authority.Signature = resigned

	_, err = b2.AuthorizerFrom(RootKey(&privateRoot.PublicKey))
	require.ErrorIs(t, err, ErrInvalidSignature)
}

func mustSerialize(t *testing.T, b *Biscuit) []byte {
	t.Helper()
	ser, err := b.Serialize()
	require.NoError(t, err)
	return ser
}
