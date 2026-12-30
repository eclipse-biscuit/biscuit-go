// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package crypto_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"testing"

	biscuitcrypto "github.com/eclipse-biscuit/biscuit-go/v2/internal/crypto"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
)

func TestNewSigVerifier(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		pub     crypto.PublicKey
		wantErr error
	}{
		{name: "ed25519", pub: edPub},
		{name: "secp256r1", pub: &p256Key.PublicKey},
		{name: "short ed25519", pub: ed25519.PublicKey{1, 2, 3}, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "nil ecdsa", pub: (*ecdsa.PublicKey)(nil), wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "ecdsa nil coords", pub: &ecdsa.PublicKey{Curve: elliptic.P256()}, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "ecdsa infinity", pub: &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(0), Y: big.NewInt(0)}, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "ecdsa off curve", pub: &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "p384 rejected", pub: &p384Key.PublicKey, wantErr: biscuitcrypto.ErrUnsupportedAlgorithm},
		{name: "unsupported type", pub: "not-a-key", wantErr: biscuitcrypto.ErrUnsupportedAlgorithm},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v, err := biscuitcrypto.NewSigVerifier(tc.pub)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("NewSigVerifier() err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewSigVerifier() unexpected err = %v", err)
			}
			if len(v.PublicKeyBytes()) == 0 {
				t.Fatal("PublicKeyBytes() returned empty")
			}
		})
	}
}

func TestNewSigner(t *testing.T) {
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	mismatched := &ecdsa.PrivateKey{PublicKey: otherP256.PublicKey, D: new(big.Int).Set(p256Key.D)}
	zeroD := &ecdsa.PrivateKey{PublicKey: p256Key.PublicKey, D: big.NewInt(0)}
	overflowD := &ecdsa.PrivateKey{PublicKey: p256Key.PublicKey, D: new(big.Int).Set(elliptic.P256().Params().N)}
	nilCoords := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()}, D: new(big.Int).Set(p256Key.D)}

	tests := []struct {
		name    string
		signer  crypto.Signer
		wantAlg pb.PublicKey_Algorithm
		wantErr error
	}{
		{name: "ed25519", signer: edPriv, wantAlg: pb.PublicKey_Ed25519},
		{name: "secp256r1", signer: p256Key, wantAlg: pb.PublicKey_SECP256R1},
		{name: "short ed25519", signer: ed25519.PrivateKey{1, 2}, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "nil ecdsa", signer: (*ecdsa.PrivateKey)(nil), wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "ecdsa nil coords", signer: nilCoords, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "ecdsa zero scalar", signer: zeroD, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "ecdsa scalar >= N", signer: overflowD, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "ecdsa mismatched pub", signer: mismatched, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "p384 rejected", signer: p384Key, wantErr: biscuitcrypto.ErrUnsupportedAlgorithm},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := biscuitcrypto.NewSigner(tc.signer)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("NewSigner() err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewSigner() unexpected err = %v", err)
			}
			if got.Algorithm() != tc.wantAlg {
				t.Fatalf("Algorithm() = %v, want %v", got.Algorithm(), tc.wantAlg)
			}
		})
	}
}

func TestAlgorithmsRoundTrip(t *testing.T) {
	algs := []pb.PublicKey_Algorithm{
		pb.PublicKey_Ed25519,
		pb.PublicKey_SECP256R1,
	}

	for _, alg := range algs {
		t.Run(alg.String(), func(t *testing.T) {
			pub, priv, err := biscuitcrypto.GenerateKey(alg, rand.Reader)
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}

			signer, err := biscuitcrypto.NewSignerFromPB(alg, priv)
			if err != nil {
				t.Fatalf("NewSignerFromPB: %v", err)
			}
			verifier, err := biscuitcrypto.NewVerifierFromPB(alg, pub)
			if err != nil {
				t.Fatalf("NewVerifierFromPB: %v", err)
			}
			if verifier.Algorithm() != alg || len(verifier.PublicKeyBytes()) != len(pub) {
				t.Fatalf("verifier metadata = (%v, len %d), want (%v, len %d)", verifier.Algorithm(), len(verifier.PublicKeyBytes()), alg, len(pub))
			}

			if err := verifier.Matches(signer); err != nil {
				t.Fatalf("Matches: %v", err)
			}
			pkProto, err := signer.PublicKeyProto()
			if err != nil || pkProto.GetAlgorithm() != alg || len(pkProto.GetKey()) != len(pub) {
				t.Fatalf("PublicKeyProto() = (%v, %v)", pkProto, err)
			}

			payload := []byte("biscuit test payload")
			sig, err := signer.Sign(payload)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := verifier.Verify(payload, sig); err != nil {
				t.Fatalf("Verify valid: %v", err)
			}
			if err := verifier.Verify([]byte("wrong"), sig); !errors.Is(err, biscuitcrypto.ErrInvalidSignature) {
				t.Fatalf("Verify tampered = %v, want %v", err, biscuitcrypto.ErrInvalidSignature)
			}

			otherPub, _, err := biscuitcrypto.GenerateKey(alg, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			otherVerifier, err := biscuitcrypto.NewVerifierFromPB(alg, otherPub)
			if err != nil {
				t.Fatal(err)
			}
			if err := otherVerifier.Matches(signer); err == nil {
				t.Fatal("Matches accepted different key")
			}
		})
	}

	unknown := pb.PublicKey_Algorithm(99)
	if _, _, err := biscuitcrypto.GenerateKey(unknown, rand.Reader); !errors.Is(err, biscuitcrypto.ErrUnsupportedAlgorithm) {
		t.Fatalf("GenerateKey(unknown) = %v, want %v", err, biscuitcrypto.ErrUnsupportedAlgorithm)
	}
	if _, err := biscuitcrypto.NewSignerFromPB(unknown, nil); !errors.Is(err, biscuitcrypto.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewSignerFromPB(unknown) = %v, want %v", err, biscuitcrypto.ErrUnsupportedAlgorithm)
	}
	if _, err := biscuitcrypto.NewVerifierFromPB(unknown, nil); !errors.Is(err, biscuitcrypto.ErrUnsupportedAlgorithm) {
		t.Fatalf("NewVerifierFromPB(unknown) = %v, want %v", err, biscuitcrypto.ErrUnsupportedAlgorithm)
	}
	if _, err := biscuitcrypto.NewVerifierFromPB(pb.PublicKey_Ed25519, []byte{1}); !errors.Is(err, biscuitcrypto.ErrInvalidKeySize) {
		t.Fatalf("NewVerifierFromPB(short ed25519) = %v, want %v", err, biscuitcrypto.ErrInvalidKeySize)
	}
	if _, err := biscuitcrypto.NewVerifierFromPB(pb.PublicKey_SECP256R1, []byte{1}); !errors.Is(err, biscuitcrypto.ErrInvalidKeySize) {
		t.Fatalf("NewVerifierFromPB(short secp256r1) = %v, want %v", err, biscuitcrypto.ErrInvalidKeySize)
	}
}

func TestVerifyEd25519RejectsSmallOrder(t *testing.T) {
	smallOrder := make(ed25519.PublicKey, ed25519.PublicKeySize)
	sig := make([]byte, ed25519.SignatureSize)
	if biscuitcrypto.VerifyEd25519(smallOrder, []byte("msg"), sig) {
		t.Fatal("VerifyEd25519 accepted small-order key")
	}
}

type wrappedSigner struct {
	inner crypto.Signer
}

func (w wrappedSigner) Public() crypto.PublicKey { return w.inner.Public() }
func (w wrappedSigner) Sign(rng io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return w.inner.Sign(rng, digest, opts)
}

func TestNewSignerOpaqueAndPointerEd25519(t *testing.T) {
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	valid := []struct {
		name   string
		signer crypto.Signer
		pub    crypto.PublicKey
		alg    pb.PublicKey_Algorithm
	}{
		{name: "pointer ed25519", signer: &edPriv, pub: edPub, alg: pb.PublicKey_Ed25519},
		{name: "opaque ed25519", signer: wrappedSigner{edPriv}, pub: edPub, alg: pb.PublicKey_Ed25519},
		{name: "opaque p256", signer: wrappedSigner{p256Priv}, pub: &p256Priv.PublicKey, alg: pb.PublicKey_SECP256R1},
	}

	payload := []byte("opaque signer payload")
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			s, err := biscuitcrypto.NewSigner(tc.signer)
			if err != nil {
				t.Fatalf("NewSigner(%s) err = %v", tc.name, err)
			}
			if s.Algorithm() != tc.alg {
				t.Fatalf("Algorithm() = %v, want %v", s.Algorithm(), tc.alg)
			}
			sig, err := s.Sign(payload)
			if err != nil {
				t.Fatalf("Sign() err = %v", err)
			}
			v, err := biscuitcrypto.NewSigVerifier(tc.pub)
			if err != nil {
				t.Fatalf("NewSigVerifier() err = %v", err)
			}
			if err := v.Verify(payload, sig); err != nil {
				t.Fatalf("Verify() err = %v", err)
			}
			if err := v.Matches(s); err != nil {
				t.Fatalf("Matches() err = %v", err)
			}
		})
	}

	badEd := append(ed25519.PrivateKey(nil), edPriv...)
	badEd[len(badEd)-1] ^= 0x01
	var nilEd *ed25519.PrivateKey
	invalid := []struct {
		name    string
		signer  crypto.Signer
		wantErr error
	}{
		{name: "nil signer", signer: nil, wantErr: biscuitcrypto.ErrUnsupportedAlgorithm},
		{name: "nil ed25519 ptr", signer: nilEd, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "inconsistent ed25519 value", signer: badEd, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "inconsistent ed25519 ptr", signer: &badEd, wantErr: biscuitcrypto.ErrInvalidKeySize},
		{name: "opaque p384", signer: wrappedSigner{p384Priv}, wantErr: biscuitcrypto.ErrUnsupportedAlgorithm},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := biscuitcrypto.NewSigner(tc.signer); !errors.Is(err, tc.wantErr) {
				t.Fatalf("NewSigner(%s) err = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}

	// Mutating the caller's Ed25519 key slice after NewSigner must not affect signing.
	callerKey := append(ed25519.PrivateKey(nil), edPriv...)
	s, err := biscuitcrypto.NewSigner(callerKey)
	if err != nil {
		t.Fatalf("NewSigner(callerKey) err = %v", err)
	}
	clear(callerKey)
	sig, err := s.Sign(payload)
	if err != nil {
		t.Fatalf("Sign() after caller key mutation err = %v", err)
	}
	v, err := biscuitcrypto.NewSigVerifier(edPub)
	if err != nil {
		t.Fatalf("NewSigVerifier() err = %v", err)
	}
	if err := v.Verify(payload, sig); err != nil {
		t.Fatalf("Verify() after caller key mutation err = %v", err)
	}
}
