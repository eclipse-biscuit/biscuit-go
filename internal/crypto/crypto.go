// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
)

var (
	// ErrInvalidSignature is returned when a block or proof signature fails verification.
	ErrInvalidSignature = errors.New("biscuit: invalid signature")
	// ErrInvalidKeySize is returned when a public or private key has an invalid size or value.
	ErrInvalidKeySize = errors.New("biscuit: invalid key size")
	// ErrUnsupportedAlgorithm is returned for an unknown or unsupported signature algorithm.
	ErrUnsupportedAlgorithm = errors.New("biscuit: unsupported signature algorithm")
)

// Verifier verifies block signatures for a single key algorithm.
type Verifier interface {
	Verify(payload, signature []byte) error
	Matches(signer Signer) error
	Algorithm() pb.PublicKey_Algorithm
	PublicKeyBytes() []byte
}

// Signer signs block payloads for a single key algorithm.
type Signer interface {
	// Sign signs the raw payload, computing a digest first if the algorithm requires one.
	Sign(payload []byte) ([]byte, error)
	Algorithm() pb.PublicKey_Algorithm
	PublicKeyProto() (*pb.PublicKey, error)
}

func NewSignerFromPB(alg pb.PublicKey_Algorithm, rawPrivateKey []byte) (Signer, error) {
	switch alg {
	case pb.PublicKey_Ed25519:
		if len(rawPrivateKey) != ed25519.SeedSize {
			return nil, ErrInvalidKeySize
		}
		return &ED25519Signer{private: ed25519.NewKeyFromSeed(rawPrivateKey)}, nil

	case pb.PublicKey_SECP256R1:
		priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), rawPrivateKey)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidKeySize, err)
		}
		return &SECP256R1Signer{private: priv}, nil

	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

func NewSigner(signer crypto.Signer) (Signer, error) {
	if signer == nil {
		return nil, fmt.Errorf("%w: nil signer", ErrUnsupportedAlgorithm)
	}
	switch cs := signer.(type) {
	case ed25519.PrivateKey:
		priv, err := parseEd25519PrivateKey(cs)
		if err != nil {
			return nil, err
		}
		return &ED25519Signer{private: priv}, nil

	case *ed25519.PrivateKey:
		if cs == nil {
			return nil, ErrInvalidKeySize
		}
		priv, err := parseEd25519PrivateKey(*cs)
		if err != nil {
			return nil, err
		}
		return &ED25519Signer{private: priv}, nil

	case *ecdsa.PrivateKey:
		priv, err := parseP256PrivateKey(cs)
		if err != nil {
			return nil, err
		}
		return &SECP256R1Signer{private: priv}, nil
	}

	// Support opaque crypto.Signer implementations (HSM, KMS, custom wrappers)
	// by inspecting the public key type.
	switch pub := signer.Public().(type) {
	case ed25519.PublicKey:
		if len(pub) != ed25519.PublicKeySize {
			return nil, ErrInvalidKeySize
		}
		return &opaqueSigner{
			signer: signer,
			alg:    pb.PublicKey_Ed25519,
			pubKey: slices.Clone(pub),
		}, nil

	case *ecdsa.PublicKey:
		parsed, err := parseP256PublicKey(pub)
		if err != nil {
			return nil, err
		}
		return &opaqueSigner{
			signer: signer,
			alg:    pb.PublicKey_SECP256R1,
			pubKey: elliptic.MarshalCompressed(elliptic.P256(), parsed.X, parsed.Y),
		}, nil

	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedAlgorithm, signer)
	}
}

type opaqueSigner struct {
	signer crypto.Signer
	alg    pb.PublicKey_Algorithm
	pubKey []byte
}

func (s *opaqueSigner) Sign(payload []byte) ([]byte, error) {
	switch s.alg {
	case pb.PublicKey_Ed25519:
		return s.signer.Sign(rand.Reader, payload, crypto.Hash(0))
	case pb.PublicKey_SECP256R1:
		digest := sha256.Sum256(payload)
		return s.signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, s.alg)
	}
}

func (s *opaqueSigner) Algorithm() pb.PublicKey_Algorithm {
	return s.alg
}

func (s *opaqueSigner) PublicKeyProto() (*pb.PublicKey, error) {
	alg := s.alg
	return &pb.PublicKey{
		Algorithm: &alg,
		Key:       slices.Clone(s.pubKey),
	}, nil
}

// GenerateKey generates a fresh ephemeral key pair for alg in the spec's wire
// encoding (compressed SEC1 public key and 32-byte raw scalar for SECP256R1;
// 32-byte public key and 32-byte seed for Ed25519).
func GenerateKey(alg pb.PublicKey_Algorithm, rng io.Reader) (pub, priv []byte, err error) {
	switch alg {
	case pb.PublicKey_Ed25519:
		edPub, edPriv, err := ed25519.GenerateKey(rng)
		if err != nil {
			return nil, nil, err
		}
		return edPub, edPriv.Seed(), nil

	case pb.PublicKey_SECP256R1:
		p256 := elliptic.P256()
		ecPriv, err := ecdsa.GenerateKey(p256, rng)
		if err != nil {
			return nil, nil, err
		}
		rawPriv, err := ecPriv.Bytes()
		if err != nil {
			return nil, nil, err
		}
		rawPub := elliptic.MarshalCompressed(p256, ecPriv.X, ecPriv.Y)
		return rawPub, rawPriv, nil

	default:
		return nil, nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

func NewVerifierFromPB(alg pb.PublicKey_Algorithm, rawPublicKey []byte) (Verifier, error) {
	switch alg {
	case pb.PublicKey_Ed25519:
		if len(rawPublicKey) != ed25519.PublicKeySize {
			return nil, ErrInvalidKeySize
		}
		return NewED25519Verifier(rawPublicKey), nil

	case pb.PublicKey_SECP256R1:
		p256 := elliptic.P256()
		pubX, pubY := elliptic.UnmarshalCompressed(p256, rawPublicKey)
		if pubX == nil {
			return nil, ErrInvalidKeySize
		}
		return &SECP256R1Verifier{public: ecdsa.PublicKey{
			Curve: p256,
			X:     pubX,
			Y:     pubY,
		}}, nil

	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

// NewSigVerifier returns a Verifier wrapping a standard library public key
// (ed25519.PublicKey or P-256 *ecdsa.PublicKey).
func NewSigVerifier(public crypto.PublicKey) (Verifier, error) {
	switch pub := public.(type) {
	case ed25519.PublicKey:
		if len(pub) != ed25519.PublicKeySize {
			return nil, ErrInvalidKeySize
		}
		return NewED25519Verifier(pub), nil

	case *ecdsa.PublicKey:
		parsed, err := parseP256PublicKey(pub)
		if err != nil {
			return nil, err
		}
		return &SECP256R1Verifier{public: *parsed}, nil

	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedAlgorithm, public)
	}
}
