// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
)

func parseP256PublicKey(pub *ecdsa.PublicKey) (*ecdsa.PublicKey, error) {
	if pub == nil {
		return nil, ErrInvalidKeySize
	}
	if pub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: ecdsa key must use P-256", ErrUnsupportedAlgorithm)
	}
	if pub.X == nil || pub.Y == nil {
		return nil, ErrInvalidKeySize
	}
	raw, err := pub.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKeySize, err)
	}
	parsed, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKeySize, err)
	}
	return parsed, nil
}

func parseP256PrivateKey(priv *ecdsa.PrivateKey) (*ecdsa.PrivateKey, error) {
	if priv == nil {
		return nil, ErrInvalidKeySize
	}
	if priv.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: ecdsa key must use P-256", ErrUnsupportedAlgorithm)
	}
	if priv.D == nil || priv.X == nil || priv.Y == nil {
		return nil, ErrInvalidKeySize
	}
	raw, err := priv.Bytes()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKeySize, err)
	}
	parsed, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKeySize, err)
	}
	if !parsed.PublicKey.Equal(&priv.PublicKey) {
		return nil, fmt.Errorf("%w: public key does not match private key", ErrInvalidKeySize)
	}
	return parsed, nil
}

type SECP256R1Signer struct {
	private *ecdsa.PrivateKey
}

func (s SECP256R1Signer) Sign(payload []byte) ([]byte, error) {
	digest := sha256.Sum256(payload)
	return ecdsa.SignASN1(rand.Reader, s.private, digest[:])
}

func (s SECP256R1Signer) Algorithm() pb.PublicKey_Algorithm {
	return pb.PublicKey_SECP256R1
}

func (s SECP256R1Signer) PublicKeyProto() (*pb.PublicKey, error) {
	public := elliptic.MarshalCompressed(elliptic.P256(), s.private.X, s.private.Y)
	return &pb.PublicKey{
		Algorithm: pb.PublicKey_SECP256R1.Enum(),
		Key:       public,
	}, nil
}

type SECP256R1Verifier struct {
	public ecdsa.PublicKey
}

func (s SECP256R1Verifier) Algorithm() pb.PublicKey_Algorithm {
	return pb.PublicKey_SECP256R1
}

func (s SECP256R1Verifier) PublicKeyBytes() []byte {
	return elliptic.MarshalCompressed(elliptic.P256(), s.public.X, s.public.Y)
}

func (s SECP256R1Verifier) Verify(payload, signature []byte) error {
	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(&s.public, digest[:], signature) {
		return ErrInvalidSignature
	}
	return nil
}

func (s SECP256R1Verifier) Matches(signer Signer) error {
	if signer == nil || signer.Algorithm() != pb.PublicKey_SECP256R1 {
		return errors.New("signer is not secp256r1")
	}
	pk, err := signer.PublicKeyProto()
	if err != nil {
		return err
	}
	if !bytes.Equal(s.PublicKeyBytes(), pk.GetKey()) {
		return errors.New("signer public key mismatch")
	}
	return nil
}
