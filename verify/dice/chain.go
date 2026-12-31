// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package dice

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/veraison/go-cose"
)

const (
	// maxDiceCertChainLen bounds the number of certificates accepted in a single
	// x5bag / x5chain to protect against excessive memory/CPU use on untrusted inputs
	// while comfortably accommodating multi-socket and bound-device bags.
	// TODO: Confirm the expected maximum DICE certificate bag size with Intel
	// and update this bound accordingly.
	maxDiceCertChainLen = 512
)

var (
	// TCG DICE X.509 extension OIDs that may be marked critical.
	// See TCG DICE Concise Evidence Binding / Attestation Architecture specifications.
	oidTCGDICEMultiTcbInfo             = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 5}
	oidTCGDICEConceptualMessageWrapper = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 9}

	// TCG DICE Extended Key Usage OIDs for attestation signing leaf certificates.
	// TODO: Confirm whether finalized DICE leaf certificates use
	// tcg-dice-kp-attestInit (.100.8) or tcg-dice-kp-attestLoc (.100.9).
	oidTCGDICEKpAttestInit = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 100, 8}
	oidTCGDICEKpAttestLoc  = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 100, 9}
)

func parseAndValidateCerts(certChainDER [][]byte) ([]*x509.Certificate, error) {
	if len(certChainDER) > maxDiceCertChainLen {
		return nil, fmt.Errorf("%w: got %d certificates, max %d", ErrCertChainTooLarge, len(certChainDER), maxDiceCertChainLen)
	}

	certs := make([]*x509.Certificate, 0, len(certChainDER))
	for i, der := range certChainDER {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: index %d: %v", ErrCertParse, i, err)
		}
		if err := processCriticalExtensions(cert); err != nil {
			return nil, fmt.Errorf("certificate index %d (%s): %w", i, cert.Subject.CommonName, err)
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// selectLeafCertBySignature identifies the first non-CA certificate in certs
// whose public key cryptographically verifies the COSE_Sign1 signature of msg.
// Per RFC 9360, an unprotected x5bag may contain duplicate or unrelated
// certificates, so duplicate leaf certificates are allowed and the selected
// leaf is subsequently validated by verifyCertificateChain.
// The signing algorithm in alg has already been validated by
// abi.DiceQuoteToCOSESign1.
//
// TODO: Add custom verifier dispatch for ESP384 (COSE algorithm ID -51) or
// ML-DSA-87 (COSE algorithm ID -50) if algorithms not natively supported by
// go-cose are introduced in the future.
func selectLeafCertBySignature(certs []*x509.Certificate, msg *cose.Sign1Message, alg int64) (*x509.Certificate, error) {
	var nonCA []*x509.Certificate
	for _, cert := range certs {
		if !cert.IsCA {
			nonCA = append(nonCA, cert)
		}
	}
	if len(nonCA) == 0 {
		return nil, ErrLeafCertNotFound
	}

	coseAlg := cose.Algorithm(alg)
	for _, cert := range nonCA {
		verifier, err := cose.NewVerifier(coseAlg, cert.PublicKey)
		if err != nil {
			continue
		}
		if err := msg.Verify(nil, verifier); err == nil {
			return cert, nil
		}
	}
	return nil, ErrSignatureInvalid
}

func verifyCertificateChain(certs []*x509.Certificate, leafCert *x509.Certificate, trustedRoots *x509.CertPool, now time.Time) ([]*x509.Certificate, error) {
	if err := validateLeafCertUsage(leafCert); err != nil {
		return nil, err
	}

	roots, err := buildRootPool(trustedRoots)
	if err != nil {
		return nil, err
	}
	intermediates := buildIntermediatePool(certs, leafCert)

	verifyOpts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		// TCG DICE certificates carry custom EKU OIDs (2.23.133.5.4.100.*) in
		// UnknownExtKeyUsage rather than standard TLS EKUs. Use ExtKeyUsageAny
		// here and enforce DICE EKU requirements explicitly via validateLeafCertUsage.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}

	chains, err := leafCert.Verify(verifyOpts)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCertChainVerify, err)
	}
	if len(chains[0]) < 2 {
		return nil, fmt.Errorf("%w: verified chain has fewer than 2 certificates", ErrCertChainVerify)
	}

	verifiedChain := chains[0]
	if err := validateVerifiedChainProfile(verifiedChain); err != nil {
		return nil, err
	}
	return verifiedChain, nil
}

// processCriticalExtensions verifies that all critical extensions not natively
// handled by crypto/x509 belong to the recognized TCG DICE extension allowlist
// and have well-formed DER structure, then removes only those handled OIDs from
// cert.UnhandledCriticalExtensions so x509.Certificate.Verify can proceed.
func processCriticalExtensions(cert *x509.Certificate) error {
	if len(cert.UnhandledCriticalExtensions) == 0 {
		return nil
	}

	for _, oid := range cert.UnhandledCriticalExtensions {
		if !isRecognizedDiceCriticalExt(oid) {
			return fmt.Errorf("%w: OID %s", ErrUnhandledCriticalExt, oid.String())
		}
		extVal, found := findExtensionValue(cert.Extensions, oid)
		if !found || len(extVal) == 0 {
			return fmt.Errorf("%w: missing value for OID %s", ErrCriticalExtInvalid, oid.String())
		}
		if err := validateDERSequence(extVal); err != nil {
			return fmt.Errorf("%w: OID %s: %v", ErrCriticalExtInvalid, oid.String(), err)
		}
	}

	cert.UnhandledCriticalExtensions = nil
	return nil
}

func isRecognizedDiceCriticalExt(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(oidTCGDICEMultiTcbInfo) || oid.Equal(oidTCGDICEConceptualMessageWrapper)
}

func findExtensionValue(exts []pkix.Extension, oid asn1.ObjectIdentifier) ([]byte, bool) {
	for _, ext := range exts {
		if ext.Id.Equal(oid) {
			return ext.Value, true
		}
	}
	return nil, false
}

func unmarshalASN1Exact(b []byte, val any) error {
	rest, err := asn1.Unmarshal(b, val)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("trailing bytes (%d) after ASN.1 value", len(rest))
	}
	return nil
}

func validateDERSequence(b []byte) error {
	var raw asn1.RawValue
	if err := unmarshalASN1Exact(b, &raw); err != nil {
		return err
	}
	if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence || !raw.IsCompound {
		return fmt.Errorf("expected ASN.1 SEQUENCE, got class=%d tag=%d compound=%v", raw.Class, raw.Tag, raw.IsCompound)
	}
	return nil
}

func validateLeafCertUsage(cert *x509.Certificate) error {
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("%w: leaf certificate missing digitalSignature key usage", ErrCertInvalidKeyUsage)
	}
	if cert.KeyUsage&x509.KeyUsageCertSign != 0 {
		return fmt.Errorf("%w: leaf certificate must not have keyCertSign key usage", ErrCertInvalidKeyUsage)
	}
	if !hasDiceAttestationEKU(cert) {
		return fmt.Errorf("%w: subject %q", ErrCertInvalidExtKeyUsage, cert.Subject.CommonName)
	}
	return nil
}

func hasDiceAttestationEKU(cert *x509.Certificate) bool {
	for _, oid := range cert.UnknownExtKeyUsage {
		if oid.Equal(oidTCGDICEKpAttestInit) || oid.Equal(oidTCGDICEKpAttestLoc) {
			return true
		}
	}
	return false
}

func buildRootPool(trustedRoots *x509.CertPool) (*x509.CertPool, error) {
	if trustedRoots != nil {
		return trustedRoots, nil
	}
	if trustedDiceRootCertificate == nil {
		return nil, ErrRootCertUnavailable
	}
	roots := x509.NewCertPool()
	roots.AddCert(trustedDiceRootCertificate)
	return roots, nil
}

func buildIntermediatePool(certs []*x509.Certificate, leaf *x509.Certificate) *x509.CertPool {
	intermediates := x509.NewCertPool()
	for _, cert := range certs {
		if cert == leaf || !cert.IsCA {
			continue
		}
		// Never treat self-signed certificates from the untrusted quote bag as intermediates.
		if isSelfSignedCert(cert) {
			continue
		}
		intermediates.AddCert(cert)
	}
	return intermediates
}

func isSelfSignedCert(cert *x509.Certificate) bool {
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignatureFrom(cert) == nil
}

func validateVerifiedChainProfile(chain []*x509.Certificate) error {
	for i, cert := range chain {
		if err := validateCertCryptoProfile(cert); err != nil {
			return fmt.Errorf("verified chain[%d] (%s): %w", i, cert.Subject.CommonName, err)
		}
	}
	return nil
}

// validateCertCryptoProfile enforces the cryptographic strength requirements for
// DICE certificates (currently ECDSA P-384 with SHA-384).
//
// TODO: Extend this check when additional DICE signing profiles (such as
// post-quantum algorithms like ML-DSA-87) are introduced.
func validateCertCryptoProfile(cert *x509.Certificate) error {
	if cert.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		return fmt.Errorf("%w: got %s, expected %s", ErrCertInvalidSigAlg, cert.SignatureAlgorithm, x509.ECDSAWithSHA384)
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("%w: expected ECDSA public key, got %T", ErrCertInvalidKey, cert.PublicKey)
	}
	ecdhPub, err := pub.ECDH()
	if err != nil {
		return fmt.Errorf("%w: invalid ECDSA public key: %v", ErrCertInvalidKey, err)
	}
	if ecdhPub.Curve() != ecdh.P384() {
		return fmt.Errorf("%w: expected P-384 curve, got %s", ErrCertInvalidKey, ecdhPub.Curve())
	}
	return nil
}
