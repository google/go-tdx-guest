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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/go-tdx-guest/abi"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/veraison/go-cose"
	"google.golang.org/protobuf/proto"
)

const (
	// Source: Intel Trusted Services Certificates Infrastructure (TSCI) DICE Root CA certificate:
	// https://tsci.intel.com/content/DICE/RootCA/DCP_DICE_Global_Root_CA.cer
	// The Common Name and SHA-256 fingerprint can be verified with:
	//   openssl x509 -in DCP_DICE_Global_Root_CA.cer -inform DER -noout -subject -fingerprint -sha256
	expectedDiceRootCN     = "DCP DICE Global Root CA"
	expectedDiceRootSHA256 = "8031cd5e07d49be7f308900ef1775145cde8d264d385450038f2e82904d5c907"

	testEatProfileOID = "2.16.840.1.113741.1.16.1"
	testDiceIssuer    = "Test DICE Issuer"
	testDiceSubject   = "Test DICE Subject"
)

var (
	// DER-encoded OID bytes (without tag/length) for "2.16.840.1.113741.1.16.1".
	testEatProfileDEROID = []byte{0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x4d, 0x01, 0x10, 0x01}

	oidTestUnknownCritical = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1, 1}
	oidTestOtherEKU        = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 100, 12}
)

func TestTrustedDiceRootCertificate(t *testing.T) {
	if trustedDiceRootCertificate == nil {
		t.Fatalf("trustedDiceRootCertificate is nil")
	}

	if trustedDiceRootCertificate.Subject.CommonName != expectedDiceRootCN {
		t.Errorf("subject CommonName = %q, want %q", trustedDiceRootCertificate.Subject.CommonName, expectedDiceRootCN)
	}
	if trustedDiceRootCertificate.Issuer.CommonName != expectedDiceRootCN {
		t.Errorf("issuer CommonName = %q, want %q", trustedDiceRootCertificate.Issuer.CommonName, expectedDiceRootCN)
	}

	if !trustedDiceRootCertificate.IsCA {
		t.Errorf("expected trustedDiceRootCertificate to be CA, got false")
	}

	pubKey, ok := trustedDiceRootCertificate.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("expected ECDSA public key, got %T", trustedDiceRootCertificate.PublicKey)
	}
	if pubKey.Curve.Params().Name != "P-384" {
		t.Errorf("expected curve P-384, got %s", pubKey.Curve.Params().Name)
	}

	// Verify self-signature
	if err := trustedDiceRootCertificate.CheckSignatureFrom(trustedDiceRootCertificate); err != nil {
		t.Errorf("trustedDiceRootCertificate self-signature check failed: %v", err)
	}

	// Verify SHA-256 fingerprint
	hash := sha256.Sum256(trustedDiceRootCertificate.Raw)
	actualHex := hex.EncodeToString(hash[:])
	if actualHex != expectedDiceRootSHA256 {
		t.Errorf("fingerprint = %s, want %s", actualHex, expectedDiceRootSHA256)
	}
}

type syntheticDiceFixture struct {
	rootCert     *x509.Certificate
	rootKey      *ecdsa.PrivateKey
	intermCerts  []*x509.Certificate
	intermKeys   []*ecdsa.PrivateKey
	leafCert     *x509.Certificate
	leafKey      *ecdsa.PrivateKey
	trustedRoots *x509.CertPool
	now          time.Time
	quote        *pb.DiceQuote
}

func makeDERSequence(t *testing.T, inner []byte) []byte {
	t.Helper()
	seq, err := asn1.Marshal(struct{ Data []byte }{Data: inner})
	if err != nil {
		t.Fatalf("failed to marshal DER sequence: %v", err)
	}
	return seq
}

func generateP384Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate P-384 key: %v", err)
	}
	return key
}

func createTestCert(t *testing.T, tmpl *x509.Certificate, parent *x509.Certificate, pub any, signerKey any) (*x509.Certificate, []byte) {
	t.Helper()
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signerKey)
	if err != nil {
		t.Fatalf("failed to create certificate %q: %v", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse created certificate %q: %v", tmpl.Subject.CommonName, err)
	}
	return cert, der
}

func signTestDiceQuote(t *testing.T, protected map[any]any, certChain [][]byte, payload []byte, leafKey *ecdsa.PrivateKey) *pb.DiceQuote {
	t.Helper()
	protectedBytes, err := cbor.Marshal(protected)
	if err != nil {
		t.Fatalf("failed to marshal protected map: %v", err)
	}
	rawProtected, err := cbor.Marshal(protectedBytes)
	if err != nil {
		t.Fatalf("failed to marshal protected bstr: %v", err)
	}

	var protectedHdr cose.ProtectedHeader
	if err := protectedHdr.UnmarshalCBOR(rawProtected); err != nil {
		t.Fatalf("failed to unmarshal protected header: %v", err)
	}

	msg := &cose.Sign1Message{
		Headers: cose.Headers{
			RawProtected: rawProtected,
			Protected:    protectedHdr,
		},
		Payload: payload,
	}
	signer, err := cose.NewSigner(cose.AlgorithmES384, leafKey)
	if err != nil {
		t.Fatalf("failed to create ES384 signer: %v", err)
	}
	if err := msg.Sign(rand.Reader, nil, signer); err != nil {
		t.Fatalf("failed to sign COSE_Sign1 message: %v", err)
	}

	alg, _ := protectedHdr.Algorithm()
	return &pb.DiceQuote{
		ProtectedHeader: protectedBytes,
		Algorithm:       int64(alg),
		ContentType:     "application/eat+cwt",
		CertChain:       certChain,
		RawPayload:      payload,
		Issuer:          testDiceIssuer,
		Subject:         testDiceSubject,
		EatProfile:      testEatProfileOID,
		TdQuoteBody: &pb.TDQuoteBodyV5{
			ReportData: make([]byte, abi.ReportDataSize),
		},
		Signature: msg.Signature,
	}
}

func newSyntheticDiceFixture(t *testing.T, leafEKU asn1.ObjectIdentifier) *syntheticDiceFixture {
	return newSyntheticDiceFixtureWithHook(t, leafEKU, nil)
}

func newSyntheticDiceFixtureWithHook(t *testing.T, leafEKU asn1.ObjectIdentifier, customizeInterm func(lvl int, tmpl *x509.Certificate, prior []*x509.Certificate)) *syntheticDiceFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	notBefore := now.Add(-24 * time.Hour)
	notAfter := now.Add(24 * time.Hour)

	rootKey := generateP384Key(t)
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test DICE Root CA"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          []byte{0x01, 0x02, 0x03, 0x04, 0x05},
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}
	rootCert, rootDER := createTestCert(t, rootTmpl, nil, &rootKey.PublicKey, rootKey)

	// Build multi-level intermediate CAs including critical DICE MultiTcbInfo
	// and CMW extensions.
	intermCerts := make([]*x509.Certificate, 0, 7)
	intermKeys := make([]*ecdsa.PrivateKey, 0, 7)
	intermDERs := make([][]byte, 0, 7)
	parentCert := rootCert
	parentKey := rootKey
	for lvl := 1; lvl <= 7; lvl++ {
		k := generateP384Key(t)
		var exts []pkix.Extension
		if lvl == 5 {
			exts = append(exts, pkix.Extension{
				Id:       oidTCGDICEMultiTcbInfo,
				Critical: true,
				Value:    makeDERSequence(t, []byte("multi-tcb-info")),
			})
		}
		if lvl == 7 {
			exts = append(exts, pkix.Extension{
				Id:       oidTCGDICEConceptualMessageWrapper,
				Critical: true,
				Value:    makeDERSequence(t, []byte("platform-cmw")),
			})
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(int64(lvl + 1)),
			Subject:               pkix.Name{CommonName: fmt.Sprintf("Test DICE Intermediate CA %d", lvl)},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SubjectKeyId:          []byte{0x10, byte(lvl), 0xaa, 0xbb, 0xcc},
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTestOtherEKU},
			ExtraExtensions:       exts,
			SignatureAlgorithm:    x509.ECDSAWithSHA384,
		}
		if customizeInterm != nil {
			customizeInterm(lvl, tmpl, intermCerts)
		}
		c, der := createTestCert(t, tmpl, parentCert, &k.PublicKey, parentKey)
		intermCerts = append(intermCerts, c)
		intermKeys = append(intermKeys, k)
		intermDERs = append(intermDERs, der)
		parentCert = c
		parentKey = k
	}

	leafKey := generateP384Key(t)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Test DICE Leaf Attestation"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{leafEKU},
		ExtraExtensions: []pkix.Extension{
			{
				Id:       oidTCGDICEConceptualMessageWrapper,
				Critical: true,
				Value:    makeDERSequence(t, []byte("leaf-cmw")),
			},
		},
		SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	leafCert, leafDER := createTestCert(t, leafTmpl, parentCert, &leafKey.PublicKey, parentKey)

	// Intentionally store certs unordered (mirroring real x5bag layout).
	certBag := make([][]byte, 0, 9)
	certBag = append(certBag, intermDERs[6], rootDER)
	certBag = append(certBag, intermDERs[:6]...)
	certBag = append(certBag, leafDER)

	payload, err := cbor.Marshal(map[any]any{
		1:    testDiceIssuer,
		2:    testDiceSubject,
		265:  testEatProfileDEROID,
		-212: make([]byte, abi.ReportDataSize),
	})
	if err != nil {
		t.Fatalf("failed to marshal test payload: %v", err)
	}

	quote := signTestDiceQuote(
		t,
		map[any]any{
			cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
			cose.HeaderLabelCritical:  []any{cose.HeaderLabelAlgorithm},
		},
		certBag,
		payload,
		leafKey,
	)

	roots := x509.NewCertPool()
	roots.AddCert(rootCert)

	return &syntheticDiceFixture{
		rootCert:     rootCert,
		rootKey:      rootKey,
		intermCerts:  intermCerts,
		intermKeys:   intermKeys,
		leafCert:     leafCert,
		leafKey:      leafKey,
		trustedRoots: roots,
		now:          now,
		quote:        quote,
	}
}

func TestVerifyQuoteSyntheticPositive(t *testing.T) {
	t.Run("attestLoc EKU with unordered cert bag", func(t *testing.T) {
		fx := newSyntheticDiceFixture(t, oidTCGDICEKpAttestLoc)
		if err := VerifyQuote(fx.quote, &Options{TrustedRoots: fx.trustedRoots, Now: fx.now}); err != nil {
			t.Fatalf("VerifyQuote failed: %v", err)
		}
	})

	t.Run("reordered x5bag certificates still verify", func(t *testing.T) {
		fx := newSyntheticDiceFixture(t, oidTCGDICEKpAttestLoc)
		reordered := proto.Clone(fx.quote).(*pb.DiceQuote)
		for i, j := 0, len(reordered.CertChain)-1; i < j; i, j = i+1, j-1 {
			reordered.CertChain[i], reordered.CertChain[j] = reordered.CertChain[j], reordered.CertChain[i]
		}
		if err := VerifyQuote(reordered, &Options{TrustedRoots: fx.trustedRoots, Now: fx.now}); err != nil {
			t.Fatalf("VerifyQuote(reordered) failed: %v", err)
		}
	})

	t.Run("attestInit EKU and zero Now defaults to time.Now", func(t *testing.T) {
		fx := newSyntheticDiceFixture(t, oidTCGDICEKpAttestInit)
		if err := VerifyQuote(fx.quote, &Options{TrustedRoots: fx.trustedRoots}); err != nil {
			t.Fatalf("VerifyQuote with zero Now failed: %v", err)
		}
	})

	t.Run("DefaultOptions returns non-nil with current time", func(t *testing.T) {
		opts := DefaultOptions()
		if opts == nil || opts.Now.IsZero() {
			t.Fatalf("DefaultOptions() = %+v, want non-nil with non-zero Now", opts)
		}
	})

	t.Run("bag with extra non-CA leaf certificates selects signing leaf by signature", func(t *testing.T) {
		fx := newSyntheticDiceFixture(t, oidTCGDICEKpAttestLoc)
		otherKey := generateP384Key(t)
		otherTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(201),
			Subject:               pkix.Name{CommonName: "Second DICE Leaf"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTCGDICEKpAttestLoc},
			SignatureAlgorithm:    x509.ECDSAWithSHA384,
		}
		_, otherDER := createTestCert(t, otherTmpl, fx.intermCerts[6], &otherKey.PublicKey, fx.intermKeys[6])

		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain = append(q.CertChain, otherDER)
		if err := VerifyQuote(q, &Options{TrustedRoots: fx.trustedRoots, Now: fx.now}); err != nil {
			t.Fatalf("VerifyQuote with extra leaf cert failed: %v", err)
		}
	})

	t.Run("bag with duplicate leaf certificates is allowed per RFC 9360", func(t *testing.T) {
		fx := newSyntheticDiceFixture(t, oidTCGDICEKpAttestLoc)
		opts := &Options{TrustedRoots: fx.trustedRoots, Now: fx.now}

		// Exact duplicate leaf certificate DER bytes in x5bag.
		qExactDup := proto.Clone(fx.quote).(*pb.DiceQuote)
		qExactDup.CertChain = append(qExactDup.CertChain, fx.leafCert.Raw)
		if err := VerifyQuote(qExactDup, opts); err != nil {
			t.Fatalf("VerifyQuote with exact duplicate leaf cert failed: %v", err)
		}

		// Second valid leaf certificate sharing the same signing key in x5bag.
		dupTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(202),
			Subject:               pkix.Name{CommonName: "Duplicate Signing Key Leaf"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTCGDICEKpAttestLoc},
			SignatureAlgorithm:    x509.ECDSAWithSHA384,
		}
		_, dupDER := createTestCert(t, dupTmpl, fx.intermCerts[6], &fx.leafKey.PublicKey, fx.intermKeys[6])
		qSameKeyDup := proto.Clone(fx.quote).(*pb.DiceQuote)
		qSameKeyDup.CertChain = append(qSameKeyDup.CertChain, dupDER)
		if err := VerifyQuote(qSameKeyDup, opts); err != nil {
			t.Fatalf("VerifyQuote with duplicate signing key leaf cert failed: %v", err)
		}
	})
}

func TestVerifyQuoteNegative(t *testing.T) {
	fx := newSyntheticDiceFixture(t, oidTCGDICEKpAttestLoc)
	validOpts := &Options{TrustedRoots: fx.trustedRoots, Now: fx.now}

	t.Run("nil options", func(t *testing.T) {
		if err := VerifyQuote(fx.quote, nil); !errors.Is(err, ErrOptionsNil) {
			t.Errorf("got %v, want %v", err, ErrOptionsNil)
		}
	})

	t.Run("invalid quote envelope delegated to abi", func(t *testing.T) {
		if err := VerifyQuote(nil, validOpts); err == nil {
			t.Errorf("VerifyQuote(nil) succeeded, want error")
		}
	})

	t.Run("tampered parsed ReportData rejected", func(t *testing.T) {
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.TdQuoteBody.ReportData[0] ^= 0xff
		if err := VerifyQuote(q, validOpts); err == nil {
			t.Errorf("VerifyQuote with tampered ReportData succeeded, want error")
		}
	})

	t.Run("tampered parsed Issuer rejected", func(t *testing.T) {
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.Issuer = "Forged Issuer"
		if err := VerifyQuote(q, validOpts); err == nil {
			t.Errorf("VerifyQuote with tampered Issuer succeeded, want error")
		}
	})

	t.Run("tampered parsed Subject rejected", func(t *testing.T) {
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.Subject = "Forged Subject"
		if err := VerifyQuote(q, validOpts); err == nil {
			t.Errorf("VerifyQuote with tampered Subject succeeded, want error")
		}
	})

	t.Run("tampered RawPayload fails signature verification", func(t *testing.T) {
		altPayload, err := cbor.Marshal(map[any]any{
			1:    testDiceIssuer,
			2:    testDiceSubject,
			265:  testEatProfileDEROID,
			-212: make([]byte, abi.ReportDataSize),
			999:  "tampered",
		})
		if err != nil {
			t.Fatalf("failed to marshal tampered payload: %v", err)
		}
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.RawPayload = altPayload
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("got %v, want %v", err, ErrSignatureInvalid)
		}
	})

	t.Run("tampered signature fails signature verification", func(t *testing.T) {
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.Signature[0] ^= 0xff
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("got %v, want %v", err, ErrSignatureInvalid)
		}
	})

	t.Run("tampered protected header fails signature verification", func(t *testing.T) {
		altProtected, err := cbor.Marshal(map[any]any{
			cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
		})
		if err != nil {
			t.Fatalf("failed to marshal alternate protected header: %v", err)
		}
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.ProtectedHeader = altProtected
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("got %v, want %v", err, ErrSignatureInvalid)
		}
	})

	t.Run("expired Now fails chain verification", func(t *testing.T) {
		expiredOpts := &Options{TrustedRoots: fx.trustedRoots, Now: fx.now.Add(48 * time.Hour)}
		if err := VerifyQuote(fx.quote, expiredOpts); !errors.Is(err, ErrCertChainVerify) {
			t.Errorf("got %v, want %v", err, ErrCertChainVerify)
		}
	})

	t.Run("not-yet-valid Now fails chain verification", func(t *testing.T) {
		earlyOpts := &Options{TrustedRoots: fx.trustedRoots, Now: fx.now.Add(-48 * time.Hour)}
		if err := VerifyQuote(fx.quote, earlyOpts); !errors.Is(err, ErrCertChainVerify) {
			t.Errorf("got %v, want %v", err, ErrCertChainVerify)
		}
	})

	t.Run("cert chain exceeds max length", func(t *testing.T) {
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain = make([][]byte, maxDiceCertChainLen+1)
		for i := range q.CertChain {
			q.CertChain[i] = []byte{0x01}
		}
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrCertChainTooLarge) {
			t.Errorf("got %v, want %v", err, ErrCertChainTooLarge)
		}
	})

	t.Run("malformed DER cert in chain", func(t *testing.T) {
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain = [][]byte{{0xde, 0xad, 0xbe, 0xef}}
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrCertParse) {
			t.Errorf("got %v, want %v", err, ErrCertParse)
		}
	})

	t.Run("unrecognized critical extension rejected", func(t *testing.T) {
		badTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(300),
			Subject:               pkix.Name{CommonName: "Bad Critical Ext Leaf"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTCGDICEKpAttestLoc},
			ExtraExtensions: []pkix.Extension{
				{
					Id:       oidTestUnknownCritical,
					Critical: true,
					Value:    makeDERSequence(t, []byte("unknown")),
				},
			},
			SignatureAlgorithm: x509.ECDSAWithSHA384,
		}
		_, badDER := createTestCert(t, badTmpl, fx.intermCerts[6], &fx.leafKey.PublicKey, fx.intermKeys[6])
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain[len(q.CertChain)-1] = badDER
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrUnhandledCriticalExt) {
			t.Errorf("got %v, want %v", err, ErrUnhandledCriticalExt)
		}
	})

	t.Run("malformed recognized DICE critical extension rejected", func(t *testing.T) {
		badTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(301),
			Subject:               pkix.Name{CommonName: "Malformed CMW Leaf"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTCGDICEKpAttestLoc},
			ExtraExtensions: []pkix.Extension{
				{
					Id:       oidTCGDICEConceptualMessageWrapper,
					Critical: true,
					Value:    []byte{0x04, 0x02, 0x01, 0x02}, // OCTET STRING instead of SEQUENCE
				},
			},
			SignatureAlgorithm: x509.ECDSAWithSHA384,
		}
		_, badDER := createTestCert(t, badTmpl, fx.intermCerts[6], &fx.leafKey.PublicKey, fx.intermKeys[6])
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain[len(q.CertChain)-1] = badDER
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrCriticalExtInvalid) {
			t.Errorf("got %v, want %v", err, ErrCriticalExtInvalid)
		}
	})

	t.Run("DICE critical extension with trailing bytes rejected", func(t *testing.T) {
		badExtVal := append(makeDERSequence(t, []byte("cmw")), 0x00)
		badTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(302),
			Subject:               pkix.Name{CommonName: "Trailing Bytes CMW Leaf"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTCGDICEKpAttestLoc},
			ExtraExtensions: []pkix.Extension{
				{
					Id:       oidTCGDICEConceptualMessageWrapper,
					Critical: true,
					Value:    badExtVal,
				},
			},
			SignatureAlgorithm: x509.ECDSAWithSHA384,
		}
		_, badDER := createTestCert(t, badTmpl, fx.intermCerts[6], &fx.leafKey.PublicKey, fx.intermKeys[6])
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain[len(q.CertChain)-1] = badDER
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrCriticalExtInvalid) {
			t.Errorf("got %v, want %v", err, ErrCriticalExtInvalid)
		}
	})

	t.Run("no leaf cert in bag (CA certs only)", func(t *testing.T) {
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain = q.CertChain[:len(q.CertChain)-1] // remove leaf
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrLeafCertNotFound) {
			t.Errorf("got %v, want %v", err, ErrLeafCertNotFound)
		}
	})

	t.Run("signature created by different P-384 key", func(t *testing.T) {
		otherKey := generateP384Key(t)
		wrongSigQuote := signTestDiceQuote(
			t,
			map[any]any{
				cose.HeaderLabelAlgorithm: cose.AlgorithmES384,
				cose.HeaderLabelCritical:  []any{cose.HeaderLabelAlgorithm},
			},
			fx.quote.CertChain,
			fx.quote.RawPayload,
			otherKey,
		)
		if err := VerifyQuote(wrongSigQuote, validOpts); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("got %v, want %v", err, ErrSignatureInvalid)
		}
	})

	t.Run("leaf missing digitalSignature key usage", func(t *testing.T) {
		badTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(304),
			Subject:               pkix.Name{CommonName: "No DigitalSignature Leaf"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageKeyEncipherment,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTCGDICEKpAttestLoc},
			SignatureAlgorithm:    x509.ECDSAWithSHA384,
		}
		_, badDER := createTestCert(t, badTmpl, fx.intermCerts[6], &fx.leafKey.PublicKey, fx.intermKeys[6])
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain[len(q.CertChain)-1] = badDER
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrCertInvalidKeyUsage) {
			t.Errorf("got %v, want %v", err, ErrCertInvalidKeyUsage)
		}
	})

	t.Run("leaf cert with keyCertSign rejected", func(t *testing.T) {
		badTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(305),
			Subject:               pkix.Name{CommonName: "CertSign Leaf"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTCGDICEKpAttestLoc},
			SignatureAlgorithm:    x509.ECDSAWithSHA384,
		}
		_, badDER := createTestCert(t, badTmpl, fx.intermCerts[6], &fx.leafKey.PublicKey, fx.intermKeys[6])
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain[len(q.CertChain)-1] = badDER
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrCertInvalidKeyUsage) {
			t.Errorf("got %v, want %v", err, ErrCertInvalidKeyUsage)
		}
	})

	t.Run("leaf missing required DICE attestation EKU", func(t *testing.T) {
		badTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(306),
			Subject:               pkix.Name{CommonName: "Missing DICE EKU Leaf"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTestOtherEKU},
			SignatureAlgorithm:    x509.ECDSAWithSHA384,
		}
		_, badDER := createTestCert(t, badTmpl, fx.intermCerts[6], &fx.leafKey.PublicKey, fx.intermKeys[6])
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain[len(q.CertChain)-1] = badDER
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrCertInvalidExtKeyUsage) {
			t.Errorf("got %v, want %v", err, ErrCertInvalidExtKeyUsage)
		}
	})

	t.Run("untrusted root rejected even when self-signed root is in x5bag", func(t *testing.T) {
		// Use embedded DCP DICE Global Root CA while quote is signed by synthetic root.
		if err := VerifyQuote(fx.quote, &Options{Now: fx.now}); !errors.Is(err, ErrCertChainVerify) {
			t.Errorf("got %v, want %v", err, ErrCertChainVerify)
		}
	})

	t.Run("broken intermediate chain", func(t *testing.T) {
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain = append([][]byte{}, q.CertChain[1:]...) // drop intermediate CA[6]
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrCertChainVerify) {
			t.Errorf("got %v, want %v", err, ErrCertChainVerify)
		}
	})

	t.Run("non-ECDSA leaf key rejected", func(t *testing.T) {
		rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("failed to generate RSA key: %v", err)
		}
		rsaTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(307),
			Subject:               pkix.Name{CommonName: "RSA Leaf"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTCGDICEKpAttestLoc},
			SignatureAlgorithm:    x509.ECDSAWithSHA384,
		}
		_, rsaDER := createTestCert(t, rsaTmpl, fx.intermCerts[6], &rsaKey.PublicKey, fx.intermKeys[6])
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain[len(q.CertChain)-1] = rsaDER
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrSignatureInvalid) {
			t.Errorf("got %v, want %v", err, ErrSignatureInvalid)
		}
	})

	t.Run("non-P384 intermediate CA cert key rejected", func(t *testing.T) {
		p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("failed to generate P-256 key: %v", err)
		}
		p256CATmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(308),
			Subject:               pkix.Name{CommonName: "P256 Intermediate CA"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SignatureAlgorithm:    x509.ECDSAWithSHA384,
		}
		p256CA, p256CADER := createTestCert(t, p256CATmpl, fx.intermCerts[5], &p256Key.PublicKey, fx.intermKeys[5])
		leafTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(309),
			Subject:               pkix.Name{CommonName: "Leaf Under P256 CA"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTCGDICEKpAttestLoc},
			SignatureAlgorithm:    x509.ECDSAWithSHA384,
		}
		_, leafUnderP256DER := createTestCert(t, leafTmpl, p256CA, &fx.leafKey.PublicKey, p256Key)
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain[0] = p256CADER
		q.CertChain[len(q.CertChain)-1] = leafUnderP256DER
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrCertInvalidKey) {
			t.Errorf("got %v, want %v", err, ErrCertInvalidKey)
		}
	})

	t.Run("non-ECDSAWithSHA384 cert signature algorithm rejected", func(t *testing.T) {
		sha256Tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(310),
			Subject:               pkix.Name{CommonName: "SHA256 Signed Leaf"},
			NotBefore:             fx.now.Add(-time.Hour),
			NotAfter:              fx.now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
			IsCA:                  false,
			UnknownExtKeyUsage:    []asn1.ObjectIdentifier{oidTCGDICEKpAttestLoc},
			SignatureAlgorithm:    x509.ECDSAWithSHA256,
		}
		_, badDER := createTestCert(t, sha256Tmpl, fx.intermCerts[6], &fx.leafKey.PublicKey, fx.intermKeys[6])
		q := proto.Clone(fx.quote).(*pb.DiceQuote)
		q.CertChain[len(q.CertChain)-1] = badDER
		if err := VerifyQuote(q, validOpts); !errors.Is(err, ErrCertInvalidSigAlg) {
			t.Errorf("got %v, want %v", err, ErrCertInvalidSigAlg)
		}
	})

	t.Run("root cert unavailable when embedded root is nil", func(t *testing.T) {
		orig := trustedDiceRootCertificate
		trustedDiceRootCertificate = nil
		t.Cleanup(func() { trustedDiceRootCertificate = orig })
		if _, err := buildRootPool(nil); !errors.Is(err, ErrRootCertUnavailable) {
			t.Errorf("got %v, want %v", err, ErrRootCertUnavailable)
		}
	})
}

func TestValidateCertCryptoProfileInvalidKey(t *testing.T) {
	p224Key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate P-224 key: %v", err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate P-256 key: %v", err)
	}
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate P-521 key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	tests := []struct {
		name   string
		pubKey any
	}{
		{
			name:   "non-ECDSA key",
			pubKey: &rsaKey.PublicKey,
		},
		{
			name:   "nil curve",
			pubKey: &ecdsa.PublicKey{},
		},
		{
			name:   "P-224 curve",
			pubKey: &p224Key.PublicKey,
		},
		{
			name:   "P-256 curve",
			pubKey: &p256Key.PublicKey,
		},
		{
			name:   "P-521 curve",
			pubKey: &p521Key.PublicKey,
		},
		{
			name: "off-curve P-384 key",
			pubKey: &ecdsa.PublicKey{
				Curve: elliptic.P384(),
				X:     big.NewInt(1),
				Y:     big.NewInt(1),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{
				SignatureAlgorithm: x509.ECDSAWithSHA384,
				PublicKey:          tc.pubKey,
			}
			if err := validateCertCryptoProfile(cert); !errors.Is(err, ErrCertInvalidKey) {
				t.Errorf("validateCertCryptoProfile() = %v, want %v", err, ErrCertInvalidKey)
			}
		})
	}
}
