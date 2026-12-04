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
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/testing/testdata"
)

type mockCRLGetter struct {
	responses map[string][]byte
	errors    map[string]error
	calls     map[string]int
	lastCtx   context.Context
}

func newMockCRLGetter() *mockCRLGetter {
	return &mockCRLGetter{
		responses: make(map[string][]byte),
		errors:    make(map[string]error),
		calls:     make(map[string]int),
	}
}

func (m *mockCRLGetter) Get(u string) (map[string][]string, []byte, error) {
	return m.GetContext(context.Background(), u)
}

func (m *mockCRLGetter) GetContext(ctx context.Context, u string) (map[string][]string, []byte, error) {
	m.lastCtx = ctx
	m.calls[u]++
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if err, ok := m.errors[u]; ok {
		return nil, nil, err
	}
	body, ok := m.responses[u]
	if !ok {
		return nil, nil, fmt.Errorf("unexpected CRL URL: %s", u)
	}
	return nil, body, nil
}

func buildCRLDPExtension(t *testing.T, urls []string, crlIssuerRawSubject []byte) pkix.Extension {
	t.Helper()
	var fullName []asn1.RawValue
	for _, u := range urls {
		fullName = append(fullName, asn1.RawValue{
			Class: asn1.ClassContextSpecific,
			Tag:   generalNameTagURI,
			Bytes: []byte(u),
		})
	}
	dp := asn1DistributionPoint{
		DistributionPoint: asn1DistributionPointName{FullName: fullName},
	}
	if len(crlIssuerRawSubject) > 0 {
		dp.CRLIssuer = []asn1.RawValue{{
			Class:      asn1.ClassContextSpecific,
			Tag:        4, // directoryName
			IsCompound: true,
			Bytes:      crlIssuerRawSubject,
		}}
	}
	val, err := asn1.Marshal([]asn1DistributionPoint{dp})
	if err != nil {
		t.Fatalf("failed to marshal CRLDistributionPoints: %v", err)
	}
	return pkix.Extension{Id: oidExtCRLDistributionPoints, Value: val}
}

func createTestCRL(t *testing.T, tmpl *x509.RevocationList, issuer *x509.Certificate, signerKey *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, issuer, signerKey)
	if err != nil {
		t.Fatalf("failed to create test CRL: %v", err)
	}
	return der
}

func TestParseRealSampleCRLDistributionPoints(t *testing.T) {
	quote, err := abi.DiceQuoteToProto(testdata.RawQuoteDICE)
	if err != nil {
		t.Fatalf("abi.DiceQuoteToProto(RawQuoteDICE) failed: %v", err)
	}
	msg, err := abi.DiceQuoteToCOSESign1(quote)
	if err != nil {
		t.Fatalf("abi.DiceQuoteToCOSESign1 failed: %v", err)
	}
	certs, err := parseAndValidateCerts(quote.GetCertChain())
	if err != nil {
		t.Fatalf("parseAndValidateCerts failed: %v", err)
	}
	leaf, err := selectLeafCertBySignature(certs, msg, quote.GetAlgorithm())
	if err != nil {
		t.Fatalf("selectLeafCertBySignature failed: %v", err)
	}
	chain, err := verifyCertificateChain(certs, leaf, nil, realSampleValidTime)
	if err != nil {
		t.Fatalf("verifyCertificateChain failed: %v", err)
	}

	directCount, indirectCount := 0, 0
	for i := 0; i < len(chain)-1; i++ {
		dps, err := parseCRLDistributionPoints(chain[i])
		if err != nil {
			t.Fatalf("parseCRLDistributionPoints(chain[%d] %q) failed: %v", i, chain[i].Subject.CommonName, err)
		}
		for _, dp := range dps {
			if dp.hasCRLIssuer {
				indirectCount++
				if !strings.Contains(dp.urls[0], "Indirect.crl") {
					t.Errorf("chain[%d] indirect CRL URL = %q, want Indirect.crl", i, dp.urls[0])
				}
			} else {
				directCount++
				if chain[i+1].KeyUsage&x509.KeyUsageCRLSign == 0 {
					t.Errorf("chain[%d] direct CRL issuer %q missing cRLSign key usage", i, chain[i+1].Subject.CommonName)
				}
			}
		}
	}
	if directCount != 3 || indirectCount != 2 {
		t.Errorf("RawQuoteDICE CRL counts = (direct:%d, indirect:%d), want (3, 2)", directCount, indirectCount)
	}
}

type syntheticCRLFixture struct {
	*syntheticDiceFixture
	rootCRLURL    string
	subCACRLURL   string
	productCRLURL string
	getter        *mockCRLGetter
}

func (fx *syntheticCRLFixture) opts() *Options {
	return &Options{
		CheckRevocations: true,
		Getter:           fx.getter,
		Now:              fx.now,
		TrustedRoots:     fx.trustedRoots,
	}
}

func (fx *syntheticCRLFixture) crlTemplate(num int64) *x509.RevocationList {
	return &x509.RevocationList{
		Number:             big.NewInt(num),
		ThisUpdate:         fx.now.Add(-time.Hour),
		NextUpdate:         fx.now.Add(time.Hour),
		SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
}

func newSyntheticCRLFixture(t *testing.T) *syntheticCRLFixture {
	t.Helper()
	const (
		rootCRLURL    = "https://crl.example.test/root.crl"
		subCACRLURL   = "https://crl.example.test/subca.crl"
		productCRLURL = "https://crl.example.test/product.crl"
	)

	base := newSyntheticDiceFixtureWithHook(t, oidTCGDICEKpAttestLoc, func(lvl int, tmpl *x509.Certificate, _ []*x509.Certificate) {
		if lvl <= 2 {
			tmpl.KeyUsage |= x509.KeyUsageCRLSign
		}
		switch lvl {
		case 1:
			tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, buildCRLDPExtension(t, []string{rootCRLURL}, nil))
		case 2:
			tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, buildCRLDPExtension(t, []string{subCACRLURL}, nil))
		case 3:
			tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, buildCRLDPExtension(t, []string{productCRLURL}, nil))
		}
	})

	fx := &syntheticCRLFixture{
		syntheticDiceFixture: base,
		rootCRLURL:           rootCRLURL,
		subCACRLURL:          subCACRLURL,
		productCRLURL:        productCRLURL,
		getter:               newMockCRLGetter(),
	}
	fx.getter.responses[rootCRLURL] = createTestCRL(t, fx.crlTemplate(1), base.rootCert, base.rootKey)
	fx.getter.responses[subCACRLURL] = createTestCRL(t, fx.crlTemplate(2), base.intermCerts[0], base.intermKeys[0])
	fx.getter.responses[productCRLURL] = createTestCRL(t, fx.crlTemplate(3), base.intermCerts[1], base.intermKeys[1])
	return fx
}

func TestVerifyQuoteRevocationsPositive(t *testing.T) {
	t.Run("direct CRLs pass for DER and PEM responses", func(t *testing.T) {
		fx := newSyntheticCRLFixture(t)
		fx.getter.responses[fx.rootCRLURL] = pem.EncodeToMemory(&pem.Block{
			Type:  "X509 CRL",
			Bytes: fx.getter.responses[fx.rootCRLURL],
		})
		if err := VerifyQuote(fx.quote, fx.opts()); err != nil {
			t.Fatalf("VerifyQuote(CheckRevocations=true) failed: %v", err)
		}
	})

	t.Run("VerifyQuoteContext forwards context to ContextHTTPSGetter", func(t *testing.T) {
		fx := newSyntheticCRLFixture(t)
		type ctxKey struct{}
		ctx := context.WithValue(context.Background(), ctxKey{}, "trace-123")
		if err := VerifyQuoteContext(ctx, fx.quote, fx.opts()); err != nil {
			t.Fatalf("VerifyQuoteContext failed: %v", err)
		}
		if fx.getter.lastCtx == nil || fx.getter.lastCtx.Value(ctxKey{}) != "trace-123" {
			t.Errorf("expected context to be forwarded to ContextHTTPSGetter")
		}
	})

	t.Run("CheckRevocations false does not invoke Getter", func(t *testing.T) {
		fx := newSyntheticCRLFixture(t)
		opts := fx.opts()
		opts.CheckRevocations = false
		if err := VerifyQuote(fx.quote, opts); err != nil {
			t.Fatalf("VerifyQuote failed: %v", err)
		}
		if len(fx.getter.calls) != 0 {
			t.Errorf("expected 0 CRL fetches when CheckRevocations=false, got %v", fx.getter.calls)
		}
	})

	t.Run("fallback mirror CRL URL succeeds after fetch and parse failures", func(t *testing.T) {
		fx := newSyntheticCRLFixture(t)
		fx.getter.errors["https://crl.example.test/mirror1.crl"] = errors.New("503 unavailable")
		fx.getter.responses["https://crl.example.test/mirror2.crl"] = []byte("<html>bad gateway</html>")
		crl, err := fetchAndParseCRL(
			context.Background(),
			fx.getter,
			[]string{
				"https://crl.example.test/mirror1.crl",
				"https://crl.example.test/mirror2.crl",
				fx.rootCRLURL,
			},
		)
		if err != nil {
			t.Fatalf("fetchAndParseCRL fallback failed: %v", err)
		}
		if !bytes.Equal(crl.RawIssuer, fx.rootCert.RawSubject) {
			t.Errorf("unexpected CRL issuer")
		}
	})
}

func TestVerifyQuoteRevocationsNegative(t *testing.T) {
	tcs := []struct {
		name    string
		setup   func(*testing.T, *syntheticCRLFixture) context.Context
		wantErr error
	}{
		{
			name: "CRL fetch failure",
			setup: func(_ *testing.T, fx *syntheticCRLFixture) context.Context {
				fx.getter.errors[fx.subCACRLURL] = errors.New("connection refused")
				return context.Background()
			},
			wantErr: ErrCRLFetch,
		},
		{
			name: "canceled context fails CRL fetch",
			setup: func(_ *testing.T, _ *syntheticCRLFixture) context.Context {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx
			},
			wantErr: ErrCRLFetch,
		},
		{
			name: "malformed CRL bytes",
			setup: func(_ *testing.T, fx *syntheticCRLFixture) context.Context {
				fx.getter.responses[fx.rootCRLURL] = []byte("not-a-valid-crl")
				return context.Background()
			},
			wantErr: ErrCRLParse,
		},
		{
			name: "CRL signed by wrong issuer key",
			setup: func(t *testing.T, fx *syntheticCRLFixture) context.Context {
				fx.getter.responses[fx.rootCRLURL] = createTestCRL(t, fx.crlTemplate(9), fx.rootCert, generateP384Key(t))
				return context.Background()
			},
			wantErr: ErrCRLVerify,
		},
		{
			name: "CRL issuer mismatch",
			setup: func(_ *testing.T, fx *syntheticCRLFixture) context.Context {
				fx.getter.responses[fx.rootCRLURL] = fx.getter.responses[fx.subCACRLURL]
				return context.Background()
			},
			wantErr: ErrCRLVerify,
		},
		{
			name: "CRL with non-ECDSAWithSHA384 signature algorithm",
			setup: func(t *testing.T, fx *syntheticCRLFixture) context.Context {
				tmpl := fx.crlTemplate(10)
				tmpl.SignatureAlgorithm = x509.ECDSAWithSHA256
				fx.getter.responses[fx.rootCRLURL] = createTestCRL(t, tmpl, fx.rootCert, fx.rootKey)
				return context.Background()
			},
			wantErr: ErrCRLVerify,
		},
		{
			name: "expired CRL",
			setup: func(t *testing.T, fx *syntheticCRLFixture) context.Context {
				tmpl := fx.crlTemplate(11)
				tmpl.ThisUpdate = fx.now.Add(-2 * time.Hour)
				tmpl.NextUpdate = fx.now.Add(-time.Minute)
				fx.getter.responses[fx.rootCRLURL] = createTestCRL(t, tmpl, fx.rootCert, fx.rootKey)
				return context.Background()
			},
			wantErr: ErrCRLExpired,
		},
		{
			name: "not-yet-valid CRL",
			setup: func(t *testing.T, fx *syntheticCRLFixture) context.Context {
				tmpl := fx.crlTemplate(12)
				tmpl.ThisUpdate = fx.now.Add(time.Minute)
				fx.getter.responses[fx.rootCRLURL] = createTestCRL(t, tmpl, fx.rootCert, fx.rootKey)
				return context.Background()
			},
			wantErr: ErrCRLExpired,
		},
		{
			name: "direct CRL revokes intermediate CA",
			setup: func(t *testing.T, fx *syntheticCRLFixture) context.Context {
				tmpl := fx.crlTemplate(13)
				tmpl.RevokedCertificates = []pkix.RevokedCertificate{{
					SerialNumber:   fx.intermCerts[1].SerialNumber,
					RevocationTime: fx.now.Add(-10 * time.Minute),
				}}
				fx.getter.responses[fx.subCACRLURL] = createTestCRL(t, tmpl, fx.intermCerts[0], fx.intermKeys[0])
				return context.Background()
			},
			wantErr: ErrCertRevoked,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			fx := newSyntheticCRLFixture(t)
			ctx := tc.setup(t, fx)
			if err := VerifyQuoteContext(ctx, fx.quote, fx.opts()); !errors.Is(err, tc.wantErr) {
				t.Errorf("got %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestCRLHelpersNegative(t *testing.T) {
	dpTests := []struct {
		name    string
		ext     pkix.Extension
		wantErr error
	}{
		{
			name:    "non-HTTPS CRL URL rejected",
			ext:     buildCRLDPExtension(t, []string{"http://insecure.example.test/ca.crl"}, nil),
			wantErr: ErrCRLURLInvalid,
		},
		{
			name:    "distribution point without URI rejected",
			ext:     buildCRLDPExtension(t, nil, nil),
			wantErr: ErrCRLURLInvalid,
		},
		{
			name:    "malformed CRLDistributionPoints extension rejected",
			ext:     pkix.Extension{Id: oidExtCRLDistributionPoints, Value: []byte{0xff, 0xff}},
			wantErr: ErrCRLParse,
		},
	}
	for _, tc := range dpTests {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{Extensions: []pkix.Extension{tc.ext}}
			if _, err := parseCRLDistributionPoints(cert); !errors.Is(err, tc.wantErr) {
				t.Errorf("got %v, want %v", err, tc.wantErr)
			}
		})
	}

	t.Run("direct issuer missing cRLSign key usage rejected", func(t *testing.T) {
		base := newSyntheticDiceFixtureWithHook(t, oidTCGDICEKpAttestLoc, func(lvl int, tmpl *x509.Certificate, _ []*x509.Certificate) {
			if lvl == 2 {
				// Level 1 (SubCA) lacks KeyUsageCRLSign here.
				tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, buildCRLDPExtension(t, []string{"https://crl.example.test/subca.crl"}, nil))
			}
		})
		err := VerifyQuote(base.quote, &Options{
			CheckRevocations: true,
			Getter:           newMockCRLGetter(),
			Now:              base.now,
			TrustedRoots:     base.trustedRoots,
		})
		if !errors.Is(err, ErrCRLIssuerInvalid) {
			t.Errorf("got %v, want %v", err, ErrCRLIssuerInvalid)
		}
	})

	t.Run("indirect CRL fail-closed until follow-up PR", func(t *testing.T) {
		base := newSyntheticDiceFixtureWithHook(t, oidTCGDICEKpAttestLoc, func(lvl int, tmpl *x509.Certificate, prior []*x509.Certificate) {
			if lvl == 4 {
				tmpl.ExtraExtensions = append(tmpl.ExtraExtensions, buildCRLDPExtension(t, []string{"https://crl.example.test/indirect.crl"}, prior[0].RawSubject))
			}
		})
		err := VerifyQuote(base.quote, &Options{
			CheckRevocations: true,
			Getter:           newMockCRLGetter(),
			Now:              base.now,
			TrustedRoots:     base.trustedRoots,
		})
		if !errors.Is(err, ErrCRLIssuerInvalid) {
			t.Errorf("got %v, want %v", err, ErrCRLIssuerInvalid)
		}
	})
}
