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

package crlutil

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

var (
	oidCountry      = asn1.ObjectIdentifier{2, 5, 4, 6}
	oidOrganization = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidCommonName   = asn1.ObjectIdentifier{2, 5, 4, 3}
)

type stubGetter struct {
	responses map[string][]byte
	errs      map[string]error
	calls     int
}

func (g *stubGetter) Get(u string) (map[string][]string, []byte, error) {
	g.calls++
	if err, ok := g.errs[u]; ok {
		return nil, nil, err
	}
	return nil, g.responses[u], nil
}

func makeRawDN(t *testing.T, rdns rawRDNSequence) []byte {
	t.Helper()
	b, err := asn1.Marshal(rdns)
	if err != nil {
		t.Fatalf("failed to marshal RDNSequence: %v", err)
	}
	return b
}

func makeStringATV(oid asn1.ObjectIdentifier, tag int, s string) rawAttributeTypeAndValue {
	return rawAttributeTypeAndValue{
		Type: oid,
		Value: asn1.RawValue{
			Class: asn1.ClassUniversal,
			Tag:   tag,
			Bytes: []byte(s),
		},
	}
}

func generateTestCA(t *testing.T, rawSubject []byte) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate P-384 key: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		RawSubject:            rawSubject,
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("failed to parse CA cert: %v", err)
	}
	return cert, key
}

func TestEqualNames(t *testing.T) {
	printableDN := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidCountry, asn1.TagPrintableString, "US")},
		{makeStringATV(oidOrganization, asn1.TagPrintableString, "Test CA Org")},
		{makeStringATV(oidCommonName, asn1.TagPrintableString, "Test SubCA ID:123_1")},
	})
	utf8DN := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidCountry, asn1.TagUTF8String, "US")},
		{makeStringATV(oidOrganization, asn1.TagUTF8String, "Test CA Org")},
		{makeStringATV(oidCommonName, asn1.TagUTF8String, "Test SubCA ID:123_1")},
	})
	caseAndSpaceDN := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidCountry, asn1.TagPrintableString, " us ")},
		{makeStringATV(oidOrganization, asn1.TagUTF8String, "  TEST   ca\torg ")},
		{makeStringATV(oidCommonName, asn1.TagUTF8String, "test  subca id:123_1")},
	})
	reorderedRDNSequence := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidOrganization, asn1.TagPrintableString, "Test CA Org")},
		{makeStringATV(oidCountry, asn1.TagPrintableString, "US")},
		{makeStringATV(oidCommonName, asn1.TagPrintableString, "Test SubCA ID:123_1")},
	})
	multiValRDN1 := makeRawDN(t, rawRDNSequence{
		{
			makeStringATV(oidOrganization, asn1.TagPrintableString, "Example"),
			makeStringATV(oidCommonName, asn1.TagUTF8String, "Multi Value"),
		},
	})
	multiValRDN2 := makeRawDN(t, rawRDNSequence{
		{
			makeStringATV(oidCommonName, asn1.TagPrintableString, "multi  value"),
			makeStringATV(oidOrganization, asn1.TagUTF8String, "EXAMPLE"),
		},
	})
	dcLower := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidDomainComponent, asn1.TagIA5String, "example")},
		{makeStringATV(oidDomainComponent, asn1.TagIA5String, "com")},
	})
	dcUpper := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidDomainComponent, asn1.TagIA5String, "EXAMPLE")},
		{makeStringATV(oidDomainComponent, asn1.TagIA5String, "COM")},
	})
	dcNonASCII := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidDomainComponent, asn1.TagIA5String, "ex\x80mple")},
		{makeStringATV(oidDomainComponent, asn1.TagIA5String, "com")},
	})
	multiValRDNShort := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidOrganization, asn1.TagPrintableString, "Example")},
	})
	multiValRDNMismatch := makeRawDN(t, rawRDNSequence{
		{
			makeStringATV(oidOrganization, asn1.TagPrintableString, "Example"),
			makeStringATV(oidCommonName, asn1.TagUTF8String, "Different"),
		},
	})
	teletexLower := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidCommonName, asn1.TagT61String, "example")},
	})
	teletexUpper := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidCommonName, asn1.TagT61String, "EXAMPLE")},
	})
	invalidUTF8DN := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidCommonName, asn1.TagUTF8String, "bad\xffutf8")},
	})
	nonASCIIPrintableDN := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidCommonName, asn1.TagPrintableString, "bad\x80ascii")},
	})
	emptySeq, _ := asn1.Marshal(rawRDNSequence{})
	emptyRDN, _ := asn1.Marshal(rawRDNSequence{{}})
	onlySpacesDN := makeRawDN(t, rawRDNSequence{{makeStringATV(oidCommonName, asn1.TagPrintableString, "   ")}})
	emptyCNDN := makeRawDN(t, rawRDNSequence{{makeStringATV(oidCommonName, asn1.TagPrintableString, "")}})

	tcs := []struct {
		name string
		a    []byte
		b    []byte
		want bool
	}{
		{name: "identical DER", a: printableDN, b: printableDN, want: true},
		{name: "PrintableString matches UTF8String", a: printableDN, b: utf8DN, want: true},
		{name: "case and whitespace differences match", a: printableDN, b: caseAndSpaceDN, want: true},
		{name: "multi-valued RDN order independent", a: multiValRDN1, b: multiValRDN2, want: true},
		{name: "domainComponent IA5String case insensitive", a: dcLower, b: dcUpper, want: true},
		{name: "different RDN sequence order rejected", a: printableDN, b: reorderedRDNSequence, want: false},
		{name: "different DN values rejected", a: printableDN, b: dcLower, want: false},
		{name: "multi-valued RDN different cardinality rejected", a: multiValRDN1, b: multiValRDNShort, want: false},
		{name: "multi-valued RDN partial mismatch rejected", a: multiValRDN1, b: multiValRDNMismatch, want: false},
		{name: "non-DirectoryString tag falls back to exact DER", a: teletexLower, b: teletexUpper, want: false},
		{name: "invalid UTF8String does not match PrintableString", a: invalidUTF8DN, b: nonASCIIPrintableDN, want: false},
		{name: "non-ASCII domainComponent IA5String does not fold", a: dcLower, b: dcNonASCII, want: false},
		{name: "all-spaces does not match empty string", a: onlySpacesDN, b: emptyCNDN, want: false},
		{name: "empty byte slices rejected", a: nil, b: nil, want: false},
		{name: "empty RDNSequence rejected", a: emptySeq, b: emptySeq, want: false},
		{name: "empty RDN SET rejected", a: emptyRDN, b: emptyRDN, want: false},
		{name: "trailing garbage rejected", a: append(append([]byte{}, printableDN...), 0x00), b: printableDN, want: false},
		{name: "malformed ASN.1 rejected", a: []byte{0xff, 0xff}, b: []byte{0xff, 0xff}, want: false},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			if got := EqualNames(tc.a, tc.b); got != tc.want {
				t.Errorf("EqualNames() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseFetchVerifyAndFindRevoked(t *testing.T) {
	printableSubject := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidOrganization, asn1.TagPrintableString, "Example Org")},
		{makeStringATV(oidCommonName, asn1.TagPrintableString, "Example CA")},
	})
	utf8Subject := makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidOrganization, asn1.TagUTF8String, "EXAMPLE  ORG")},
		{makeStringATV(oidCommonName, asn1.TagUTF8String, " example ca ")},
	})

	caCert, caKey := generateTestCA(t, printableSubject)
	otherCA, otherKey := generateTestCA(t, makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidCommonName, asn1.TagUTF8String, "Other CA")},
	}))

	// Issue a CRL using an issuer cert that has the same key and RFC 5280
	// equivalent subject DN encoded differently (UTF8String + different case/spaces).
	altIssuer := *caCert
	altIssuer.RawSubject = utf8Subject
	now := time.Now().UTC().Truncate(time.Second)
	revokedSerial := big.NewInt(42)
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificates: []pkix.RevokedCertificate{{
			SerialNumber:   revokedSerial,
			RevocationTime: now.Add(-10 * time.Minute),
		}},
	}, &altIssuer, caKey)
	if err != nil {
		t.Fatalf("failed to create CRL: %v", err)
	}
	crlPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: crlDER})

	t.Run("Parse DER and PEM", func(t *testing.T) {
		if _, err := Parse(crlDER); err != nil {
			t.Fatalf("Parse(DER) failed: %v", err)
		}
		if _, err := Parse(crlPEM); err != nil {
			t.Fatalf("Parse(PEM) failed: %v", err)
		}
		if _, err := Parse([]byte("garbage")); !errors.Is(err, ErrParse) {
			t.Errorf("Parse(garbage) = %v, want %v", err, ErrParse)
		}
	})

	t.Run("Fetch mirror fallback and errors", func(t *testing.T) {
		getter := &stubGetter{
			responses: map[string][]byte{
				"https://crl.example.test/bad.crl": []byte("<html>error</html>"),
				"https://crl.example.test/ok.crl":  crlPEM,
			},
			errs: map[string]error{
				"https://crl.example.test/down.crl": errors.New("connection refused"),
			},
		}
		crl, err := Fetch(context.Background(), getter, []string{
			"https://crl.example.test/down.crl",
			"https://crl.example.test/bad.crl",
			"https://crl.example.test/ok.crl",
		})
		if err != nil {
			t.Fatalf("Fetch fallback failed: %v", err)
		}
		if err := Verify(crl, caCert); err != nil {
			t.Fatalf("Verify with equivalent UTF8String/case/space DN failed: %v", err)
		}

		if _, err := Fetch(context.Background(), getter, nil); !errors.Is(err, ErrEmptyURLs) {
			t.Errorf("Fetch(nil) = %v, want %v", err, ErrEmptyURLs)
		}
		if _, err := Fetch(context.Background(), getter, []string{"https://crl.example.test/down.crl"}); !errors.Is(err, ErrFetch) {
			t.Errorf("Fetch(down) = %v, want %v", err, ErrFetch)
		}
		if _, err := Fetch(context.Background(), getter, []string{"https://crl.example.test/bad.crl"}); !errors.Is(err, ErrParse) {
			t.Errorf("Fetch(bad) = %v, want %v", err, ErrParse)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		callsBefore := getter.calls
		if _, err := Fetch(ctx, getter, []string{"https://crl.example.test/ok.crl"}); !errors.Is(err, ErrFetch) {
			t.Errorf("Fetch(canceled ctx) = %v, want %v", err, ErrFetch)
		}
		if getter.calls != callsBefore {
			t.Errorf("Fetch(canceled ctx) invoked getter %d times, want 0", getter.calls-callsBefore)
		}
	})

	t.Run("Verify negative cases", func(t *testing.T) {
		crl, err := Parse(crlDER)
		if err != nil {
			t.Fatalf("Parse failed: %v", err)
		}
		if err := Verify(nil, caCert); err == nil {
			t.Errorf("Verify(nil, caCert) succeeded, want error")
		}
		if err := Verify(crl, nil); err == nil {
			t.Errorf("Verify(crl, nil) succeeded, want error")
		}
		if err := Verify(crl, otherCA); !errors.Is(err, ErrIssuerMismatch) {
			t.Errorf("Verify(crl, otherCA) = %v, want %v", err, ErrIssuerMismatch)
		}

		wrongKeyDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:     big.NewInt(2),
			ThisUpdate: now.Add(-time.Hour),
			NextUpdate: now.Add(time.Hour),
		}, caCert, otherKey)
		if err != nil {
			t.Fatalf("failed to create wrong-key CRL: %v", err)
		}
		wrongKeyCRL, err := Parse(wrongKeyDER)
		if err != nil {
			t.Fatalf("Parse failed: %v", err)
		}
		if err := Verify(wrongKeyCRL, caCert); !errors.Is(err, ErrSignature) {
			t.Errorf("Verify(wrongKeyCRL, caCert) = %v, want %v", err, ErrSignature)
		}
	})

	t.Run("FindRevoked", func(t *testing.T) {
		crl, err := Parse(crlDER)
		if err != nil {
			t.Fatalf("Parse failed: %v", err)
		}
		entry, err := FindRevoked(&x509.Certificate{SerialNumber: revokedSerial}, crl)
		if err != nil || entry == nil || entry.SerialNumber.Cmp(revokedSerial) != 0 {
			t.Errorf("FindRevoked(revoked) = (%+v, %v), want serial %v and nil error", entry, err, revokedSerial)
		}
		if entry, err := FindRevoked(&x509.Certificate{SerialNumber: big.NewInt(999)}, crl); err != nil || entry != nil {
			t.Errorf("FindRevoked(unrevoked) = (%+v, %v), want (nil, nil)", entry, err)
		}
		if entry, err := FindRevoked(nil, crl); err == nil || entry != nil {
			t.Errorf("FindRevoked(nil, crl) = (%+v, %v), want (nil, error)", entry, err)
		}
		if entry, err := FindRevoked(&x509.Certificate{}, crl); err == nil || entry != nil {
			t.Errorf("FindRevoked(nil serial cert, crl) = (%+v, %v), want (nil, error)", entry, err)
		}
		if entry, err := FindRevoked(&x509.Certificate{SerialNumber: revokedSerial}, nil); err == nil || entry != nil {
			t.Errorf("FindRevoked(cert, nil) = (%+v, %v), want (nil, error)", entry, err)
		}
		nilEntryCRL := &x509.RevocationList{
			RevokedCertificates: []pkix.RevokedCertificate{{SerialNumber: nil}},
		}
		if entry, err := FindRevoked(&x509.Certificate{SerialNumber: revokedSerial}, nilEntryCRL); err == nil || entry != nil {
			t.Errorf("FindRevoked(cert, nilEntryCRL) = (%+v, %v), want (nil, error)", entry, err)
		}
	})
}

func TestVerifyCriticalExtensions(t *testing.T) {
	mustMarshal := func(v any) []byte {
		t.Helper()
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatalf("asn1.Marshal(%T) failed: %v", v, err)
		}
		return b
	}

	caCert, caKey := generateTestCA(t, makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidCommonName, asn1.TagUTF8String, "Example CA")},
	}))
	_, otherKey := generateTestCA(t, makeRawDN(t, rawRDNSequence{
		{makeStringATV(oidCommonName, asn1.TagUTF8String, "Other CA")},
	}))

	var (
		oidReasonCode               = asn1.ObjectIdentifier{2, 5, 29, 21}
		oidDeltaCRLIndicator        = asn1.ObjectIdentifier{2, 5, 29, 27}
		oidIssuingDistributionPoint = asn1.ObjectIdentifier{2, 5, 29, 28}
		oidCertificateIssuer        = asn1.ObjectIdentifier{2, 5, 29, 29}
		// RFC 5612 documentation/example enterprise OID.
		oidUnknown = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 32473, 1}
	)

	reasonKeyCompromise := mustMarshal(asn1.Enumerated(1))
	deltaCRLVal := mustMarshal(1)
	idpIndirectVal := mustMarshal(struct {
		IndirectCRL bool `asn1:"optional,tag:4"`
	}{IndirectCRL: true})
	certIssuerVal := mustMarshal([]asn1.RawValue{{
		Class:      asn1.ClassContextSpecific,
		Tag:        4,
		IsCompound: true,
		Bytes:      caCert.RawSubject,
	}})

	now := time.Now().UTC().Truncate(time.Second)
	revokedAt := now.Add(-10 * time.Minute)

	tcs := []struct {
		name      string
		extraExts []pkix.Extension
		revoked   []pkix.RevokedCertificate
		signer    *ecdsa.PrivateKey
		wantErr   error
		wantOID   string
	}{
		{
			name: "non-critical CRL and entry extensions accepted",
			extraExts: []pkix.Extension{
				{Id: oidUnknown, Critical: false, Value: asn1.NullBytes},
			},
			revoked: []pkix.RevokedCertificate{{
				SerialNumber:   big.NewInt(10),
				RevocationTime: revokedAt,
				Extensions: []pkix.Extension{
					{Id: oidReasonCode, Critical: false, Value: reasonKeyCompromise},
					{Id: oidUnknown, Critical: false, Value: asn1.NullBytes},
				},
			}},
		},
		{
			name: "critical delta CRL indicator rejected",
			extraExts: []pkix.Extension{
				{Id: oidDeltaCRLIndicator, Critical: true, Value: deltaCRLVal},
			},
			wantErr: ErrUnhandledCriticalExt,
			wantOID: oidDeltaCRLIndicator.String(),
		},
		{
			name: "critical issuing distribution point rejected",
			extraExts: []pkix.Extension{
				{Id: oidIssuingDistributionPoint, Critical: true, Value: idpIndirectVal},
			},
			wantErr: ErrUnhandledCriticalExt,
			wantOID: oidIssuingDistributionPoint.String(),
		},
		{
			name: "critical unknown CRL extension rejected",
			extraExts: []pkix.Extension{
				{Id: oidUnknown, Critical: true, Value: asn1.NullBytes},
			},
			wantErr: ErrUnhandledCriticalExt,
			wantOID: oidUnknown.String(),
		},
		{
			name: "critical certificateIssuer on later entry rejected",
			revoked: []pkix.RevokedCertificate{
				{SerialNumber: big.NewInt(10), RevocationTime: revokedAt},
				{
					SerialNumber:   big.NewInt(20),
					RevocationTime: revokedAt,
					Extensions: []pkix.Extension{
						{Id: oidCertificateIssuer, Critical: true, Value: certIssuerVal},
					},
				},
			},
			wantErr: ErrUnhandledCriticalExt,
			wantOID: oidCertificateIssuer.String(),
		},
		{
			name: "critical unknown entry extension rejected",
			revoked: []pkix.RevokedCertificate{{
				SerialNumber:   big.NewInt(30),
				RevocationTime: revokedAt,
				Extensions: []pkix.Extension{
					{Id: oidUnknown, Critical: true, Value: asn1.NullBytes},
				},
			}},
			wantErr: ErrUnhandledCriticalExt,
			wantOID: oidUnknown.String(),
		},
		{
			name: "invalid signature fails before critical extension check",
			extraExts: []pkix.Extension{
				{Id: oidUnknown, Critical: true, Value: asn1.NullBytes},
			},
			signer:  otherKey,
			wantErr: ErrSignature,
		},
	}

	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			signer := tc.signer
			if signer == nil {
				signer = caKey
			}
			der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
				Number:              big.NewInt(1),
				ThisUpdate:          now.Add(-time.Hour),
				NextUpdate:          now.Add(time.Hour),
				ExtraExtensions:     tc.extraExts,
				RevokedCertificates: tc.revoked,
			}, caCert, signer)
			if err != nil {
				t.Fatalf("CreateRevocationList() failed: %v", err)
			}
			crl, err := Parse(der)
			if err != nil {
				t.Fatalf("Parse() failed: %v", err)
			}
			err = Verify(crl, caCert)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Verify() = %v, want %v", err, tc.wantErr)
			}
			if tc.wantOID != "" && !strings.Contains(err.Error(), tc.wantOID) {
				t.Errorf("Verify() error = %q, want OID %q", err.Error(), tc.wantOID)
			}
		})
	}
}
