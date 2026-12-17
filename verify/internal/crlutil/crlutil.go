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

// Package crlutil provides shared X.509 Certificate Revocation List fetching,
// parsing, issuer/signature verification, and revocation lookup helpers.
package crlutil

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/google/go-tdx-guest/verify/trust"
)

var (
	// ErrEmptyURLs is returned when Fetch is called with no URLs.
	ErrEmptyURLs = errors.New("no CRL URLs provided")

	// ErrFetch is returned when fetching a CRL over the network fails.
	ErrFetch = errors.New("failed to fetch CRL")

	// ErrParse is returned when parsing CRL bytes fails.
	ErrParse = errors.New("failed to parse CRL")

	// ErrIssuerMismatch is returned when a CRL's issuer DN does not match the
	// expected issuer certificate's subject DN.
	ErrIssuerMismatch = errors.New("issuer DN mismatch")

	// ErrSignature is returned when CRL signature verification fails.
	ErrSignature = errors.New("signature verification failed")

	// ErrUnhandledCriticalExt is returned when a CRL or CRL entry contains an
	// unhandled critical extension (RFC 5280 Sections 5.2 and 5.3).
	ErrUnhandledCriticalExt = errors.New("unhandled critical CRL extension")

	// ErrCRLNil is returned when a nil CRL is provided.
	ErrCRLNil = errors.New("CRL is nil")

	// ErrIssuerNil is returned when a nil issuer certificate is provided.
	ErrIssuerNil = errors.New("issuer certificate is nil")

	// ErrCertNil is returned when a nil certificate is provided.
	ErrCertNil = errors.New("certificate is nil")

	// ErrCertSerialNil is returned when a certificate has a nil serial number.
	ErrCertSerialNil = errors.New("certificate serial number is nil")

	// ErrCRLEntrySerialNil is returned when a CRL entry has a nil serial number.
	ErrCRLEntrySerialNil = errors.New("CRL entry serial number is nil")

	// oidDomainComponent is RFC 4519 / RFC 5280 §7.1 domainComponent (0.9.2342.19200300.100.1.25).
	oidDomainComponent = asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}
)

// Parse decodes DER- or PEM-encoded X.509 CRL bytes.
func Parse(body []byte) (*x509.RevocationList, error) {
	crl, err := parseDEROrPEM(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrParse, err)
	}
	return crl, nil
}

func parseDEROrPEM(body []byte) (*x509.RevocationList, error) {
	der := body
	if block, _ := pem.Decode(body); block != nil {
		der = block.Bytes
	}
	return x509.ParseRevocationList(der)
}

// Fetch retrieves and parses a CRL from the first succeeding URL in urls.
// Both network failures and malformed responses trigger fallback to subsequent
// mirror URLs.
func Fetch(ctx context.Context, getter trust.HTTPSGetter, urls []string) (*x509.RevocationList, error) {
	if len(urls) == 0 {
		return nil, ErrEmptyURLs
	}
	if getter == nil {
		getter = trust.DefaultHTTPSGetter()
	}

	var lastErr error
	for _, u := range urls {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrFetch, err)
		}
		_, body, err := trust.GetWith(ctx, getter, u)
		if err != nil {
			lastErr = fmt.Errorf("%w from %s: %v", ErrFetch, u, err)
			continue
		}
		crl, err := parseDEROrPEM(body)
		if err != nil {
			lastErr = fmt.Errorf("%w from %s: %v", ErrParse, u, err)
			continue
		}
		return crl, nil
	}
	return nil, lastErr
}

// Verify checks that crl was issued by issuer by validating Distinguished Name
// equivalence (RFC 5280 Sections 4.1.2.4 and 7.1) between crl.RawIssuer and
// issuer.RawSubject and verifying the CRL's cryptographic signature. It also
// rejects any unhandled critical CRL or CRL entry extensions (RFC 5280 Sections
// 5.2 and 5.3).
//
// TODO: Allow and validate IssuingDistributionPoint (2.5.29.28) and
// certificateIssuer (2.5.29.29) when adding indirect CRL support.
func Verify(crl *x509.RevocationList, issuer *x509.Certificate) error {
	if crl == nil {
		return ErrCRLNil
	}
	if issuer == nil {
		return ErrIssuerNil
	}
	if !EqualNames(crl.RawIssuer, issuer.RawSubject) {
		return fmt.Errorf("%w: CRL issuer %q does not match expected issuer %q", ErrIssuerMismatch, crl.Issuer.String(), issuer.Subject.String())
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("%w: %v", ErrSignature, err)
	}
	return checkCriticalExtensions(crl)
}

// checkCriticalExtensions rejects any critical CRL or CRL entry extension,
// because crypto/x509 does not inspect ext.Critical on RevocationList and no
// critical CRL extensions are currently processed (RFC 5280 Sections 5.2 and 5.3).
func checkCriticalExtensions(crl *x509.RevocationList) error {
	if oid, found := findCriticalExtension(crl.Extensions); found {
		return fmt.Errorf("%w: OID %s", ErrUnhandledCriticalExt, oid)
	}
	for i := range crl.RevokedCertificates {
		entry := &crl.RevokedCertificates[i]
		if oid, found := findCriticalExtension(entry.Extensions); found {
			return fmt.Errorf("%w: entry %d (serial %v), OID %s", ErrUnhandledCriticalExt, i, entry.SerialNumber, oid)
		}
	}
	return nil
}

func findCriticalExtension(exts []pkix.Extension) (asn1.ObjectIdentifier, bool) {
	for _, ext := range exts {
		if ext.Critical {
			return ext.Id, true
		}
	}
	return nil, false
}

// FindRevoked returns the matching revocation entry if cert's serial number
// appears in crl, or (nil, nil) if cert is not revoked. It returns an error if
// cert, cert.SerialNumber, crl, or any inspected CRL entry serial number is nil.
// Callers must verify crl with Verify (including critical extension checks)
// before relying on the result.
func FindRevoked(cert *x509.Certificate, crl *x509.RevocationList) (*pkix.RevokedCertificate, error) {
	if cert == nil {
		return nil, ErrCertNil
	}
	if cert.SerialNumber == nil {
		return nil, ErrCertSerialNil
	}
	if crl == nil {
		return nil, ErrCRLNil
	}
	for i := range crl.RevokedCertificates {
		entry := crl.RevokedCertificates[i]
		if entry.SerialNumber == nil {
			return nil, ErrCRLEntrySerialNil
		}
		if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return &entry, nil
		}
	}
	return nil, nil
}

// rawRDNSequence mirrors RFC 5280 Appendix A.1 RDNSequence while preserving raw
// ASN.1 attribute value tags for RFC 5280 §7.1 comparison.
type rawRDNSequence []rawRDNSET

// rawRDNSET ends in "SET" so encoding/asn1 decodes ASN.1 SET (tag 17).
type rawRDNSET []rawAttributeTypeAndValue

type rawAttributeTypeAndValue struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

// EqualNames reports whether two DER-encoded X.509 Distinguished Names are
// equivalent according to RFC 5280 Section 4.1.2.4 and Section 7.1:
//   - Both DNs must be valid, non-empty ASN.1 RDNSequences with non-empty RDNs
//     and no trailing bytes.
//   - RDN sequences must have the same length and matching RDNs in order.
//   - Multi-valued RDNs (SETs) are compared as unordered sets.
//   - PrintableString and UTF8String values are compared across types using
//     case-insensitive, whitespace-normalized comparison (RFC 4518 §2.6.1).
//   - domainComponent IA5String values are compared case-insensitively.
//   - All other ASN.1 attribute value types fall back to exact DER comparison.
func EqualNames(rawA, rawB []byte) bool {
	rdnsA, ok := parseValidRDNSequence(rawA)
	if !ok {
		return false
	}
	if bytes.Equal(rawA, rawB) {
		return true
	}

	rdnsB, ok := parseValidRDNSequence(rawB)
	if !ok || len(rdnsA) != len(rdnsB) {
		return false
	}
	for i := range rdnsA {
		if !equalRDN(rdnsA[i], rdnsB[i]) {
			return false
		}
	}
	return true
}

func parseValidRDNSequence(raw []byte) (rawRDNSequence, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var rdns rawRDNSequence
	rest, err := asn1.Unmarshal(raw, &rdns)
	if err != nil || len(rest) != 0 || len(rdns) == 0 {
		return nil, false
	}
	for _, rdn := range rdns {
		if len(rdn) == 0 {
			return nil, false
		}
	}
	return rdns, true
}

func equalRDN(a, b rawRDNSET) bool {
	if len(a) != len(b) {
		return false
	}
	matched := make([]bool, len(b))
	for _, atvA := range a {
		found := false
		for j, atvB := range b {
			if matched[j] {
				continue
			}
			if equalAttributeTypeAndValue(atvA, atvB) {
				matched[j] = true
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func equalAttributeTypeAndValue(a, b rawAttributeTypeAndValue) bool {
	if !a.Type.Equal(b.Type) {
		return false
	}
	if sA, okA := decodeDirectoryString(a.Value); okA {
		if sB, okB := decodeDirectoryString(b.Value); okB {
			return strings.EqualFold(normalizeDirectoryString(sA), normalizeDirectoryString(sB))
		}
	}
	if a.Type.Equal(oidDomainComponent) {
		if sA, okA := decodeIA5String(a.Value); okA {
			if sB, okB := decodeIA5String(b.Value); okB {
				return strings.EqualFold(sA, sB)
			}
		}
	}
	return bytes.Equal(a.Value.FullBytes, b.Value.FullBytes)
}

func decodeDirectoryString(v asn1.RawValue) (string, bool) {
	if v.Class != asn1.ClassUniversal || v.IsCompound {
		return "", false
	}
	switch v.Tag {
	case asn1.TagPrintableString:
		if !isASCII(v.Bytes) {
			return "", false
		}
		return string(v.Bytes), true
	case asn1.TagUTF8String:
		if !utf8.Valid(v.Bytes) {
			return "", false
		}
		return string(v.Bytes), true
	default:
		return "", false
	}
}

func decodeIA5String(v asn1.RawValue) (string, bool) {
	if v.Class != asn1.ClassUniversal || v.IsCompound || v.Tag != asn1.TagIA5String {
		return "", false
	}
	if !isASCII(v.Bytes) {
		return "", false
	}
	return string(v.Bytes), true
}

func isASCII(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// normalizeDirectoryString trims leading and trailing whitespace and collapses
// consecutive internal whitespace to a single ASCII space per RFC 4518 §2.6.1.
// A non-empty string consisting entirely of whitespace reduces to a single space.
func normalizeDirectoryString(s string) string {
	fields := strings.Fields(s)
	if len(fields) == 0 && len(s) > 0 {
		return " "
	}
	return strings.Join(fields, " ")
}
