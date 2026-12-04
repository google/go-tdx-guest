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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"net/url"
	"time"

	"github.com/google/go-tdx-guest/verify/trust"
)

const generalNameTagURI = 6

var oidExtCRLDistributionPoints = asn1.ObjectIdentifier{2, 5, 29, 31}

// RFC 5280 Section 4.2.1.13 CRLDistributionPoints ASN.1 definitions:
// https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.13
type asn1DistributionPoint struct {
	DistributionPoint asn1DistributionPointName `asn1:"optional,tag:0"`
	Reason            asn1.BitString            `asn1:"optional,tag:1"`
	CRLIssuer         []asn1.RawValue           `asn1:"optional,tag:2"`
}

type asn1DistributionPointName struct {
	FullName     []asn1.RawValue  `asn1:"optional,tag:0"`
	RelativeName pkix.RDNSequence `asn1:"optional,tag:1"`
}

type crlDistributionPoint struct {
	urls         []string
	hasCRLIssuer bool
}

// verifyRevocations checks each non-root certificate in the verified DICE chain
// against direct CRLs advertised in its CRLDistributionPoints (OID 2.5.29.31).
//
// TODO: Support RFC 5280 indirect CRLs (cRLIssuer, IssuingDistributionPoint
// indirectCRL, certificateIssuer entry extensions, and per-call CRL caching
// for shared indirect CRLs) in a follow-up PR.
func verifyRevocations(ctx context.Context, chain []*x509.Certificate, getter trust.HTTPSGetter, now time.Time) error {
	if getter == nil {
		getter = trust.DefaultHTTPSGetter()
	}

	for i := 0; i < len(chain)-1; i++ {
		cert := chain[i]
		dps, err := parseCRLDistributionPoints(cert)
		if err != nil {
			return fmt.Errorf("chain[%d] (%s): %w", i, cert.Subject.CommonName, err)
		}
		if len(dps) == 0 {
			continue
		}
		for _, dp := range dps {
			if dp.hasCRLIssuer {
				return fmt.Errorf("chain[%d] (%s): %w: indirect CRL (cRLIssuer) is not yet supported", i, cert.Subject.CommonName, ErrCRLIssuerInvalid)
			}
		}

		issuer := chain[i+1]
		if issuer.KeyUsage&x509.KeyUsageCRLSign == 0 {
			return fmt.Errorf("chain[%d] (%s): %w: issuer %q missing cRLSign key usage", i, cert.Subject.CommonName, ErrCRLIssuerInvalid, issuer.Subject.CommonName)
		}

		for _, dp := range dps {
			crl, err := fetchAndParseCRL(ctx, getter, dp.urls)
			if err != nil {
				return fmt.Errorf("chain[%d] (%s): %w", i, cert.Subject.CommonName, err)
			}
			if err := verifyCRL(crl, issuer, now); err != nil {
				return fmt.Errorf("chain[%d] (%s): %w", i, cert.Subject.CommonName, err)
			}
			if err := checkCertNotRevoked(cert, crl); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseCRLDistributionPoints(cert *x509.Certificate) ([]crlDistributionPoint, error) {
	extVal, found := findExtensionValue(cert.Extensions, oidExtCRLDistributionPoints)
	if !found {
		return nil, nil
	}

	var rawDPs []asn1DistributionPoint
	if err := unmarshalASN1Exact(extVal, &rawDPs); err != nil {
		return nil, fmt.Errorf("%w: malformed CRLDistributionPoints extension: %v", ErrCRLParse, err)
	}

	result := make([]crlDistributionPoint, 0, len(rawDPs))
	for _, rawDP := range rawDPs {
		var urls []string
		for _, gn := range rawDP.DistributionPoint.FullName {
			if gn.Class != asn1.ClassContextSpecific || gn.Tag != generalNameTagURI {
				continue
			}
			rawURL := string(gn.Bytes)
			parsed, err := url.Parse(rawURL)
			if err == nil && parsed.Scheme == "https" && parsed.Host != "" {
				urls = append(urls, rawURL)
			}
		}
		if len(urls) == 0 {
			return nil, fmt.Errorf("%w: distribution point has no HTTPS URI", ErrCRLURLInvalid)
		}
		result = append(result, crlDistributionPoint{
			urls:         urls,
			hasCRLIssuer: len(rawDP.CRLIssuer) > 0,
		})
	}
	return result, nil
}

func fetchAndParseCRL(ctx context.Context, getter trust.HTTPSGetter, urls []string) (*x509.RevocationList, error) {
	lastErr := ErrCRLURLInvalid
	for _, u := range urls {
		_, body, err := trust.GetWith(ctx, getter, u)
		if err != nil {
			lastErr = fmt.Errorf("%w from %s: %v", ErrCRLFetch, u, err)
			continue
		}
		der := body
		if block, _ := pem.Decode(body); block != nil {
			der = block.Bytes
		}
		crl, err := x509.ParseRevocationList(der)
		if err != nil {
			lastErr = fmt.Errorf("%w from %s: %v", ErrCRLParse, u, err)
			continue
		}
		return crl, nil
	}
	return nil, lastErr
}

func verifyCRL(crl *x509.RevocationList, issuer *x509.Certificate, now time.Time) error {
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) {
		return fmt.Errorf("%w: CRL issuer %q does not match expected issuer %q", ErrCRLVerify, crl.Issuer.String(), issuer.Subject.String())
	}
	// TODO: Extend this check when additional DICE signing profiles (such as
	// post-quantum algorithms like ML-DSA-87) are introduced.
	if crl.SignatureAlgorithm != x509.ECDSAWithSHA384 {
		return fmt.Errorf("%w: CRL signature algorithm %s, expected %s", ErrCRLVerify, crl.SignatureAlgorithm, x509.ECDSAWithSHA384)
	}
	if err := crl.CheckSignatureFrom(issuer); err != nil {
		return fmt.Errorf("%w: signature check failed: %v", ErrCRLVerify, err)
	}
	if now.Before(crl.ThisUpdate) {
		return fmt.Errorf("%w: CRL not valid until %s (now: %s)", ErrCRLExpired, crl.ThisUpdate.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if crl.NextUpdate.IsZero() || now.After(crl.NextUpdate) {
		return fmt.Errorf("%w: CRL expired at %s (now: %s)", ErrCRLExpired, crl.NextUpdate.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	return nil
}

func checkCertNotRevoked(cert *x509.Certificate, crl *x509.RevocationList) error {
	for _, entry := range crl.RevokedCertificates {
		if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return fmt.Errorf("%w: %q (serial %s) revoked at %s", ErrCertRevoked, cert.Subject.CommonName, cert.SerialNumber.String(), entry.RevocationTime.UTC().Format(time.RFC3339))
		}
	}
	return nil
}
