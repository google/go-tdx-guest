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

package testing

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/testing/testdata"
	"google.golang.org/protobuf/proto"
)

const p256CoordSize = 32

// QuoteSigner signs synthetic TDX V4 quotes with an ephemeral ECDSA P-256 PCK
// certificate chain derived from the embedded sample quote. Quotes it signs
// pass verify.TdxQuote and verify.RawTdxQuote when Options.TrustedRoots is set
// to TrustedRoots and GetCollateral is false. QuoteSigner is safe for
// concurrent use.
type QuoteSigner struct {
	rootCert  *x509.Certificate
	attestKey *ecdsa.PrivateKey
	baseQuote *pb.QuoteV4
}

// NewQuoteSigner returns a QuoteSigner backed by fresh ephemeral ECDSA P-256
// keys. It re-signs the sample PCK chain while preserving subjects, CRL
// distribution points, and the leaf SGX extension, and binds a fresh
// attestation key into the QE report signed by the ephemeral PCK leaf.
func NewQuoteSigner() (*QuoteSigner, error) {
	anyQuote, err := abi.QuoteToProto(testdata.RawQuote)
	if err != nil {
		return nil, fmt.Errorf("parse sample quote: %w", err)
	}
	baseQuote, ok := anyQuote.(*pb.QuoteV4)
	if !ok {
		return nil, fmt.Errorf("sample quote has type %T, want *pb.QuoteV4", anyQuote)
	}

	signedData := baseQuote.GetSignedData()
	certData := signedData.GetCertificationData()
	qeCertData := certData.GetQeReportCertificationData()
	pckChainData := qeCertData.GetPckCertificateChainData()
	origChain := pckChainData.GetPckCertChain()

	origLeaf, origInter, origRoot, err := parsePCKChainPEM(origChain)
	if err != nil {
		return nil, fmt.Errorf("parse sample PCK chain: %w", err)
	}
	rootCert, leafKey, newChainPEM, err := resignPCKChain(origLeaf, origInter, origRoot)
	if err != nil {
		return nil, fmt.Errorf("re-sign sample PCK chain: %w", err)
	}

	attestKey, err := generateP256Key()
	if err != nil {
		return nil, fmt.Errorf("generate attestation key: %w", err)
	}
	attestPub := encodeP256PublicKey(&attestKey.PublicKey)

	// Bind attestation key and QE auth data into QE report data per Intel TDX quote verification.
	h := sha256.New()
	h.Write(attestPub)
	h.Write(qeCertData.GetQeAuthData().GetData())
	qeReportData := make([]byte, abi.ReportDataSize)
	copy(qeReportData, h.Sum(nil))
	qeCertData.GetQeReport().ReportData = qeReportData

	rawQEReport, err := abi.EnclaveReportToAbiBytes(qeCertData.GetQeReport())
	if err != nil {
		return nil, fmt.Errorf("encode QE report: %w", err)
	}
	qeReportSig, err := signP256(leafKey, rawQEReport)
	if err != nil {
		return nil, fmt.Errorf("sign QE report: %w", err)
	}

	sizeDelta := int64(len(newChainPEM)) - int64(len(origChain))
	signedData.Signature = nil
	signedData.EcdsaAttestationKey = attestPub
	qeCertData.QeReportSignature = qeReportSig
	pckChainData.PckCertChain = newChainPEM
	pckChainData.Size = uint32(len(newChainPEM))
	certData.Size = uint32(int64(certData.GetSize()) + sizeDelta)
	baseQuote.SignedDataSize = uint32(int64(baseQuote.GetSignedDataSize()) + sizeDelta)

	return &QuoteSigner{
		rootCert:  rootCert,
		attestKey: attestKey,
		baseQuote: baseQuote,
	}, nil
}

// TrustedRoots returns a new CertPool trusting only this signer's ephemeral
// root CA.
func (s *QuoteSigner) TrustedRoots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(s.rootCert)
	return pool
}

// SignQuoteV4 clones the base QuoteV4, calls mutate on its TDQuoteBody when
// non-nil, and signs the quote header and body with the ephemeral attestation
// key. The returned quote shares no memory with the signer.
func (s *QuoteSigner) SignQuoteV4(mutate func(*pb.TDQuoteBody)) (*pb.QuoteV4, error) {
	q := proto.Clone(s.baseQuote).(*pb.QuoteV4)
	if mutate != nil {
		mutate(q.GetTdQuoteBody())
	}
	headerBytes, err := abi.HeaderToAbiBytes(q.GetHeader())
	if err != nil {
		return nil, fmt.Errorf("encode header: %w", err)
	}
	bodyBytes, err := abi.TdQuoteBodyToAbiBytes(q.GetTdQuoteBody())
	if err != nil {
		return nil, fmt.Errorf("encode TD quote body: %w", err)
	}
	sig, err := signP256(s.attestKey, headerBytes, bodyBytes)
	if err != nil {
		return nil, fmt.Errorf("sign quote: %w", err)
	}
	q.GetSignedData().Signature = sig
	return q, nil
}

// SignQuoteV4Raw is like SignQuoteV4 and returns the signed quote in its raw
// ABI encoding.
func (s *QuoteSigner) SignQuoteV4Raw(mutate func(*pb.TDQuoteBody)) ([]byte, error) {
	q, err := s.SignQuoteV4(mutate)
	if err != nil {
		return nil, err
	}
	return abi.QuoteToAbiBytes(q)
}

func parsePCKChainPEM(chainPEM []byte) (leaf, inter, root *x509.Certificate, err error) {
	var certs [3]*x509.Certificate
	rem := chainPEM
	for i := range certs {
		var block *pem.Block
		block, rem = pem.Decode(rem)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, nil, nil, fmt.Errorf("expected 3 CERTIFICATE PEM blocks, got %d", i)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("parse certificate %d: %w", i, err)
		}
		certs[i] = cert
	}
	if len(rem) != 0 {
		return nil, nil, nil, fmt.Errorf("unexpected %d trailing byte(s) after PCK chain", len(rem))
	}
	return certs[0], certs[1], certs[2], nil
}

func resignPCKChain(origLeaf, origInter, origRoot *x509.Certificate) (rootCert *x509.Certificate, leafKey *ecdsa.PrivateKey, chainPEM []byte, err error) {
	now := time.Now().UTC().Truncate(time.Second)
	// Span the sample leaf's original window (for fixed-date tests) and 10 years ahead.
	notBefore := origLeaf.NotBefore
	if cutoff := now.Add(-24 * time.Hour); cutoff.Before(notBefore) {
		notBefore = cutoff
	}
	notAfter := now.AddDate(10, 0, 0)
	if origLeaf.NotAfter.After(notAfter) {
		notAfter = origLeaf.NotAfter
	}

	rootKey, rootCert, rootDER, err := issueCert(origRoot, nil, nil, notBefore, notAfter, nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issue root certificate: %w", err)
	}
	interKey, interCert, interDER, err := issueCert(origInter, rootCert, rootKey, notBefore, notAfter, nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issue intermediate certificate: %w", err)
	}
	sgxExt, err := findSGXExtension(origLeaf)
	if err != nil {
		return nil, nil, nil, err
	}
	leafKey, _, leafDER, err := issueCert(origLeaf, interCert, interKey, notBefore, notAfter, []pkix.Extension{sgxExt})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("issue leaf certificate: %w", err)
	}

	var buf bytes.Buffer
	for _, der := range [][]byte{leafDER, interDER, rootDER} {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
			return nil, nil, nil, fmt.Errorf("encode PEM certificate: %w", err)
		}
	}
	return rootCert, leafKey, buf.Bytes(), nil
}

// generateP256Key uses crypto/ecdh with a PKCS #8 round trip to avoid importing
// crypto/elliptic.
func generateP256Key() (*ecdsa.PrivateKey, error) {
	ecdhKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate P-256 key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(ecdhKey)
	if err != nil {
		return nil, fmt.Errorf("marshal P-256 key: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse P-256 key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("parsed P-256 key has type %T, want *ecdsa.PrivateKey", parsed)
	}
	return key, nil
}

func issueCert(orig, parent *x509.Certificate, signerKey *ecdsa.PrivateKey, notBefore, notAfter time.Time, extraExts []pkix.Extension) (*ecdsa.PrivateKey, *x509.Certificate, []byte, error) {
	key, err := generateP256Key()
	if err != nil {
		return nil, nil, nil, err
	}
	ski := sha256.Sum256(encodeP256PublicKey(&key.PublicKey))
	// Populate SKI, AKI, and CRLDistributionPoints so the leaf retains the 6
	// extensions required by pcs.PckCertificateExtensions.
	tmpl := &x509.Certificate{
		SerialNumber:          orig.SerialNumber,
		Subject:               orig.Subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              orig.KeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  orig.IsCA,
		SubjectKeyId:          ski[:20],
		CRLDistributionPoints: orig.CRLDistributionPoints,
		ExtraExtensions:       extraExts,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
	}
	if parent == nil {
		parent = tmpl
		signerKey = key
	} else {
		tmpl.AuthorityKeyId = parent.SubjectKeyId
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signerKey)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return key, cert, der, nil
}

func findSGXExtension(cert *x509.Certificate) (pkix.Extension, error) {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(pcs.OidSgxExtension) {
			return ext, nil
		}
	}
	return pkix.Extension{}, errors.New("SGX extension not found in sample PCK leaf certificate")
}

func encodeP256PublicKey(pub *ecdsa.PublicKey) []byte {
	out := make([]byte, 2*p256CoordSize)
	pub.X.FillBytes(out[:p256CoordSize])
	pub.Y.FillBytes(out[p256CoordSize:])
	return out
}

func signP256(key *ecdsa.PrivateKey, parts ...[]byte) ([]byte, error) {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, h.Sum(nil))
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 2*p256CoordSize)
	r.FillBytes(sig[:p256CoordSize])
	s.FillBytes(sig[p256CoordSize:])
	return sig, nil
}
