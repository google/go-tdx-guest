// Copyright 2023 Google LLC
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

// Package verify provides the library functions to verify a TDX quote
package verify

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"reflect"
	"strings"
	"time"

	"github.com/google/go-tdx-guest/abi"
	"github.com/google/go-tdx-guest/pcs"
	ccpb "github.com/google/go-tdx-guest/proto/checkconfig"
	pb "github.com/google/go-tdx-guest/proto/tdx"
	"github.com/google/go-tdx-guest/verify/internal/crlutil"
	"github.com/google/go-tdx-guest/verify/trust"
	"github.com/google/logger"
	"go.uber.org/multierr"
)

var (

	// Embedded certificate used when trusted root is nil
	//go:embed trusted_root.pem
	defaultRootCertByte []byte

	trustedRootCertificate *x509.Certificate

	// ErrOptionsNil error returned when options parameter is empty
	ErrOptionsNil = errors.New("options parameter is empty")
	// ErrPCKCertChainNil error returned when PCK certificate chain field is empty in quote
	ErrPCKCertChainNil = errors.New("PCK certificate chain is empty")
	// ErrPCKCertChainInvalid error returned when PCK certificate chain has incomplete certificates
	ErrPCKCertChainInvalid = errors.New("incomplete PCK Certificate chain found, should contain 3 concatenated PEM-formatted 'CERTIFICATE'-type block (PCK Leaf Cert||Intermediate CA Cert||Root CA Cert)")
	// ErrRootCertNil error returned when Root CA certificate is empty
	ErrRootCertNil = errors.New("root certificate is empty")
	// ErrPCKCertNil error returned when PCK leaf certificate is empty
	ErrPCKCertNil = errors.New("PCK certificate is empty")
	// ErrIntermediateCertNil error returned when Intermediate CA certificate is empty
	ErrIntermediateCertNil = errors.New("intermediate certificate is empty")
	// ErrCertPubKeyType error returned when certificate public key is not of type ecdsa
	ErrCertPubKeyType = errors.New("certificate public key is not of type ecdsa public key")
	// ErrPublicKeySize error returned when public key bytes are of unexpected size
	ErrPublicKeySize = errors.New("public key is of unexpected size")
	// ErrKeyMismatch error returned when trusted public key is different from root CA certificate's public key
	ErrKeyMismatch = errors.New("root certificate's public key does not match with trusted public key")
	// ErrHashVerificationFail error returned when message digest verification failed using quote's
	ErrHashVerificationFail = errors.New("unable to verify message digest using quote's signature and ecdsa attestation key")
	// ErrSHA56VerificationFail error returned when sha256 verification fails
	ErrSHA56VerificationFail = errors.New("QE Report Data does not match with value of SHA 256 calculated over the concatenation of ECDSA Attestation Key and QE Authenticated Data")
	// ErrPckCertCANil error returned when CA is missing in PCK Certificate
	ErrPckCertCANil = errors.New("could not find CA from PCK certificate")
	// ErrEmptyRootCRLUrl error returned when QE identity issuer's chain root certificate has empty CRL distribution points
	ErrEmptyRootCRLUrl = errors.New("empty url found in QeIdentity issuer's chain which is required to receive ROOT CA CRL")
	// ErrCollateralNil error returned when collaterals are missing
	ErrCollateralNil = errors.New("collateral received is an empty structure")
	// ErrMissingPckCrl error returned when PCK CRL is missing
	ErrMissingPckCrl = errors.New("missing PCK CRL in the collaterals obtained")
	// ErrMissingRootCaCrl error returned when Root CA CRL CRL is missing
	ErrMissingRootCaCrl = errors.New("missing ROOT CA CRL in the collaterals obtained")
	// ErrMissingTcbInfoBody error returned when TCB info body is missing
	ErrMissingTcbInfoBody = errors.New("missing tcbInfo body in the collaterals obtained")
	// ErrMissingEnclaveIdentityBody error returned when Enclave Identity body is missing
	ErrMissingEnclaveIdentityBody = errors.New("missing enclaveIdentity body in the collaterals obtained")
	// ErrTcbInfoNil error returned when tcbInfo response structure is missing
	ErrTcbInfoNil = errors.New("tcbInfo is empty in collaterals")
	// ErrQeIdentityNil error returned when QeIdentity response structure is missing
	ErrQeIdentityNil = errors.New("QeIdentity is empty in collaterals")
	// ErrMissingPckExt error returned when pckCertExtensions is missing
	ErrMissingPckExt = errors.New("missing PCK certificate's extension from SGX PCK Certificate")
	// ErrMissingPCKCrlSigningCert error returned when signing certificate is missing in issuer chain of PCK CRL
	ErrMissingPCKCrlSigningCert = errors.New("missing signing certificate in the issuer chain of PCK CRL")
	// ErrMissingPCKCrlRootCert error returned when root certificate is missing in issuer chain of PCK CRL
	ErrMissingPCKCrlRootCert = errors.New("missing root certificate in the issuer chain of PCK CRL")
	// ErrMissingTcbInfoSigningCert error returned when signing certificate is missing in issuer chain of tcbInfo
	ErrMissingTcbInfoSigningCert = errors.New("missing signing certificate in the issuer chain of tcbInfo")
	// ErrMissingTcbInfoRootCert error returned when root certificate is missing in issuer chain of tcbInfo
	ErrMissingTcbInfoRootCert = errors.New("missing root certificate in the issuer chain of tcbInfo")
	// ErrMissingQeIdentitySigningCert error returned when signing certificate is missing in issuer chain of QeIdentity
	ErrMissingQeIdentitySigningCert = errors.New("missing signing certificate in the issuer chain of QeIdentity")
	// ErrMissingQeIdentityRootCert error returned when root certificate is missing in issuer chain of QeIdentity
	ErrMissingQeIdentityRootCert = errors.New("missing root certificate in the issuer chain of QeIdentity")
	// ErrRootCaCrlExpired error returned when Root CA CRL is expired
	ErrRootCaCrlExpired = errors.New("root CA CRL has expired")
	// ErrPCKCrlExpired error returned when PCK CRL is expired
	ErrPCKCrlExpired = errors.New("PCK CRL has expired")
	// ErrTcbInfoExpired error returned when tcbInfo response is expired
	ErrTcbInfoExpired = errors.New("tcbInfo has expired")
	// ErrQeIdentityExpired error returned when QeIdentity response is expired
	ErrQeIdentityExpired = errors.New("QeIdentity has expired")
	// ErrPCKCrlSigningCertExpired error returned when PCK CRL signing certificate is expired
	ErrPCKCrlSigningCertExpired = errors.New("PCK CRL signing certificate has expired")
	// ErrPCKCrlRootCertExpired error returned when PCK CRL root certificate is expired
	ErrPCKCrlRootCertExpired = errors.New("PCK CRL root certificate has expired")
	// ErrTcbInfoSigningCertExpired error returned when tcbInfo signing certificate is expired
	ErrTcbInfoSigningCertExpired = errors.New("tcbInfo signing certificate has expired")
	// ErrTcbInfoRootCertExpired error returned when tcbInfo root certificate is expired
	ErrTcbInfoRootCertExpired = errors.New("tcbInfo root certificate has expired")
	// ErrQeIdentitySigningCertExpired error returned when QeIdentity signing certificate is expired
	ErrQeIdentitySigningCertExpired = errors.New("QeIdentity signing certificate has expired")
	// ErrQeIdentityRootCertExpired error returned when QeIdentity root certificate is expired
	ErrQeIdentityRootCertExpired = errors.New("QeIdentity root certificate has expired")
	// ErrCrlEmpty error returned when Certificate Revocation list is empty
	ErrCrlEmpty = errors.New("CRL is empty")
	// ErrTrustedCertEmpty error returned when no trusted certificate is provided for verification
	ErrTrustedCertEmpty = errors.New("trusted certificate is empty")
	// ErrRevocationCheckFailed error returned when CheckRevocations parameter is set to true and GetCollateral is set to false
	ErrRevocationCheckFailed = errors.New("unable to check for certificate revocation as GetCollateral parameter in the options is set to false")
	// ErrTcbInfoTcbLevelsMissing error returned when TCBLevels array in TCB info is of length 0
	ErrTcbInfoTcbLevelsMissing = errors.New("tcbInfo contains empty TcbLevels")
	// ErrQeIdentityTcbLevelsMissing error returned when TCBLevels array in QE Identity is of length 0
	ErrQeIdentityTcbLevelsMissing = errors.New("QeIdentity contains empty TcbLevels")
	// ErrPckLeafCertExpired error returned when PCK Leaf certificate has expired
	ErrPckLeafCertExpired = errors.New("PCK leaf certificate in PCK certificate chain has expired")
	// ErrRootCaCertExpired error returned when Root CA certificate has expired
	ErrRootCaCertExpired = errors.New("root CA certificate in PCK certificate chain has expired")
	// ErrIntermediateCaCertExpired error returned when Intermediate CA certificate has expired
	ErrIntermediateCaCertExpired = errors.New("intermediate CA certificate in PCK certificate chain has expired")
	// ErrTdxTcbStatus error returned when TDX TCB status is out of date
	ErrTdxTcbStatus = errors.New("unable to find latest status of TDX TCB, it is now OutOfDate")
	// ErrEnclaveTcbStatus error returned when Enclave TCB status is out of date
	ErrEnclaveTcbStatus = errors.New("unable to find latest status of Enclave TCB, it is now OutOfDate")
	// ErrCertNil error returned when certificate is not provided
	ErrCertNil = errors.New("certificate is nil")
	// ErrParentCertNil error returned when parent certificate is not provided
	ErrParentCertNil = errors.New("parent certificate is nil")
	// ErrTcbTdRelaunchAdvised error returned when the host platform (Microcode/FW) is outdated
	ErrTcbTdRelaunchAdvised = errors.New("the host platform (Microcode/FW) is outdated. Update the host platform and restart the TD")
	// ErrTcbTdRelaunchAdvicedConfiguratonNeeded error returned when the host is outdated and the TD's specific configuration is insecure
	ErrTcbTdRelaunchAdvicedConfiguratonNeeded = errors.New("the host is outdated and the TD's specific configuration is insecure. Modify the TD configuration, update the host, and restart the TD")
	// ErrMinTcbDateRequiresCollateral error returned when MinTcbDate is set without GetCollateral enabled
	ErrMinTcbDateRequiresCollateral = errors.New("MinTcbDate check requires GetCollateral to be true")
)

const (
	pubKeySize        = 64
	pubKeyHeaderByte  = 0x04
	tcbInfoVersion    = 3.0
	qeIdentityVersion = 2.0

	rootCertPhrase           = "Intel SGX Root CA"
	intermediateCertPhrase   = "Intel SGX PCK Platform CA"
	pckCertPhrase            = "Intel SGX PCK Certificate"
	processorIssuer          = "Intel SGX PCK Processor CA"
	processorIssuerID        = "processor"
	platformIssuer           = "Intel SGX PCK Platform CA"
	platformIssuerID         = "platform"
	tcbInfoPhrase            = "tcbInfo"
	enclaveIdentityPhrase    = "enclaveIdentity"
	signaturePhrase          = "signature"
	certificateType          = "CERTIFICATE"
	tcbInfoID                = "TDX"
	qeIdentityID             = "TD_QE"
	tcbSigningPhrase         = "Intel SGX TCB Signing"
	tcbInfoTdxModuleIDPrefix = "TDX_"
)

// Options represents verification options for a TDX attestation quote.
type Options struct {
	// CheckRevocations set to true if the verifier should retrieve the CRL from the network and check
	// if the PCK certificate chain have been revoked.
	CheckRevocations bool
	// GetCollateral set to true if the verifier should retrieve the collaterals from the network using PCS.
	GetCollateral bool
	// Getter takes a URL and returns the body of its contents. By default uses http.Get and returns the header and body
	// If Getter implements trust.ContextHTTPSGetter, the context will be forwarded.
	//
	// For the TCB info and QE identity URLs, the body must be the JSON object that Intel PCS returns. Its "tcbInfo"
	// or "enclaveIdentity" field and its "signature" field must have exactly these names. The signature is verified
	// over the bytes of the "tcbInfo" or "enclaveIdentity" field as they appear in the body, and the values used
	// for verification are decoded from those bytes. Other fields of the body are ignored.
	Getter trust.HTTPSGetter
	// Now is a time set at which to verify the validity of certificates and collaterals. If unset, uses defaultTimeset().
	Now *TimeSet
	// TrustedRoots specifies the root CertPool to trust when verifying PCK certificate chain.
	// If nil, embedded certificate will be used
	TrustedRoots *x509.CertPool
	// DisableTcbStatusCheck set to true if the verifier should NOT check TCB status reported by Intel PCS.
	DisableTcbStatusCheck bool
	// MinTcbDate is the minimum date for TCB status to be considered valid.
	// If unset, the default is a zero value, which means no minimum date is enforced.
	MinTcbDate time.Time

	chain             *PCKCertificateChain
	collateral        *Collateral
	pckCertExtensions *pcs.PckExtensions
}

// TimeSet holds a set of time instances to ensure accurate timing comparison.
type TimeSet struct {
	PckCertChain time.Time
	TcbInfo      time.Time
	QeIdentity   time.Time
	PckCrl       time.Time
	RootCaCrl    time.Time
}

func defaultTimeSet() *TimeSet {
	return &TimeSet{
		PckCertChain: time.Now(),
		TcbInfo:      time.Now(),
		QeIdentity:   time.Now(),
		PckCrl:       time.Now(),
		RootCaCrl:    time.Now(),
	}
}

// DefaultOptions returns a useful default verification option setting
func DefaultOptions() *Options {
	return &Options{
		Getter:                trust.DefaultHTTPSGetter(),
		Now:                   defaultTimeSet(),
		DisableTcbStatusCheck: false,
	}
}

type tdQuoteBodyOptions struct {
	tcbInfo               pcs.TcbInfo
	pckCertExtensions     *pcs.PckExtensions
	disableTcbStatusCheck bool
	minTcbDate            time.Time
}

type qeReportOptions struct {
	qeIdentity            *pcs.EnclaveIdentity
	disableTcbStatusCheck bool
	minTcbDate            time.Time
}

// PCKCertificateChain contains certificate chains
type PCKCertificateChain struct {
	PCKCertificate          *x509.Certificate // PCK Leaf certificate
	RootCertificate         *x509.Certificate // Root CA certificate
	IntermediateCertificate *x509.Certificate // Intermediate CA certificate
}

// Collateral contains information received from Intel PCS API service
type Collateral struct {
	PckCrlIssuerIntermediateCertificate     *x509.Certificate
	PckCrlIssuerRootCertificate             *x509.Certificate
	PckCrl                                  *x509.RevocationList
	TcbInfoIssuerIntermediateCertificate    *x509.Certificate
	TcbInfoIssuerRootCertificate            *x509.Certificate
	TdxTcbInfo                              pcs.TdxTcbInfo
	TcbInfoBody                             []byte
	QeIdentityIssuerIntermediateCertificate *x509.Certificate
	QeIdentityIssuerRootCertificate         *x509.Certificate
	QeIdentity                              pcs.QeIdentity
	EnclaveIdentityBody                     []byte
	RootCaCrl                               *x509.RevocationList
}

// CRLUnavailableErr represents a problem with fetching the CRL from the network.
// This type is special to allow for easy "fail open" semantics for CRL unavailability. See
// Adam Langley's write-up on CRLs and network unreliability
// https://www.imperialviolet.org/2014/04/19/revchecking.html
type CRLUnavailableErr struct {
	error
}

func applyMask(a, b []byte) []byte {
	data := make([]byte, len(a))
	for i := 0; i < len(a); i++ {
		data[i] = a[i] & b[i]
	}

	return data
}

func extractCaFromPckCert(pckCert *x509.Certificate) (string, error) {
	pckIssuer := pckCert.Issuer.CommonName
	if pckIssuer == platformIssuer {
		return platformIssuerID, nil
	}
	if pckIssuer == processorIssuer {
		return processorIssuerID, nil
	}
	return "", ErrPckCertCANil
}

// bytesToEcdsaPubKey converts byte array to ecdsa public key format
func bytesToEcdsaPubKey(b []byte) (*ecdsa.PublicKey, error) {
	size := len(b)
	if size != pubKeySize {
		return nil, ErrPublicKeySize
	}
	publicKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(b[0 : pubKeySize/2]),
		Y:     new(big.Int).SetBytes(b[pubKeySize/2 : pubKeySize]),
	}

	logger.V(2).Info("Public Key is on curve ", publicKey.Curve.Params().Name)
	if !publicKey.Curve.IsOnCurve(publicKey.X, publicKey.Y) {
		return nil, fmt.Errorf("public key is not on curve %q", publicKey.Curve.Params().Name)
	}
	return publicKey, nil
}

func headerToIssuerChain(header map[string][]string, phrase string) (*x509.Certificate, *x509.Certificate, error) {
	issuerChain, ok := header[phrase]
	if !ok {
		return nil, nil, fmt.Errorf("%q is empty", phrase)
	}
	if len(issuerChain) != 1 {
		return nil, nil, fmt.Errorf("issuer chain is expected to be of size 1, found %d", len(issuerChain))
	}
	if issuerChain[0] == "" {
		return nil, nil, fmt.Errorf("issuer chain certificates missing in %q", phrase)
	}

	certChain, err := url.QueryUnescape(issuerChain[0])
	if err != nil {
		return nil, nil, fmt.Errorf("unable to decode issuer chain in %q: %v", phrase, err)
	}

	intermediate, rem := pem.Decode([]byte(certChain))
	if intermediate == nil || len(rem) == 0 {
		return nil, nil, fmt.Errorf("could not parse PEM formatted signing certificate in %q", phrase)
	}
	if intermediate.Type != certificateType {
		return nil, nil, fmt.Errorf(`the %q PEM block type is %q. Expect %q`, phrase, intermediate.Type, certificateType)
	}
	intermediateCert, err := x509.ParseCertificate(intermediate.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("could not interpret DER bytes of signing certificate in %q: %v", phrase, err)
	}

	root, rem := pem.Decode(rem)
	if root == nil || len(rem) != 0 {
		return nil, nil, fmt.Errorf("could not parse PEM formatted root certificate in %q", phrase)
	}
	if root.Type != certificateType {
		return nil, nil, fmt.Errorf(`the %q PEM block type is %q. Expect %q`, phrase, root.Type, certificateType)
	}
	rootCert, err := x509.ParseCertificate(root.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("could not interpret DER bytes of root certificate in %q: %v", phrase, err)
	}
	return intermediateCert, rootCert, nil
}

// unmarshalSignedResponse returns the bytes of the name field of a PCS response body, the value decoded from those
// bytes, and the signature of the response.
//
// The signature of the response covers the bytes of the name field. Decoding the value from those same bytes makes
// the values used for verification the ones that the signature is verified over.
func unmarshalSignedResponse[T any](name string, body []byte) ([]byte, T, string, error) {
	var zero T
	if len(body) == 0 {
		return nil, zero, "", fmt.Errorf("%q is empty", name)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, zero, "", fmt.Errorf("could not convert %q body to raw message: %v", name, err)
	}
	rawBody, ok := fields[name]
	if !ok {
		return nil, zero, "", fmt.Errorf("%q field is missing in the response received", name)
	}
	rawSignature, ok := fields[signaturePhrase]
	if !ok {
		return nil, zero, "", fmt.Errorf("%q field is missing in the response received", signaturePhrase)
	}
	var payload T
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return nil, zero, "", fmt.Errorf("unable to unmarshal %s response: %v", name, err)
	}
	var signature string
	if err := json.Unmarshal(rawSignature, &signature); err != nil {
		return nil, zero, "", fmt.Errorf("unable to unmarshal %s signature: %v", name, err)
	}
	return rawBody, payload, signature, nil
}

func getPckCrl(ctx context.Context, ca string, getter trust.HTTPSGetter, collateral *Collateral) error {
	pckCrlURL := pcs.PckCrlURL(ca)
	logger.V(2).Info("Getting PCK CRL: ", pckCrlURL)
	header, body, err := trust.GetWith(ctx, getter, pckCrlURL)
	if err != nil {
		return CRLUnavailableErr{multierr.Append(err, errors.New("could not fetch PCK CRL"))}
	}
	pckCrlIntermediateCert, pckCrlRootCert, err := headerToIssuerChain(header, pcs.SgxPckCrlIssuerChainPhrase)
	if err != nil {
		return err
	}
	collateral.PckCrlIssuerIntermediateCertificate = pckCrlIntermediateCert
	collateral.PckCrlIssuerRootCertificate = pckCrlRootCert

	crl, err := crlutil.Parse(body)
	if err != nil {
		return CRLUnavailableErr{multierr.Append(err, errors.New("could not fetch PCK CRL"))}
	}
	collateral.PckCrl = crl
	return nil
}

func getTcbInfo(ctx context.Context, fmspc string, getter trust.HTTPSGetter, collateral *Collateral) error {
	tcbInfoURL := pcs.TcbInfoURL(fmspc)
	logger.V(2).Info("Getting TCB Info: ", tcbInfoURL)
	header, body, err := trust.GetWith(ctx, getter, tcbInfoURL)
	if err != nil {
		return &trust.AttestationRecreationErr{
			Msg: fmt.Sprintf("could not receive tcbInfo response: %v", err),
		}
	}

	tcbInfoIntermediateCert, tcbInfoRootCert, err := headerToIssuerChain(header, pcs.TcbInfoIssuerChainPhrase)
	if err != nil {
		return &trust.AttestationRecreationErr{
			Msg: err.Error(),
		}
	}

	collateral.TcbInfoIssuerIntermediateCertificate = tcbInfoIntermediateCert
	collateral.TcbInfoIssuerRootCertificate = tcbInfoRootCert

	tcbInfoRawBody, tcbInfo, signature, err := unmarshalSignedResponse[pcs.TcbInfo](tcbInfoPhrase, body)
	if err != nil {
		return &trust.AttestationRecreationErr{
			Msg: err.Error(),
		}
	}
	collateral.TdxTcbInfo = pcs.TdxTcbInfo{TcbInfo: tcbInfo, Signature: signature}
	collateral.TcbInfoBody = tcbInfoRawBody
	return nil
}

func getQeIdentity(ctx context.Context, getter trust.HTTPSGetter, collateral *Collateral) error {
	qeIdentityURL := pcs.QeIdentityURL()
	logger.V(2).Info("Getting QE Identity: ", qeIdentityURL)
	header, body, err := trust.GetWith(ctx, getter, qeIdentityURL)
	if err != nil {
		return &trust.AttestationRecreationErr{
			Msg: fmt.Sprintf("could not receive QeIdentity response: %v", err),
		}
	}

	qeIdentityIntermediateCert, qeIdentityRootCert, err := headerToIssuerChain(header, pcs.SgxQeIdentityIssuerChainPhrase)
	if err != nil {
		return &trust.AttestationRecreationErr{
			Msg: err.Error(),
		}
	}
	collateral.QeIdentityIssuerIntermediateCertificate = qeIdentityIntermediateCert
	collateral.QeIdentityIssuerRootCertificate = qeIdentityRootCert

	qeIdentityRawBody, enclaveIdentity, signature, err := unmarshalSignedResponse[pcs.EnclaveIdentity](enclaveIdentityPhrase, body)
	if err != nil {
		return &trust.AttestationRecreationErr{
			Msg: err.Error(),
		}
	}
	collateral.QeIdentity = pcs.QeIdentity{EnclaveIdentity: enclaveIdentity, Signature: signature}
	collateral.EnclaveIdentityBody = qeIdentityRawBody
	return nil
}

func getRootCrl(ctx context.Context, getter trust.HTTPSGetter, collateral *Collateral) error {
	rootCrlURL := collateral.QeIdentityIssuerRootCertificate.CRLDistributionPoints // QE identity issuer chain's root certificate contains URL for Root CA CRL
	if len(rootCrlURL) == 0 {
		return ErrEmptyRootCRLUrl
	}
	logger.V(2).Info("Getting Root CA CRL: ", rootCrlURL)
	crl, err := crlutil.Fetch(ctx, getter, rootCrlURL)
	if err != nil {
		return CRLUnavailableErr{multierr.Append(err, errors.New("could not fetch root CRL"))}
	}
	collateral.RootCaCrl = crl
	return nil
}

func obtainCollateral(ctx context.Context, fmspc string, ca string, options *Options) (*Collateral, error) {
	getter := options.Getter
	if getter == nil {
		getter = trust.DefaultHTTPSGetter()
	}
	collateral := &Collateral{}
	logger.V(1).Info("Getting TCB Info API response from the Intel PCS")
	if err := getTcbInfo(ctx, fmspc, getter, collateral); err != nil {
		return nil, fmt.Errorf("unable to receive tcbInfo: %v", err)
	}
	logger.V(1).Info("Successfully received TCB Info API response from the Intel PCS")

	logger.V(1).Info("Getting QE Identity API response from the Intel PCS")
	if err := getQeIdentity(ctx, getter, collateral); err != nil {
		return nil, fmt.Errorf("unable to receive QeIdentity: %v", err)
	}
	logger.V(1).Info("Successfully received QE Identity API response from the Intel PCS")

	if options.CheckRevocations {
		logger.V(1).Info("Getting PCK CRL from the Intel PCS")
		if err := getPckCrl(ctx, ca, getter, collateral); err != nil {
			return nil, fmt.Errorf("unable to receive PCK CRL: %v", err)
		}
		logger.V(1).Info("Successfully received PCK CRL from the Intel PCS")
		logger.V(1).Info("Getting Root CA CRL from the Intel PCS")
		if err := getRootCrl(ctx, getter, collateral); err != nil {
			return nil, fmt.Errorf("unable to receive Root CA CRL: %v", err)
		}
		logger.V(1).Info("Successfully received Root CA CRL from the Intel PCS")
	}
	return collateral, nil
}

func checkCollateralExpiration(collateral *Collateral, options *Options) error {
	currentTime := options.Now

	logger.V(1).Info("Checking expiration status of collaterals")
	tcbInfo := collateral.TdxTcbInfo.TcbInfo
	qeIdentity := collateral.QeIdentity.EnclaveIdentity

	if currentTime.TcbInfo.After(tcbInfo.NextUpdate) {
		return ErrTcbInfoExpired
	}
	if currentTime.QeIdentity.After(qeIdentity.NextUpdate) {
		return ErrQeIdentityExpired
	}
	if currentTime.TcbInfo.After(collateral.TcbInfoIssuerIntermediateCertificate.NotAfter) {
		return ErrTcbInfoSigningCertExpired
	}
	if currentTime.TcbInfo.After(collateral.TcbInfoIssuerRootCertificate.NotAfter) {
		return ErrTcbInfoRootCertExpired
	}
	if currentTime.QeIdentity.After(collateral.QeIdentityIssuerRootCertificate.NotAfter) {
		return ErrQeIdentityRootCertExpired
	}
	if currentTime.QeIdentity.After(collateral.QeIdentityIssuerIntermediateCertificate.NotAfter) {
		return ErrQeIdentitySigningCertExpired
	}
	if options.CheckRevocations {
		if currentTime.RootCaCrl.After(collateral.RootCaCrl.NextUpdate) {
			return ErrRootCaCrlExpired
		}
		if currentTime.PckCrl.After(collateral.PckCrl.NextUpdate) {
			return ErrPCKCrlExpired
		}
		if currentTime.PckCrl.After(collateral.PckCrlIssuerIntermediateCertificate.NotAfter) {
			return ErrPCKCrlSigningCertExpired
		}
		if currentTime.PckCrl.After(collateral.PckCrlIssuerRootCertificate.NotAfter) {
			return ErrPCKCrlRootCertExpired
		}
	}
	logger.V(1).Info("Collaterals not expired")
	return nil
}

func checkCertificateExpiration(chain *PCKCertificateChain, options *Options) error {
	currentTime := options.Now
	logger.V(1).Info("Checking expiration status of certificates")
	if currentTime.PckCertChain.After(chain.RootCertificate.NotAfter) {
		return ErrRootCaCertExpired
	}
	if currentTime.PckCertChain.After(chain.IntermediateCertificate.NotAfter) {
		return ErrIntermediateCaCertExpired
	}
	if currentTime.PckCertChain.After(chain.PCKCertificate.NotAfter) {
		return ErrPckLeafCertExpired
	}
	logger.V(1).Info("Certificates are up-to-date")
	return nil
}

func verifyCollateral(options *Options) error {
	collateral := options.collateral
	if collateral == nil {
		return ErrCollateralNil
	}
	if collateral.TcbInfoBody == nil {
		return ErrMissingTcbInfoBody
	}
	if collateral.EnclaveIdentityBody == nil {
		return ErrMissingEnclaveIdentityBody
	}
	if reflect.DeepEqual(collateral.TdxTcbInfo, pcs.TdxTcbInfo{}) {
		return ErrTcbInfoNil
	}
	if reflect.DeepEqual(collateral.QeIdentity, pcs.QeIdentity{}) {
		return ErrQeIdentityNil
	}

	if collateral.TcbInfoIssuerIntermediateCertificate == nil {
		return ErrMissingTcbInfoSigningCert
	}
	if collateral.TcbInfoIssuerRootCertificate == nil {
		return ErrMissingTcbInfoRootCert
	}
	if collateral.QeIdentityIssuerIntermediateCertificate == nil {
		return ErrMissingQeIdentitySigningCert
	}
	if collateral.QeIdentityIssuerRootCertificate == nil {
		return ErrMissingQeIdentityRootCert
	}
	if options.CheckRevocations {
		if collateral.PckCrl == nil {
			return ErrMissingPckCrl
		}
		if collateral.RootCaCrl == nil {
			return ErrMissingRootCaCrl
		}
		if collateral.PckCrlIssuerIntermediateCertificate == nil {
			return ErrMissingPCKCrlSigningCert
		}
		if collateral.PckCrlIssuerRootCertificate == nil {
			return ErrMissingPCKCrlRootCert
		}
	}

	return checkCollateralExpiration(collateral, options)
}

// ExtractChainFromQuote extracts a SGX PCK CertificateChain from a given TD quote.
// It is the caller's responsibility to verify the quote before calling this function.
func ExtractChainFromQuote(quote any) (*PCKCertificateChain, error) {
	signedData, versionErr := getSignedData(quote)
	if versionErr != nil {
		return nil, versionErr
	}
	return extractChainFromQuote(signedData)
}

func extractChainFromQuote(signedData *pb.Ecdsa256BitQuoteV4AuthData) (*PCKCertificateChain, error) {
	certChainBytes := signedData.GetCertificationData().GetQeReportCertificationData().GetPckCertificateChainData().GetPckCertChain()
	if certChainBytes == nil {
		return nil, ErrPCKCertChainNil
	}

	pck, rem := pem.Decode(certChainBytes)
	if pck == nil || len(rem) == 0 || pck.Type != certificateType {
		return nil, ErrPCKCertChainInvalid
	}
	pckCert, err := x509.ParseCertificate(pck.Bytes)
	if err != nil {
		return nil, fmt.Errorf("could not interpret PCK leaf certificate DER bytes: %v", err)
	}
	logger.V(1).Info("PCK Leaf certificate has been extracted from the certificate chain")

	intermediate, rem := pem.Decode(rem)
	if intermediate == nil || len(rem) == 0 || intermediate.Type != certificateType {
		return nil, ErrPCKCertChainInvalid
	}
	intermediateCert, err := x509.ParseCertificate(intermediate.Bytes)
	if err != nil {
		return nil, fmt.Errorf("could not interpret Intermediate CA certificate DER bytes: %v", err)
	}
	logger.V(1).Info("Intermediate certificate has been extracted from the certificate chain")

	root, rem := pem.Decode(rem)
	if root == nil || root.Type != certificateType {
		return nil, ErrPCKCertChainInvalid
	}

	// The final byte of the certificate chain can be a null byte.
	if len(rem) != 0 && !bytes.Equal(rem, []byte{0x00}) {
		return nil, fmt.Errorf("unexpected trailing bytes were found in PCK Certificate Chain: %d byte(s)", len(rem))
	}

	rootCert, err := x509.ParseCertificate(root.Bytes)
	if err != nil {
		return nil, fmt.Errorf("could not interpret Root CA certificate DER bytes: %v", err)
	}
	logger.V(1).Info("Root CA certificate has been extracted from the certificate chain")

	return &PCKCertificateChain{PCKCertificate: pckCert,
		RootCertificate:         rootCert,
		IntermediateCertificate: intermediateCert}, nil
}

func validateX509Cert(cert *x509.Certificate, version int, signatureAlgorithm x509.SignatureAlgorithm, publicKeyAlgorithm x509.PublicKeyAlgorithm, curve string) error {

	logger.V(2).Info("Certificate version: ", cert.Version)
	if cert.Version != version {
		return fmt.Errorf("certificate's version found %v. Expected %d", cert.Version, version)
	}

	logger.V(2).Info("Certificate's signature algorithm: ", cert.SignatureAlgorithm)
	if cert.SignatureAlgorithm != signatureAlgorithm {
		return fmt.Errorf("certificate's signature algorithm found %v. Expected %v", cert.SignatureAlgorithm, signatureAlgorithm)
	}

	logger.V(2).Info("Certificate's public key algorithm: ", cert.PublicKeyAlgorithm)
	if cert.PublicKeyAlgorithm != publicKeyAlgorithm {
		return fmt.Errorf("certificate's public Key algorithm found %v. Expected %v", cert.PublicKeyAlgorithm, publicKeyAlgorithm)
	}

	// Locally bind the public key any type to allow for occurrence typing in the switch statement.
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		logger.V(2).Info("Certificate's public key curve: ", pub.Curve.Params().Name)
		if pub.Curve.Params().Name != curve {
			return fmt.Errorf("certificate's public key curve is %q. Expected %q", pub.Curve.Params().Name, curve)
		}
	default:
		return ErrCertPubKeyType
	}
	return nil
}

func validateCertificate(cert *x509.Certificate, parent *x509.Certificate, phrase string) error {
	if cert == nil {
		return ErrCertNil
	}
	if parent == nil {
		return ErrParentCertNil
	}

	// Signature algorithm: ECDSA
	// Signature hash algorithm sha256
	// Subject Public Key Info ECDSA on curve P-256
	if err := validateX509Cert(cert, 3, x509.ECDSAWithSHA256, x509.ECDSA, "P-256"); err != nil {
		return err
	}

	logger.V(2).Info("Certificate's subject name found: ", cert.Subject.CommonName)
	if cert.Subject.CommonName != phrase {
		return fmt.Errorf("%q is not expected in certificate's subject name. Expected %q", cert.Subject.CommonName, phrase)
	}

	logger.V(2).Info("Certificate's issuer name found: ", cert.Issuer.String())
	if cert.Issuer.String() != parent.Subject.String() {
		return fmt.Errorf("certificate's issuer name (%q), does not match with parent certificate's subject name (%q)", cert.Issuer.String(), parent.Subject.String())
	}

	if err := cert.CheckSignatureFrom(parent); err != nil {
		return fmt.Errorf("certificate signature verification using parent certificate failed: %v", err)
	}
	logger.V(1).Info("Certificate's signature verified using parent certificate")
	return nil
}

func validateCRL(crl *x509.RevocationList, trustedCertificate *x509.Certificate) error {
	if crl == nil {
		return ErrCrlEmpty
	}
	if trustedCertificate == nil {
		return ErrTrustedCertEmpty
	}

	logger.V(2).Info("CRL issuer's name found: ", crl.Issuer.String())
	if err := crlutil.Verify(crl, trustedCertificate); err != nil {
		return fmt.Errorf("CRL verification failed using trusted certificate: %v", err)
	}
	logger.V(1).Info("CRL signature verified using trusted certificate")

	return nil
}

func getHeaderAndTdQuoteBodyInAbiBytes(quote any) ([]byte, error) {
	switch q := quote.(type) {
	case *pb.QuoteV4:
		header := q.GetHeader()
		tdQuoteBody := q.GetTdQuoteBody()
		headerBytes, err := abi.HeaderToAbiBytes(header)
		if err != nil {
			return nil, fmt.Errorf("could not convert header to ABI bytes: %v", err)
		}
		quoteBodyBytes, err := abi.TdQuoteBodyToAbiBytes(tdQuoteBody)
		if err != nil {
			return nil, fmt.Errorf("could not convert TD Quote Body to ABI bytes: %v", err)
		}
		return append(headerBytes, quoteBodyBytes...), nil

	case *pb.QuoteV5:
		header := q.GetHeader()
		headerBytes, err := abi.HeaderToAbiBytes(header)
		if err != nil {
			return nil, fmt.Errorf("could not convert header to ABI bytes: %v", err)
		}
		quoteBodyDescriptorBytes, err := abi.TdQuoteBodyDescriptorToAbiBytes(q.GetTdQuoteBodyDescriptor())
		if err != nil {
			return nil, fmt.Errorf("could not convert TD Quote Body Descriptor to ABI bytes: %v", err)
		}
		return append(headerBytes, quoteBodyDescriptorBytes...), nil

	default:
		return nil, fmt.Errorf("unsupported quote type: %T", quote)
	}

}

func verifyPCKCertificationChain(options *Options) error {
	chain := options.chain
	collateral := options.collateral
	rootCert := chain.RootCertificate
	if rootCert == nil {
		return ErrRootCertNil
	}

	intermediateCert := chain.IntermediateCertificate
	if intermediateCert == nil {
		return ErrIntermediateCertNil
	}

	pckCert := chain.PCKCertificate
	if pckCert == nil {
		return ErrPCKCertNil
	}

	logger.V(1).Info("Verifying the Root CA Certificate")
	// root certificate should be a self-signed certificate
	if err := validateCertificate(rootCert, rootCert, rootCertPhrase); err != nil {
		return fmt.Errorf("unable to validate root cert: %v", err)
	}
	logger.V(1).Info("Root CA Certificate verified successfully")

	logger.V(1).Info("Verifying Intermediate CA certificate")
	if err := validateCertificate(intermediateCert, rootCert, intermediateCertPhrase); err != nil {
		return fmt.Errorf("unable to validate Intermediate CA certificate: %v", err)
	}
	logger.V(1).Info("Intermediate CA Certificate verified successfully")

	logger.V(1).Info("Verifying PCK Leaf certificate")
	if err := validateCertificate(pckCert, intermediateCert, pckCertPhrase); err != nil {
		return fmt.Errorf("unable to validate PCK leaf certificate: %v", err)
	}
	logger.V(1).Info("PCK Leaf Certificate verified successfully")

	if _, err := pckCert.Verify(x509Options(options.TrustedRoots, intermediateCert, options.Now.PckCertChain)); err != nil {
		return fmt.Errorf("error verifying PCK Certificate: %v (%v)", err, rootCert.IsCA)
	}
	logger.V(1).Info("PCK Certificate Chain verified successfully")

	if options.CheckRevocations {
		if options.GetCollateral {
			logger.V(1).Info("Verifying Root CA CRL")
			if err := validateCRL(collateral.RootCaCrl, rootCert); err != nil {
				return fmt.Errorf("root CA CRL verification failed using root certificate in PCK Certificate chain: %v", err)
			}
			logger.V(1).Info("Root CA CRL verified successfully")

			logger.V(1).Info("Verifying PCK CRL")
			if err := validateCRL(collateral.PckCrl, intermediateCert); err != nil {
				return fmt.Errorf("PCK CRL verification failed using intermediate certificate in PCK Certificate chain: %v", err)
			}
			logger.V(1).Info("PCK CRL verified successfully")

			if !crlutil.EqualNames(collateral.PckCrl.RawIssuer, pckCert.RawIssuer) {
				return fmt.Errorf("issuer's name(%q) in PCK CRL does not match with PCK Leaf Certificate's issuer name(%q)", collateral.PckCrl.Issuer.String(), pckCert.Issuer.String())
			}
			bad, err := crlutil.FindRevoked(intermediateCert, collateral.RootCaCrl)
			if err != nil {
				return fmt.Errorf("failed to check intermediate certificate revocation: %v", err)
			}
			if bad != nil {
				return fmt.Errorf("intermediate certificate in PCK certificate chain was revoked at %v", bad.RevocationTime)
			}
			logger.V(1).Info("Intermediate Certificate is not revoked by Root CA CRL")

			bad, err = crlutil.FindRevoked(pckCert, collateral.PckCrl)
			if err != nil {
				return fmt.Errorf("failed to check PCK Leaf certificate revocation: %v", err)
			}
			if bad != nil {
				return fmt.Errorf("PCK Leaf certificate in PCK certificate chain was revoked at %v", bad.RevocationTime)
			}
			logger.V(1).Info("PCK Leaf Certificate is not revoked by PCK CRL")
		} else {
			return ErrRevocationCheckFailed
		}
	}

	return checkCertificateExpiration(chain, options)
}

func x509Options(trustedRoots *x509.CertPool, intermediateCert *x509.Certificate, now time.Time) x509.VerifyOptions {
	if trustedRoots == nil {
		logger.V(1).Info("Using embedded Intel certificate for TDX attestation root of trust")
		trustedRoots = x509.NewCertPool()
		trustedRoots.AddCert(trustedRootCertificate)
	}

	intermediates := x509.NewCertPool()
	if intermediateCert != nil {
		intermediates.AddCert(intermediateCert)
	}

	return x509.VerifyOptions{Roots: trustedRoots, Intermediates: intermediates, CurrentTime: now}
}

func verifyHash256(signedData *pb.Ecdsa256BitQuoteV4AuthData) error {
	qeReportCertificationData := signedData.GetCertificationData().GetQeReportCertificationData()
	qeReportData := qeReportCertificationData.GetQeReport().GetReportData()
	qeAuthData := qeReportCertificationData.GetQeAuthData().GetData()
	attestKey := signedData.GetEcdsaAttestationKey()

	attestKeyAndQeAuthData := append(attestKey, qeAuthData...)
	var hashedMessage []byte
	hashedAttestKeyAndQeAuthData := sha256.Sum256(attestKeyAndQeAuthData)
	hashedMessage = hashedAttestKeyAndQeAuthData[:]
	hashedMessage = append(hashedMessage, make([]byte, len(qeReportData)-len(hashedMessage))...)
	if !bytes.Equal(hashedMessage, qeReportData) {
		return ErrSHA56VerificationFail
	}
	return nil
}

func isCPUSvnHigherOrEqual(pckCertCPUSvnComponents []byte, sgxTcbcomponents []pcs.TcbComponent) bool {
	if len(pckCertCPUSvnComponents) != len(sgxTcbcomponents) {
		return false
	}
	for i := range pckCertCPUSvnComponents {
		if pckCertCPUSvnComponents[i] < sgxTcbcomponents[i].Svn {
			return false
		}
	}
	return true
}

func isTdxTcbSvnHigherOrEqual(teeTcbSvn []byte, tdxTcbcomponents []pcs.TcbComponent) bool {
	if len(teeTcbSvn) != len(tdxTcbcomponents) {
		return false
	}
	start := 0
	if teeTcbSvn[1] > 0 {
		start = 2
	}
	for i := start; i < len(teeTcbSvn); i++ {
		if teeTcbSvn[i] < tdxTcbcomponents[i].Svn {
			return false
		}
	}
	return true
}

// getMatchingTdxModuleTcbLevel performs additional TCB status evaluation for TDX module in case TEE TCB SVN at index 1 is greater or equal to 1.
// It performs the following comparisons:
//  1. Find a matching TDX Module Identity (in tdxModuleIdentities array of TCB Info) with its id set to "TDX_<version>" where <version> matches the value of TEE TCB SVN at index 1.
//  2. For the selected TDX Module Identity, go over the sorted collection of TCB Levels (descending order) starting from the first item on the list
//     and compare its isvsvn value to the TEE TCB SVN at index 0.
//
// If TEE TCB SVN at index 0 is greater or equal to its value, return the first TCB level as the matching level.
func getMatchingTdxModuleTcbLevel(tcbInfoTdxModuleIdentities []pcs.TdxModuleIdentity, teeTcbSvn []byte) (*pcs.TcbLevel, error) {
	tdxModuleVersion := []byte(teeTcbSvn[1:2])
	tdxModuleIdentityID := tcbInfoTdxModuleIDPrefix + hex.EncodeToString(tdxModuleVersion)
	tdxModuleIsvSvn := uint32(teeTcbSvn[0])

	for _, tdxModuleIdentity := range tcbInfoTdxModuleIdentities {
		if tdxModuleIdentityID == tdxModuleIdentity.ID {
			for _, tcbLevel := range tdxModuleIdentity.TcbLevels {
				if tdxModuleIsvSvn >= tcbLevel.Tcb.Isvsvn {
					logger.V(2).Infof("TDX Module Identity's TCB Level's ISVSVN(%q) matched the TDX Module's ISVSVN(%q)", tcbLevel.Tcb.Isvsvn, tdxModuleIsvSvn)
					return &tcbLevel, nil
				}
			}
			return nil, fmt.Errorf("could not find a TDX Module Identity TCB Level matching the TDX Module's ISVSVN (%d)", tdxModuleIsvSvn)
		}
	}
	return nil, fmt.Errorf("could not find a TDX Module Identity (%q) matching the given TEE TDX version (%q)", tdxModuleIdentityID, tdxModuleVersion)
}

// getMatchingTcbLevel goes over TCB levels (descending order) retrieved from Intel PCS's TCB info and
// perform the following comparisons:
// 1. Compare all of the SGX TCB Comp SVNs retrieved from the SGX PCK Certificate are greater or equal to the corresponding values of SVNs in `sgxtcbcomponents` array of TCB Level.
// 2. Compare PCESVN values retrieved from the SGX PCK certificate are greater or equal to the value in TCB level.
// 3. Compare SVNs in TEE TCB SVN array retrieved from TD Report  are greater or equal to the corresponding values of SVNs in tdxtcbcomponents array of TCB Level.
// If all checks pass, return the first TCB level as the matching level.
func getMatchingTcbLevel(tcbLevels []pcs.TcbLevel, tdReport any, pckCertPceSvn uint16, pckCertCPUSvnComponents []byte) (pcs.TcbLevel, error) {
	teeTcbSvn, _, err := getTeeTcbSvn(tdReport)
	if err != nil {
		return pcs.TcbLevel{}, err
	}
	for _, tcbLevel := range tcbLevels {
		if isCPUSvnHigherOrEqual(pckCertCPUSvnComponents, tcbLevel.Tcb.SgxTcbcomponents) &&
			pckCertPceSvn >= tcbLevel.Tcb.Pcesvn &&
			isTdxTcbSvnHigherOrEqual(teeTcbSvn, tcbLevel.Tcb.TdxTcbcomponents) {
			return tcbLevel, nil
		}
	}
	return pcs.TcbLevel{}, fmt.Errorf("no matching TCB level found")
}

// readQeTcbStatus goes over Intel PCS's QE TCB results (descending order) and
// find the first one that has ISVSVN that is lower or equal to the ISVSVN value from SGX Enclave Report.
func readQeTcbStatus(tcbLevels []pcs.TcbLevel, isvsvn uint32) (pcs.TcbLevel, error) {
	for _, tcbLevel := range tcbLevels {
		if tcbLevel.Tcb.Isvsvn <= isvsvn {
			return tcbLevel, nil
		}
	}
	return pcs.TcbLevel{}, fmt.Errorf("no matching QE TCB level found")
}

// checkQeMinTcbDate checks if the QE TCB status is up-to-date or if it meets the minimum TCB date requirement.
func checkQeMinTcbDate(tcbLevels []pcs.TcbLevel, isvsvn uint32, minTcbDate time.Time) error {
	found, err := readQeTcbStatus(tcbLevels, isvsvn)
	if err != nil {
		return err
	}
	if found.TcbStatus == pcs.TcbComponentStatusUpToDate {
		return nil
	}
	return checkTcbLevelMinDate("QE", found, minTcbDate)
}

func checkQeTcbStatus(tcbLevels []pcs.TcbLevel, isvsvn uint32) error {
	found, err := readQeTcbStatus(tcbLevels, isvsvn)
	if err != nil {
		return err
	}

	if found.TcbStatus == pcs.TcbComponentStatusOutOfDate {
		return ErrEnclaveTcbStatus
	}

	if found.TcbStatus != pcs.TcbComponentStatusUpToDate {
		return fmt.Errorf("QE TCB Status is not %q, found %q", pcs.TcbComponentStatusUpToDate, found.TcbStatus)
	}

	return nil
}

func getTeeTcbSvn(tdQuoteBody any) ([]byte, []byte, error) {
	var teeTcbSvn []byte
	var teeTcbSvn2 []byte
	switch quoteBody := tdQuoteBody.(type) {
	case *pb.TDQuoteBody:
		teeTcbSvn = quoteBody.GetTeeTcbSvn()
	case *pb.TDQuoteBodyV5:
		teeTcbSvn = quoteBody.GetTeeTcbSvn()
		teeTcbSvn2 = quoteBody.GetTeeTcbSvn2()
	default:
		return nil, nil, fmt.Errorf("unsupported type for tdQuoteBody: %T", tdQuoteBody)
	}
	return teeTcbSvn, teeTcbSvn2, nil
}

// readTcbInfoTcbStatus returns the matched platform TCB level and, when teeTcbSvn[1] > 0,
// the matched TDX module TCB level (nil otherwise).
func readTcbInfoTcbStatus(tcbInfo pcs.TcbInfo, tdQuoteBody any, pckCertExtensions *pcs.PckExtensions) (pcs.TcbLevel, *pcs.TcbLevel, error) {
	tcbLevels := tcbInfo.TcbLevels
	matchingTcbLevel, err := getMatchingTcbLevel(tcbLevels, tdQuoteBody, pckCertExtensions.TCB.PCESvn, pckCertExtensions.TCB.CPUSvnComponents)
	if err != nil {
		return pcs.TcbLevel{}, nil, err
	}
	logger.V(2).Info("Matching TCB Level found: ", matchingTcbLevel)
	teeTcbSvn, _, err := getTeeTcbSvn(tdQuoteBody)
	if err != nil {
		return pcs.TcbLevel{}, nil, err
	}
	if teeTcbSvn[1] > 0 {
		matchingTdxModuleTcbLevel, err := getMatchingTdxModuleTcbLevel(tcbInfo.TdxModuleIdentities, teeTcbSvn)
		if err != nil {
			return pcs.TcbLevel{}, nil, err
		}
		logger.V(2).Info("Tdx Module TCB Status found: ", matchingTdxModuleTcbLevel.TcbStatus)
		return matchingTcbLevel, matchingTdxModuleTcbLevel, nil
	}

	logger.V(2).Info("TCB Status found: ", matchingTcbLevel.TcbStatus)
	return matchingTcbLevel, nil, nil
}

func isConfigurationNeeded(status pcs.TcbComponentStatus) bool {
	return status == pcs.TcbComponentStatusConfigurationNeeded || status == pcs.TcbComponentStatusConfigurationAndSWHardeningNeeded || status == pcs.TcbComponentStatusOutOfDateConfigurationNeeded || status == pcs.TcbComponentStatusRelaunchAdvisedConfigurationNeeded
}

func determineRelaunchAdvised(teeTcbSvn2 []byte, matchedTcbLevelStatus pcs.TcbComponentStatus, tdxModuleTcbStatus pcs.TcbComponentStatus, tcbInfo pcs.TcbInfo) error {
	// if Quote is with TDX1.5 module and if tdxModuleTcbStatus is OutOfDate, relaunch might be required
	if teeTcbSvn2 != nil && (tdxModuleTcbStatus == pcs.TcbComponentStatusOutOfDate || tdxModuleTcbStatus == pcs.TcbComponentStatusOutOfDateConfigurationNeeded) {
		latestTcbLevel := tcbInfo.TcbLevels[0]
		// default TDX module identity
		if teeTcbSvn2[1] == 0 {
			// If the host's current SVNs (at index 0 and 2) are greater than or equal to the latest requirements, it means the host has been patched.
			//  Even if the TD was launched on an old version, the host is now capable of running a secure version.
			if teeTcbSvn2[0] >= latestTcbLevel.Tcb.TdxTcbcomponents[0].Svn && teeTcbSvn2[2] >= latestTcbLevel.Tcb.TdxTcbcomponents[2].Svn {
				if isConfigurationNeeded(matchedTcbLevelStatus) || isConfigurationNeeded(tdxModuleTcbStatus) {
					return ErrTcbTdRelaunchAdvicedConfiguratonNeeded
				}

				return ErrTcbTdRelaunchAdvised
			}
		} else {
			// Specific TDX module version. Get the corresponding module identity within the TcbInfo's TdxModuleIdentities, and perform checks with it.

			tdxModuleIdentity2, err := getMatchingTdxModuleTcbLevel(tcbInfo.TdxModuleIdentities, teeTcbSvn2)
			if err != nil {
				return err
			}
			if uint32(teeTcbSvn2[0]) >= tdxModuleIdentity2.Tcb.Isvsvn && teeTcbSvn2[2] >= latestTcbLevel.Tcb.TdxTcbcomponents[2].Svn {
				if isConfigurationNeeded(tdxModuleTcbStatus) || isConfigurationNeeded(matchedTcbLevelStatus) {
					return ErrTcbTdRelaunchAdvicedConfiguratonNeeded
				}
				return ErrTcbTdRelaunchAdvised
			}
		}
	}
	return nil
}

func isAllowedTcbStatusForMinDate(status pcs.TcbComponentStatus) bool {
	switch status {
	case pcs.TcbComponentStatusUpToDate,
		pcs.TcbComponentStatusOutOfDate,
		pcs.TcbComponentStatusSwHardeningNeeded:
		return true
	default:
		// All other TCB statuses should be rejected regardless of the TCB date.
		return false
	}
}

func checkTcbLevelMinDate(component string, level pcs.TcbLevel, minTcbDate time.Time) error {
	if !isAllowedTcbStatusForMinDate(level.TcbStatus) {
		return fmt.Errorf("%s TCB level status %q is not allowed for minimum TCB date check", component, level.TcbStatus)
	}
	if level.TcbDate == "" {
		return fmt.Errorf("%s TCB level is missing TcbDate", component)
	}
	tcbDate, err := time.Parse(time.RFC3339, level.TcbDate)
	if err != nil {
		return fmt.Errorf("parsing %s TCB date %q: %v", component, level.TcbDate, err)
	}
	if tcbDate.Before(minTcbDate) {
		return fmt.Errorf("%s TCB date %s is older than minimum required %s",
			component, tcbDate.UTC().Format(time.RFC3339Nano), minTcbDate.UTC().Format(time.RFC3339Nano))
	}
	return nil
}

func checkTcbInfoMinTcbDate(tcbInfo pcs.TcbInfo, tdQuoteBody any, pckCertExtensions *pcs.PckExtensions, minTcbDate time.Time) error {
	found, tdxModuleFound, err := readTcbInfoTcbStatus(tcbInfo, tdQuoteBody, pckCertExtensions)
	if err != nil {
		return err
	}
	if err := checkTcbLevelMinDate("TDX platform", found, minTcbDate); err != nil {
		return err
	}
	if tdxModuleFound != nil {
		if err := checkTcbLevelMinDate("TDX module", *tdxModuleFound, minTcbDate); err != nil {
			return err
		}
	}
	return nil
}

func checkTcbInfoTcbStatus(tcbInfo pcs.TcbInfo, tdQuoteBody any, pckCertExtensions *pcs.PckExtensions) error {
	_, teeTcbSvn2, err := getTeeTcbSvn(tdQuoteBody)
	if err != nil {
		return err
	}
	found, tdxModuleFound, err := readTcbInfoTcbStatus(tcbInfo, tdQuoteBody, pckCertExtensions)
	if err != nil {
		return err
	}

	if found.TcbStatus == pcs.TcbComponentStatusOutOfDate {
		return ErrTdxTcbStatus
	}
	var tdxModuleTcbStatus pcs.TcbComponentStatus
	if tdxModuleFound == nil {
		tdxModuleTcbStatus = pcs.TcbComponentStatusUpToDate
	} else {
		// when teeTcbSvn[1] > 0, tdxModuleFound is the matching TDX Module TCB Level.
		tdxModuleTcbStatus = tdxModuleFound.TcbStatus
	}

	// Relaunch is advisable if matching TCB level status is UptoDate and TDX Module level status is OutOfDate.
	if err := determineRelaunchAdvised(teeTcbSvn2, found.TcbStatus, tdxModuleTcbStatus, tcbInfo); err != nil {
		return err
	}
	if found.TcbStatus != pcs.TcbComponentStatusUpToDate {
		return fmt.Errorf("TDX TCB Status is not %q, found %q", pcs.TcbComponentStatusUpToDate, found.TcbStatus)
	}
	// Both the matching TCB level and the matching TDX Module TCB level must be UpToDate.
	// tdxModuleTcbStatus is UpToDate when teeTcbSvn[1] is 0, as no TDX Module TCB level is matched then.
	if tdxModuleTcbStatus == pcs.TcbComponentStatusOutOfDate {
		return ErrTdxTcbStatus
	}
	if tdxModuleTcbStatus != pcs.TcbComponentStatusUpToDate {
		return fmt.Errorf("TDX Module TCB Status is not %q, found %q", pcs.TcbComponentStatusUpToDate, tdxModuleTcbStatus)
	}

	return nil
}

type tdQuoteBodyProvider interface {
	GetMrSignerSeam() []byte
	GetSeamAttributes() []byte
}

func verifyTdQuoteBody(tdQuoteBody any, tdQuoteBodyOptions *tdQuoteBodyOptions) error {
	var (
		mrSignerSeam, seamAttributes []byte
	)
	quoteBody, ok := tdQuoteBody.(tdQuoteBodyProvider)
	if !ok {
		return fmt.Errorf("unsupported type for tdQuoteBody: %T", tdQuoteBody)
	}
	mrSignerSeam = quoteBody.GetMrSignerSeam()
	seamAttributes = quoteBody.GetSeamAttributes()

	logger.V(2).Infof("FMSPC from PCK Certificate is %q, and FMSPC value from Intel PCS's reported TDX TCB info is %q", tdQuoteBodyOptions.pckCertExtensions.FMSPC, tdQuoteBodyOptions.tcbInfo.Fmspc)
	// Converting FMSPCs to the same case and compare them in a memory-efficient way.
	if !strings.EqualFold(tdQuoteBodyOptions.pckCertExtensions.FMSPC, tdQuoteBodyOptions.tcbInfo.Fmspc) {
		return fmt.Errorf("FMSPC from PCK Certificate(%q) is not equal to FMSPC value from Intel PCS's reported TDX TCB info(%q)", tdQuoteBodyOptions.pckCertExtensions.FMSPC, tdQuoteBodyOptions.tcbInfo.Fmspc)
	}

	logger.V(2).Infof("PCEID from PCK Certificate is %q, and PCEID from Intel PCS's reported TDX TCB info is %q", tdQuoteBodyOptions.pckCertExtensions.PCEID, tdQuoteBodyOptions.tcbInfo.PceID)
	if tdQuoteBodyOptions.pckCertExtensions.PCEID != tdQuoteBodyOptions.tcbInfo.PceID {
		return fmt.Errorf("PCEID from PCK Certificate(%q) is not equal to PCEID from Intel PCS's reported TDX TCB info(%q)", tdQuoteBodyOptions.pckCertExtensions.PCEID, tdQuoteBodyOptions.tcbInfo.PceID)
	}

	logger.V(2).Infof("MRSIGNERSEAM value from TD Quote Body is %q, and TdxModule.Mrsigner field in Intel PCS's reported TDX TCB info is %q", hex.EncodeToString(mrSignerSeam), hex.EncodeToString(tdQuoteBodyOptions.tcbInfo.TdxModule.Mrsigner.Bytes))
	if !bytes.Equal(tdQuoteBodyOptions.tcbInfo.TdxModule.Mrsigner.Bytes, mrSignerSeam) {
		return fmt.Errorf("MRSIGNERSEAM value from TD Quote Body(%q) is not equal to TdxModule.Mrsigner field in Intel PCS's reported TDX TCB info(%q)", hex.EncodeToString(mrSignerSeam), hex.EncodeToString(tdQuoteBodyOptions.tcbInfo.TdxModule.Mrsigner.Bytes))
	}

	if len(tdQuoteBodyOptions.tcbInfo.TdxModule.AttributesMask.Bytes) != len(seamAttributes) {
		return fmt.Errorf("size of SeamAttributes from TD Quote Body(%d) is not equal to size of TdxModule.AttributesMask in Intel PCS's reported TDX TCB info(%d)", len(tdQuoteBodyOptions.tcbInfo.TdxModule.AttributesMask.Bytes), len(seamAttributes))
	}
	attributesMask := applyMask(tdQuoteBodyOptions.tcbInfo.TdxModule.AttributesMask.Bytes, seamAttributes)

	logger.V(2).Infof("AttributesMask value is %q, and TdxModule.Attributes field in Intel PCS's reported TDX TCB info is %q", hex.EncodeToString(attributesMask), hex.EncodeToString(tdQuoteBodyOptions.tcbInfo.TdxModule.Attributes.Bytes))
	if !bytes.Equal(tdQuoteBodyOptions.tcbInfo.TdxModule.Attributes.Bytes, attributesMask) {
		return fmt.Errorf("AttributesMask value(%q) is not equal to TdxModule.Attributes field in Intel PCS's reported TDX TCB info(%q)", hex.EncodeToString(attributesMask), hex.EncodeToString(tdQuoteBodyOptions.tcbInfo.TdxModule.Attributes.Bytes))
	}

	if !tdQuoteBodyOptions.disableTcbStatusCheck {
		if err := checkTcbInfoTcbStatus(tdQuoteBodyOptions.tcbInfo, tdQuoteBody, tdQuoteBodyOptions.pckCertExtensions); err != nil {
			return fmt.Errorf("TDX TCB info reported by Intel PCS failed TCB status check: %v", err)
		}
	}

	if !tdQuoteBodyOptions.minTcbDate.IsZero() {
		if err := checkTcbInfoMinTcbDate(tdQuoteBodyOptions.tcbInfo, tdQuoteBody, tdQuoteBodyOptions.pckCertExtensions, tdQuoteBodyOptions.minTcbDate); err != nil {
			return fmt.Errorf("TDX TCB info reported by Intel PCS failed minimum TCB date check: %v", err)
		}
	}

	return nil
}

func verifyQeReport(qeReport *pb.EnclaveReport, qeReportOptions *qeReportOptions) error {

	if len(qeReportOptions.qeIdentity.MiscselectMask.Bytes) != 4 { // To create a uint32 variable, byte array should have size 4
		return fmt.Errorf("MISCSELECTMask field size(%d) in Intel PCS's reported QE Identity is not equal to expected size(4)", len(qeReportOptions.qeIdentity.MiscselectMask.Bytes))
	}
	if len(qeReportOptions.qeIdentity.Miscselect.Bytes) != 4 { // To create a uint32 variable, byte array should have size 4
		return fmt.Errorf("MISCSELECT field size(%d) in Intel PCS's reported QE Identity is not equal to expected size(4)", len(qeReportOptions.qeIdentity.Miscselect.Bytes))
	}
	miscSelectMask := binary.LittleEndian.Uint32(qeReportOptions.qeIdentity.MiscselectMask.Bytes)
	miscSelect := binary.LittleEndian.Uint32(qeReportOptions.qeIdentity.Miscselect.Bytes)
	miscSelectMask = qeReport.GetMiscSelect() & miscSelectMask

	logger.V(2).Infof("MISCSELECT value from Intel PCS's reported QE Identity is %v, and MISCSELECTMask value is %v", miscSelect, miscSelectMask)
	if miscSelectMask != miscSelect {
		return fmt.Errorf("MISCSELECT value(%v) from Intel PCS's reported QE Identity is not equal to MISCSELECTMask value(%v)", miscSelect, miscSelectMask)
	}

	if len(qeReportOptions.qeIdentity.AttributesMask.Bytes) != len(qeReport.GetAttributes()) {
		return fmt.Errorf("size of AttributesMask value(%d) in Intel PCS's reported QE Identity is not equal to size of SeamAttributes value(%d) in QE Report", len(qeReportOptions.qeIdentity.AttributesMask.Bytes), len(qeReport.GetAttributes()))
	}
	qeAttributesMask := applyMask(qeReportOptions.qeIdentity.AttributesMask.Bytes, qeReport.GetAttributes())

	logger.V(2).Infof("AttributesMask value is %v, and Attributes value in Intel PCS's reported QE Identity is %v", qeAttributesMask, qeReportOptions.qeIdentity.Attributes)
	if !bytes.Equal(qeReportOptions.qeIdentity.Attributes.Bytes, qeAttributesMask) {
		return fmt.Errorf("AttributesMask value(%v) is not equal to Attributes value(%v) in Intel PCS's reported QE Identity", qeAttributesMask, qeReportOptions.qeIdentity.Attributes)
	}

	logger.V(2).Infof("MRSIGNER value in QE Report is %q, and MRSIGNER value in Intel PCS's reported QE Identity is %q", hex.EncodeToString(qeReport.GetMrSigner()), qeReportOptions.qeIdentity.Mrsigner)
	if !bytes.Equal(qeReportOptions.qeIdentity.Mrsigner.Bytes, qeReport.GetMrSigner()) {
		return fmt.Errorf("MRSIGNER value(%q) in QE Report is not equal to MRSIGNER value(%q) in Intel PCS's reported QE Identity", hex.EncodeToString(qeReport.GetMrSigner()), qeReportOptions.qeIdentity.Mrsigner)
	}

	logger.V(2).Infof("ISV PRODID value in QE Report is %v, and ISV PRODID value in Intel PCS's reported QE Identity is %v", qeReport.GetIsvProdId(), qeReportOptions.qeIdentity.IsvProdID)
	if qeReport.GetIsvProdId() != uint32(qeReportOptions.qeIdentity.IsvProdID) {
		return fmt.Errorf("ISV PRODID value(%v) in QE Report is not equal to ISV PRODID value(%v) in Intel PCS's reported QE Identity", qeReport.GetIsvProdId(), qeReportOptions.qeIdentity.IsvProdID)
	}

	if !qeReportOptions.disableTcbStatusCheck {
		if err := checkQeTcbStatus(qeReportOptions.qeIdentity.TcbLevels, qeReport.GetIsvSvn()); err != nil {
			return fmt.Errorf("QE Identity reported by Intel PCS failed TCB status check: %v", err)
		}
	}

	if !qeReportOptions.minTcbDate.IsZero() {
		if err := checkQeMinTcbDate(qeReportOptions.qeIdentity.TcbLevels, qeReport.GetIsvSvn(), qeReportOptions.minTcbDate); err != nil {
			return fmt.Errorf("QE Identity reported by Intel PCS failed minimum TCB date check: %v", err)
		}
	}

	return nil
}

type signedDataProvider interface {
	GetSignedData() *pb.Ecdsa256BitQuoteV4AuthData
}

func getSignedData(quote any) (*pb.Ecdsa256BitQuoteV4AuthData, error) {
	signedData, ok := quote.(signedDataProvider)
	if !ok {
		return nil, fmt.Errorf("unsupported quote type: %T", quote)
	}
	return signedData.GetSignedData(), nil
}

type headerProvider interface {
	GetHeader() *pb.Header
}

func getHeader(quote any) (*pb.Header, error) {
	header, ok := quote.(headerProvider)
	if !ok {
		return nil, fmt.Errorf("unsupported quote type: %T", quote)
	}
	return header.GetHeader(), nil
}

func verifyQuote(quote any, options *Options) error {
	signedData, err := getSignedData(quote)
	if err != nil {
		return err
	}

	chain := options.chain
	collateral := options.collateral
	pckCertExtensions := options.pckCertExtensions
	attestKey := signedData.GetEcdsaAttestationKey()

	logger.V(1).Info("Extracting attestation key from the quote")
	attestPublicKey, err := bytesToEcdsaPubKey(attestKey)
	if err != nil {
		return fmt.Errorf("attestation key in the quote is invalid: %v", err)
	}
	logger.V(1).Info("Attestation key extracted successfully from the quote")

	logger.V(1).Info("Extracting signature present in the quote")
	signature := signedData.GetSignature()
	signature, err = abi.SignatureToDER(signature)
	if err != nil {
		return fmt.Errorf("unable to convert Quote's signature to DER format: %v", err)
	}
	logger.V(1).Info("Signature extracted successfully from the quote")

	logger.V(1).Info("Verifying Header and TD Quote Body using attestation key and signature present in the quote")
	message, err := getHeaderAndTdQuoteBodyInAbiBytes(quote)
	if err != nil {
		return fmt.Errorf("could not get message digest for verification: %v", err)
	}

	hashedMessage := sha256.Sum256(message)

	// A hashed version of the attestation key is used as a nonce while generating the signed QE report which in turn is verified with the PCK certificate chain.
	// Thus it is safe to use its raw public key here even though it doesn't have an associated certificate.
	if !ecdsa.VerifyASN1(attestPublicKey, hashedMessage[:], signature) {
		return ErrHashVerificationFail
	}
	logger.V(1).Info("Header and TD Quote Body verified successfully")

	qeReportCertificationData := signedData.GetCertificationData().GetQeReportCertificationData()

	logger.V(1).Info("Verifying the QE Report signature using PCK Leaf certificate")
	if err := tdxProtoQeReportSignature(qeReportCertificationData, chain.PCKCertificate); err != nil {
		return fmt.Errorf("error verifying QE report signature: %v", err)
	}
	logger.V(1).Info("QE Report signature verified successfully")

	logger.V(1).Info("Verifying QE Report Data")
	if err := verifyHash256(signedData); err != nil {
		return fmt.Errorf("error verifying QE report data: %v", err)
	}
	logger.V(1).Info("QE Report Data verified successfully")

	if collateral != nil {

		logger.V(1).Info("Verifying QE Report using QE Identity API response")
		if err := verifyQeReport(qeReportCertificationData.GetQeReport(),
			&qeReportOptions{
				qeIdentity:            &collateral.QeIdentity.EnclaveIdentity,
				disableTcbStatusCheck: options.DisableTcbStatusCheck,
				minTcbDate:            options.MinTcbDate,
			}); err != nil {
			return err
		}
		logger.V(1).Info("QE Report verified successfully")

		logger.V(1).Info("Verifying TD Quote Body using TCB Info API response")
		var err error
		switch q := quote.(type) {
		case *pb.QuoteV4:
			err = verifyTdQuoteBody(q.GetTdQuoteBody(),
				&tdQuoteBodyOptions{
					tcbInfo:               collateral.TdxTcbInfo.TcbInfo,
					pckCertExtensions:     pckCertExtensions,
					disableTcbStatusCheck: options.DisableTcbStatusCheck,
					minTcbDate:            options.MinTcbDate,
				})
		case *pb.QuoteV5:
			err = verifyTdQuoteBody(q.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5(),
				&tdQuoteBodyOptions{
					tcbInfo:               collateral.TdxTcbInfo.TcbInfo,
					pckCertExtensions:     pckCertExtensions,
					disableTcbStatusCheck: options.DisableTcbStatusCheck,
					minTcbDate:            options.MinTcbDate,
				})
		default:
			return fmt.Errorf("unsupported quote type: %T", quote)
		}
		if err != nil {
			return err
		}
		logger.V(1).Info("TD Quote Body verified successfully")
	}

	return nil
}

func tdxProtoQeReportSignature(qeReportCertificationData *pb.QEReportCertificationData, pckCert *x509.Certificate) error {
	rawReport, err := abi.EnclaveReportToAbiBytes(qeReportCertificationData.GetQeReport())
	if err != nil {
		return fmt.Errorf("could not parse QE report: %v", err)
	}
	return tdxQeReportSignature(rawReport, qeReportCertificationData.GetQeReportSignature(), pckCert)
}

func tdxQeReportSignature(qeReport []byte, signature []byte, pckCert *x509.Certificate) error {
	derSignature, err := abi.SignatureToDER(signature)
	if err != nil {
		return fmt.Errorf("unable to convert QE report's signature to DER format: %v", err)
	}

	if err := pckCert.CheckSignature(x509.ECDSAWithSHA256, qeReport, derSignature); err != nil {
		return fmt.Errorf("QE report's signature verification using PCK Leaf Certificate failed: %v", err)
	}
	logger.V(1).Info("QE Report's signature verified using PCK Leaf Certificate")

	return nil
}

func verifyResponse(signingPhrase string, rootCertificate *x509.Certificate, signingCertificate *x509.Certificate, rawBody []byte, rawSignature string, crl *x509.RevocationList, options *Options, now time.Time) error {

	logger.V(1).Info("Verifying root certificate in the issuer chain")
	if err := validateCertificate(rootCertificate, rootCertificate, rootCertPhrase); err != nil {
		return fmt.Errorf("unable to validate root certificate in the issuer chain: %v", err)
	}
	logger.V(1).Info("Root certificate verified successfully in the issuer chain")

	logger.V(1).Info("Verifiying signing certificate in the issuer chain")
	if err := validateCertificate(signingCertificate, rootCertificate, signingPhrase); err != nil {
		return fmt.Errorf("unable to validate signing certificate in the issuer chain: %v", err)
	}
	logger.V(1).Info("Signing certificate verified successfully in the issuer chain")
	if _, err := signingCertificate.Verify(x509Options(options.TrustedRoots, nil, now)); err != nil {
		return fmt.Errorf("unable to verify signing certificate: %v", err)
	}
	logger.V(1).Info("Signing certificate successfully verified using trusted roots")

	signature, err := hex.DecodeString(rawSignature)
	if err != nil {
		return fmt.Errorf("unable to decode signature string in the response: %v", err)
	}

	derSignature, err := abi.SignatureToDER(signature)
	if err != nil {
		return fmt.Errorf("unable to convert signature to DER format: %v", err)
	}

	logger.V(1).Info("Verifying response body using signing certificate")
	if err := signingCertificate.CheckSignature(x509.ECDSAWithSHA256, rawBody, derSignature); err != nil {
		return fmt.Errorf("could not verify response body using the signing certificate: %v", err)
	}
	logger.V(1).Info("Response body verified successfully using signing certificate")

	if options.CheckRevocations {
		if options.GetCollateral {
			logger.V(1).Info("Verifying Root CA CRL using root certificate in the issuer's chain")
			if err := validateCRL(crl, rootCertificate); err != nil {
				return fmt.Errorf("root CA CRL verification failed using root certificate in the issuer's chain: %v", err)
			}
			logger.V(1).Info("Root CA CRL verified successfully using root certificate in the issuer's chain")

			bad, err := crlutil.FindRevoked(signingCertificate, crl)
			if err != nil {
				return fmt.Errorf("failed to check signing certificate revocation: %v", err)
			}
			if bad != nil {
				return fmt.Errorf("signing certificate was revoked at %v", bad.RevocationTime)
			}
			logger.V(1).Info("Root certificate is not revoked by the signing certificate")
		} else {
			return ErrRevocationCheckFailed
		}
	}
	return nil
}

func verifyTCBinfo(options *Options) error {
	collateral := options.collateral
	tcbInfo := collateral.TdxTcbInfo.TcbInfo
	signature := collateral.TdxTcbInfo.Signature

	logger.V(2).Infof("TcbInfo ID is %q, and expected ID is %q", tcbInfo.ID, tcbInfoID)
	if tcbInfo.ID != tcbInfoID {
		return fmt.Errorf("tcbInfo ID %q does not match with expected ID %q", tcbInfo.ID, tcbInfoID)
	}

	logger.V(2).Infof("TcbInfo version is %v, and expected version is %v", tcbInfo.Version, tcbInfoVersion)
	if tcbInfo.Version != tcbInfoVersion {
		return fmt.Errorf("tcbInfo version %v does not match with expected version %v", tcbInfo.Version, tcbInfoVersion)
	}

	if len(tcbInfo.TcbLevels) == 0 {
		return ErrTcbInfoTcbLevelsMissing
	}

	logger.V(1).Info("Verifying TCB Info response")
	if err := verifyResponse(tcbSigningPhrase, collateral.TcbInfoIssuerRootCertificate, collateral.TcbInfoIssuerIntermediateCertificate,
		collateral.TcbInfoBody, signature, collateral.RootCaCrl, options, options.Now.TcbInfo); err != nil {
		return fmt.Errorf("tcbInfo response verification failed: %v", err)
	}

	return nil
}

func verifyQeIdentity(options *Options) error {
	collateral := options.collateral
	qeIdentity := collateral.QeIdentity.EnclaveIdentity
	signature := collateral.QeIdentity.Signature

	logger.V(2).Infof("QeIdentity ID is %q, and expected ID is %q", qeIdentity.ID, qeIdentityID)
	if qeIdentity.ID != qeIdentityID {
		return fmt.Errorf("QeIdentity ID %q does not match with expected ID %q", qeIdentity.ID, qeIdentityID)
	}

	logger.V(2).Infof("QeIdentity version is %v, and expected version is %v", qeIdentity.Version, qeIdentityVersion)
	if qeIdentity.Version != qeIdentityVersion {
		return fmt.Errorf("QeIdentity version %v does not match with expected version %v", qeIdentity.Version, qeIdentityVersion)
	}

	if len(qeIdentity.TcbLevels) == 0 {
		return ErrQeIdentityTcbLevelsMissing
	}
	logger.V(1).Info("Verifying QE Identity response")
	if err := verifyResponse(tcbSigningPhrase, collateral.QeIdentityIssuerRootCertificate, collateral.QeIdentityIssuerIntermediateCertificate,
		collateral.EnclaveIdentityBody, signature, collateral.RootCaCrl, options, options.Now.QeIdentity); err != nil {
		return fmt.Errorf("QeIdentity response verification failed: %v", err)
	}

	return nil
}

func verifyEvidence(quote any, options *Options) error {
	header, err := getHeader(quote)
	if err != nil {
		return err
	}

	if header.GetTeeType() != abi.TeeTDX {
		return abi.ErrTeeType
	}

	logger.V(1).Info("Verifying the PCK Certificate Chain in the quote")
	if err := verifyPCKCertificationChain(options); err != nil {
		return err
	}
	logger.V(1).Info("PCK Certificate Chain successfully verified")

	if !options.MinTcbDate.IsZero() && !options.GetCollateral {
		return ErrMinTcbDateRequiresCollateral
	}

	if options.GetCollateral {
		logger.V(1).Info("Verifying the collaterals obtained from the Intel PCS")
		if err := verifyCollateral(options); err != nil {
			return fmt.Errorf("could not verify collaterals obtained: %v", err)
		}

		logger.V(1).Info("Verifying the TCB Info API response")
		if err := verifyTCBinfo(options); err != nil {
			return err
		}
		logger.V(1).Info("TCB Info API response verified successfully")

		logger.V(1).Info("Verifying the QE Identity API response")
		if err := verifyQeIdentity(options); err != nil {
			return err
		}
		logger.V(1).Info("QE Identity API response verified successfully")
		logger.V(1).Info("Collaterals verified successfully")
	}

	return verifyQuote(quote, options)
}

// TdxQuote verifies the protobuf representation of an attestation quote's signature
// based on the quote's SignatureAlgo, provided the certificate chain is valid for
// formats - QuoteV4, QuoteV5.
func TdxQuote(quote any, options *Options) error {
	return TdxQuoteContext(context.TODO(), quote, options)
}

// TdxQuoteContext behaves like TdxQuote but passes the context to the HTTPSGetter.
func TdxQuoteContext(ctx context.Context, quote any, options *Options) error {
	if options == nil {
		return ErrOptionsNil
	}
	return tdxQuote(ctx, quote, options)
}

// SupportedTcbLevelsFromCollateral returns the matching TCB levels of TDX TCB and QE Identity respectively by checking collaterals.
// It is the caller's responsibility to verify the quote before calling this function.
func SupportedTcbLevelsFromCollateral(quote any, options *Options) (pcs.TcbLevel, pcs.TcbLevel, error) {
	if options == nil {
		return pcs.TcbLevel{}, pcs.TcbLevel{}, ErrOptionsNil
	}
	if err := verifyCollateral(options); err != nil {
		return pcs.TcbLevel{}, pcs.TcbLevel{}, err
	}

	if options.pckCertExtensions == nil {
		return pcs.TcbLevel{}, pcs.TcbLevel{}, ErrMissingPckExt
	}

	var err error

	signedData, err := getSignedData(quote)
	if err != nil {
		return pcs.TcbLevel{}, pcs.TcbLevel{}, err
	}
	var (
		foundTcbInfo           pcs.TcbLevel
		foundTdxModuleTcbLevel *pcs.TcbLevel
		tcbErr                 error
	)
	switch q := quote.(type) {
	case *pb.QuoteV4:
		foundTcbInfo, foundTdxModuleTcbLevel, tcbErr = readTcbInfoTcbStatus(options.collateral.TdxTcbInfo.TcbInfo, q.GetTdQuoteBody(), options.pckCertExtensions)
	case *pb.QuoteV5:
		foundTcbInfo, foundTdxModuleTcbLevel, tcbErr = readTcbInfoTcbStatus(options.collateral.TdxTcbInfo.TcbInfo, q.GetTdQuoteBodyDescriptor().GetTdQuoteBodyV5(), options.pckCertExtensions)
	default:
		return pcs.TcbLevel{}, pcs.TcbLevel{}, fmt.Errorf("unsupported quote type %T", quote)
	}
	if tcbErr != nil {
		err = multierr.Combine(err, tcbErr)
	}
	if foundTdxModuleTcbLevel != nil {
		foundTcbInfo = *foundTdxModuleTcbLevel
	}

	foundQe, qeErr := readQeTcbStatus(options.collateral.QeIdentity.EnclaveIdentity.TcbLevels, signedData.GetCertificationData().GetQeReportCertificationData().GetQeReport().GetIsvSvn())
	if qeErr != nil {
		err = multierr.Combine(err, qeErr)
	}
	return foundTcbInfo, foundQe, err

}

// tdxQuote verifies the QuoteV4 and QuoteV5 protobuf representation of an attestation quote's signature
// based on the quote's SignatureAlgo, provided the certificate chain is valid.
func tdxQuote(ctx context.Context, quote any, options *Options) error {

	checkQuoteErr := abi.CheckQuote(quote)

	if checkQuoteErr != nil {
		return fmt.Errorf("quote invalid: %v", checkQuoteErr)
	}
	logger.V(1).Info("Checking that the quote parameters meet the required size")

	header, err := getHeader(quote)
	if err != nil {
		return err
	}
	signedData, err := getSignedData(quote)
	if err != nil {
		return err
	}
	logger.V(2).Info("Quote Version found: ", header.Version)
	logger.V(2).Infof("Quote TeeType found: 0x%x", header.TeeType)

	logger.V(1).Info("Quote parameters meet the required size")

	logger.V(1).Info("Extracting PCK certificate chain from the quote")
	chain, err := extractChainFromQuote(signedData)
	if err != nil {
		return err
	}
	exts, err := pcs.PckCertificateExtensions(chain.PCKCertificate)
	if err != nil {
		return fmt.Errorf("could not get PCK certificate extensions: %v", err)
	}
	logger.V(2).Info("PCK Leaf Certificate Issuer organization: ", chain.PCKCertificate.Issuer.Organization)
	logger.V(2).Info("PCK Leaf Certificate FMSPC value: ", exts.FMSPC)

	logger.V(1).Info("PCK Certificate Chain extracted successfully")

	var collateral *Collateral
	if options.GetCollateral {

		logger.V(1).Info("Obtaining collaterals using APIs from the Intel PCS")
		ca, err := extractCaFromPckCert(chain.PCKCertificate)
		if err != nil {
			return err
		}
		collateral, err = obtainCollateral(ctx, exts.FMSPC, ca, options)
		if err != nil {
			return err
		}
		logger.V(1).Info("Collaterals successfully obtained using the APIs from the Intel PCS")
	}
	options.collateral = collateral
	options.pckCertExtensions = exts
	options.chain = chain
	if options.Now == nil {
		options.Now = defaultTimeSet()
	}
	return verifyEvidence(quote, options)
}

// RawTdxQuote verifies the raw bytes representation of an attestation quote
func RawTdxQuote(raw []byte, options *Options) error {
	return RawTdxQuoteContext(context.TODO(), raw, options)
}

// RawTdxQuoteContext behaves like RawTdxQuote but passes the context to the HTTPSGetter.
func RawTdxQuoteContext(ctx context.Context, raw []byte, options *Options) error {
	quote, err := abi.QuoteToProto(raw)
	if err != nil {
		return fmt.Errorf("could not convert raw bytes to Quote: %v", err)
	}

	return TdxQuoteContext(ctx, quote, options)
}

func getTrustedRoots(rot *ccpb.RootOfTrust) (*x509.CertPool, error) {
	if len(rot.CabundlePaths) == 0 && len(rot.Cabundles) == 0 {
		return nil, nil
	}
	result := x509.NewCertPool()
	for _, path := range rot.CabundlePaths {
		certBytes, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("could not parse CA bundle %q: %v", path, err)
		}
		if !result.AppendCertsFromPEM(certBytes) {
			return nil, fmt.Errorf("CA bundle %q did not contain certs", path)
		}
	}

	for i, cabundle := range rot.Cabundles {
		if !result.AppendCertsFromPEM([]byte(cabundle)) {
			return nil, fmt.Errorf("CA bundle %d did not contain certs", i)
		}
	}
	return result, nil
}

// RootOfTrustToOptions translates the RootOfTrust message into the Options type needed
// for driving an attestation verification.
func RootOfTrustToOptions(rot *ccpb.RootOfTrust) (*Options, error) {
	trustedRoots, err := getTrustedRoots(rot)
	if err != nil {
		return nil, err
	}

	return &Options{
		CheckRevocations: rot.CheckCrl,
		GetCollateral:    rot.GetCollateral,
		TrustedRoots:     trustedRoots,
	}, nil
}

// Parse root certificate from the embedded trusted_root certificate file.
func init() {
	root, _ := pem.Decode(defaultRootCertByte)
	trustedRootCertificate, _ = x509.ParseCertificate(root.Bytes)

	// Initialize logger
	logger.Init("", false, false, os.Stdout)
}
