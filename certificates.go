// --------------------------------------------------------------------------
// Gurux Ltd
//
// Copyright (c) Gurux Ltd.
//
// This file is part of Gurux Device Framework.
//
// Commit: $Format:%H$
// Date:   $Format:%cI$
//
// This software is available under either of the following licenses:
//
// 1. GNU General Public License, version 2 only (GPL-2.0-only).
//    See the LICENSE file included with this distribution.
//
// 2. A commercial license granted by Gurux Ltd under a separate written
//    agreement. Use under this option requires a valid commercial license
//    and is governed by the terms of that agreement.
//
// If you have not obtained a commercial license from Gurux Ltd,
// use of this software is governed by GPL-2.0-only.
//
// Commercial licensing: https://www.gurux.fi/
//
// SPDX-License-Identifier: GPL-2.0-only OR LicenseRef-Gurux-Commercial
// --------------------------------------------------------------------------

package deviceaccess

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	dlms "github.com/Gurux/gxdlms-go"
	"github.com/Gurux/gxdlms-go/enums"
	"github.com/Gurux/gxdlms-go/objects"
	"github.com/Gurux/gxdlms-go/types"
)

// DefaultCertificateServiceAddress is the Gurux-compatible signing endpoint.
const DefaultCertificateServiceAddress = "https://certificates.gurux.fi/api/CertificateGenerator"

// GenerateCertificates generates P-256 client keys and asks the meter to generate
// signing and agreement keys. It submits all four CSRs, saves signed certificates,
// imports them, and verifies exports by entity and serial number. An empty address
// selects [DefaultCertificateServiceAddress]. The connection is opened as needed
// and left open. Existing client key files are replaced; failures can leave partial
// files or meter changes. Context cancellation is checked between synchronous
// cryptographic and filesystem operations and interrupts meter and HTTP I/O.
func (r *Reader) GenerateCertificates(ctx context.Context, setup *objects.GXDLMSSecuritySetup, directory, address string) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if setup == nil {
		return message("InvalidSecuritySetup")
	}
	if r.client.Authentication() < enums.AuthenticationLow {
		return message("HighAuthenticationRequired")
	}
	directory, err := prepareCertificateDirectory(directory)
	if err != nil {
		return err
	}
	if address == "" {
		address = DefaultCertificateServiceAddress
	}
	if err := r.connect(ctx, nil, false); err != nil {
		return err
	}
	for _, index := range []int{3, 4, 5} {
		if _, err := r.read(ctx, setup, index, nil); err != nil {
			return err
		}
	}
	clientTitle := setup.ClientSystemTitle
	if len(clientTitle) != 8 {
		clientTitle = r.client.Ciphering().SystemTitle()
	}
	if len(clientTitle) != 8 || len(setup.ServerSystemTitle) != 8 {
		return message("ServerSystemTitleMismatch")
	}
	requests := make([]certificateSigningRequest, 0, 4)
	kinds := []enums.CertificateType{enums.CertificateTypeDigitalSignature, enums.CertificateTypeKeyAgreement}
	for _, kind := range kinds {
		request, err := generateClientCertificateRequest(ctx, directory, clientTitle, kind)
		if err != nil {
			return err
		}
		requests = append(requests, request)
	}
	// Capture the context so callers can pass a protocol builder's two results
	// directly while retaining all request-generation errors.
	run := func(messages [][]byte, buildErr error) (*dlms.GXReplyData, error) {
		if buildErr != nil {
			return nil, buildErr
		}
		return r.exchange(ctx, messages)
	}
	for _, kind := range kinds {
		check := false
		if _, err := r.method(ctx, setup, 4, uint8(kind), enums.DataTypeEnum, &check); err != nil {
			return err
		}
	}
	for _, kind := range kinds {
		check := false
		value, err := r.method(ctx, setup, 5, uint8(kind), enums.DataTypeEnum, &check)
		if err != nil {
			return err
		}
		der, ok := value.([]byte)
		if !ok {
			return message("InvalidCertificateRequest")
		}
		parsed, err := x509.ParseCertificateRequest(der)
		if err != nil {
			return err
		}
		title, err := hex.DecodeString(parsed.Subject.CommonName)
		if err != nil || !bytes.Equal(title, setup.ServerSystemTitle) {
			return message("ServerSystemTitleMismatch")
		}
		if err := parsed.CheckSignature(); err != nil {
			return err
		}
		requests = append(requests, certificateSigningRequest{kind: kind, certificate: parsed})
	}
	certificates, err := requestCertificates(ctx, address, requests, r.options.CertificateServiceTimeout, r.options.CertificateServiceMaxResponseBytes)
	if err != nil {
		return err
	}
	for _, certificate := range certificates {
		if err := saveCertificate(ctx, directory, certificate); err != nil {
			return err
		}
	}
	for _, certificate := range certificates {
		if _, err := run(setup.ImportCertificateFromBytes(r.client, certificate.Raw)); err != nil {
			return err
		}
	}
	for _, certificate := range certificates {
		title, err := certificateSystemTitle(certificate)
		if err != nil {
			return err
		}
		entity := enums.CertificateEntityClient
		if bytes.Equal(title, setup.ServerSystemTitle) {
			entity = enums.CertificateEntityServer
		} else if !bytes.Equal(title, clientTitle) {
			continue
		}
		kind, err := certificateKind(certificate.KeyUsage)
		if err != nil {
			return err
		}
		reply, err := run(setup.ExportCertificateByEntity(r.client, entity, kind, title))
		if err != nil {
			return err
		}
		if err := verifyCertificateDER(reply.Value, certificate); err != nil {
			return err
		}
	}
	for _, certificate := range certificates {
		reply, err := run(setup.ExportCertificateBySerial(r.client, *certificate.SerialNumber, certificate.RawIssuer))
		if err != nil {
			return err
		}
		if err := verifyCertificateDER(reply.Value, certificate); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// ExportMeterCertificates exports all meter certificate references by serial
// number and original ASN.1 issuer, saving PEM files in the Gurux Certificates or
// Certificates384 directories. It opens the connection as needed and always closes
// it after starting initialization. File writes are synchronous; cancellation is
// checked between files. Errors can leave successfully exported files on disk.
func (r *Reader) ExportMeterCertificates(ctx context.Context, setup *objects.GXDLMSSecuritySetup, directory string) (result error) {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if setup == nil {
		return message("InvalidSecuritySetup")
	}
	directory, err := prepareCertificateDirectory(directory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, r.close(ctx)) }()
	if err := r.connect(ctx, nil, false); err != nil {
		return err
	}
	for _, index := range []int{3, 5} {
		if _, err := r.read(ctx, setup, index, nil); err != nil {
			return err
		}
	}
	// Read attribute 6 without the dependency's SetValue conversion: it assumes
	// decoded structures are []any and enums are int, while its decoder returns
	// GXStructure and GXEnum. Retain the raw issuer and serial encodings instead.
	if err := r.ensureAccess(setup, 6, nil, 0); err != nil {
		return err
	}
	packets, err := r.client.Read(setup, 6)
	if err != nil {
		return err
	}
	reply, err := r.exchange(ctx, packets)
	if err != nil {
		return err
	}
	references, err := certificateReferences(reply.Value)
	if err != nil {
		return err
	}
	for _, reference := range references {
		if err := ctx.Err(); err != nil {
			return err
		}
		packets, err := setup.ExportCertificateBySerial(r.client, *reference.serial, reference.issuer)
		if err != nil {
			return err
		}
		reply, err := r.exchange(ctx, packets)
		if err != nil {
			return err
		}
		der, ok := reply.Value.([]byte)
		if !ok {
			return message("InvalidServerCertificate")
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		if err := saveCertificate(ctx, directory, certificate); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func prepareCertificateDirectory(directory string) (string, error) {
	if strings.TrimSpace(directory) == "" {
		return "", message("InvalidCertificateDirectory")
	}
	directory, err := filepath.Abs(directory)
	if err != nil {
		return "", err
	}
	for _, name := range []string{"Keys", "Keys384", "Certificates", "Certificates384"} {
		if err := os.MkdirAll(filepath.Join(directory, name), 0700); err != nil {
			return "", err
		}
	}
	return directory, nil
}

// generateClientCertificateRequest saves a private P-256 PKCS #8 key before
// returning its CSR. The private key uses owner-only permissions where supported.
func generateClientCertificateRequest(ctx context.Context, directory string, title []byte, kind enums.CertificateType) (certificateSigningRequest, error) {
	var empty certificateSigningRequest
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	if len(title) != 8 {
		return empty, message("InvalidCertificateRequest")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return empty, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return empty, err
	}
	path, err := (&types.GXPkcs8{}).GetFilePathFromSystemTitle(enums.EccP256, kind, title)
	if err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	file, err := os.OpenFile(filepath.Join(directory, path), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return empty, err
	}
	if err := file.Chmod(0600); err != nil {
		return empty, errors.Join(err, file.Close())
	}
	err = pem.Encode(file, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := errors.Join(err, file.Close()); err != nil {
		return empty, err
	}
	der, err = x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: fmt.Sprintf("%X", title)}}, key)
	if err != nil {
		return empty, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return empty, err
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	return certificateSigningRequest{kind: kind, certificate: csr}, nil
}

func certificateKind(usage x509.KeyUsage) (enums.CertificateType, error) {
	switch usage {
	case x509.KeyUsageDigitalSignature:
		return enums.CertificateTypeDigitalSignature, nil
	case x509.KeyUsageKeyAgreement:
		return enums.CertificateTypeKeyAgreement, nil
	case x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement:
		return enums.CertificateTypeTLS, nil
	default:
		return 0, message("InvalidServerCertificate")
	}
}

// certificateSystemTitle parses the CN with the standard decoder, avoiding the
// dependency helper's fixed-width substring assumption on untrusted subjects.
func certificateSystemTitle(cert *x509.Certificate) ([]byte, error) {
	title, err := hex.DecodeString(cert.Subject.CommonName)
	if err != nil || len(title) != 8 {
		return nil, message("InvalidServerCertificate")
	}
	return title, nil
}

func saveCertificate(ctx context.Context, directory string, cert *x509.Certificate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	title, err := certificateSystemTitle(cert)
	if err != nil {
		return err
	}
	kind, err := certificateKind(cert.KeyUsage)
	if err != nil {
		return err
	}
	prefix := "D"
	switch kind {
	case enums.CertificateTypeKeyAgreement:
		prefix = "A"
	case enums.CertificateTypeTLS:
		prefix = "T"
	}
	folder := "Certificates"
	key, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || (key.Curve.Params().BitSize != 256 && key.Curve.Params().BitSize != 384) {
		return message("InvalidServerCertificate")
	}
	if key.Curve.Params().BitSize == 384 {
		folder = "Certificates384"
	}
	path := filepath.Join(directory, folder, prefix, fmt.Sprintf("%X.pem", title))
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0644)
}

// verifyCertificateDER compares complete certificate bytes rather than just keys
// or serial numbers, so a meter must return the precise certificate imported.
func verifyCertificateDER(value any, expected *x509.Certificate) error {
	der, ok := value.([]byte)
	if !ok || expected == nil || !bytes.Equal(der, expected.Raw) {
		return message("InvalidServerCertificate")
	}
	return nil
}

type certificateReference struct {
	serial *big.Int
	issuer []byte
}

// certificateReferences retains original issuer DER from attribute 6, because
// GXDLMSCertificateInfo does not expose its raw issuer through its public API.
func certificateReferences(value any) ([]certificateReference, error) {
	var rows []any
	switch value := value.(type) {
	case types.GXArray:
		rows = []any(value)
	case []any:
		rows = value
	default:
		return nil, message("InvalidServerCertificate")
	}
	result := make([]certificateReference, 0, len(rows))
	for _, row := range rows {
		var fields []any
		switch row := row.(type) {
		case types.GXStructure:
			fields = []any(row)
		case []any:
			fields = row
		default:
			return nil, message("InvalidServerCertificate")
		}
		if len(fields) < 4 {
			return nil, message("InvalidServerCertificate")
		}
		serialDER, serialOK := fields[2].([]byte)
		issuer, issuerOK := fields[3].([]byte)
		if !serialOK || !issuerOK || len(issuer) == 0 {
			return nil, message("InvalidServerCertificate")
		}
		var serial *big.Int
		rest, err := asn1.Unmarshal(serialDER, &serial)
		if err != nil || len(rest) != 0 || serial == nil || serial.Sign() < 0 {
			return nil, message("InvalidServerCertificate")
		}
		result = append(result, certificateReference{serial: serial, issuer: bytes.Clone(issuer)})
	}
	return result, nil
}
