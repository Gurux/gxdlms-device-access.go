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
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Gurux/gxdlms-go/enums"
)

// requestCertificates implements the Gurux CertificateGenerator wire format.
// The deadline covers headers, bounded body reads and certificate processing.
// Responses must contain one matching public key per CSR, in request order.
func requestCertificates(ctx context.Context, address string, requests []certificateSigningRequest, timeout time.Duration, maxResponseBytes int) ([]*x509.Certificate, error) {
	if timeout <= 0 || maxResponseBytes <= 0 {
		return nil, message("InvalidCertificateServiceSettings")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	type signingRequest struct {
		KeyUsage         int
		CSR              string
		ExtendedKeyUsage int `json:",omitempty"`
	}
	payload := struct{ Certificates []signingRequest }{Certificates: make([]signingRequest, 0, len(requests))}
	for _, request := range requests {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if request.certificate == nil || request.certificate.PublicKey == nil {
			return nil, message("InvalidCertificateRequest")
		}
		var usage enums.KeyUsage
		switch request.kind {
		case enums.CertificateTypeDigitalSignature:
			usage = enums.KeyUsageDigitalSignature
		case enums.CertificateTypeKeyAgreement:
			usage = enums.KeyUsageKeyAgreement
		case enums.CertificateTypeTLS:
			usage = enums.KeyUsageDigitalSignature | enums.KeyUsageKeyAgreement
		default:
			return nil, message("InvalidCertificateRequest")
		}
		payload.Certificates = append(payload.Certificates, signingRequest{KeyUsage: int(usage), CSR: base64.StdEncoding.EncodeToString(request.certificate.Raw), ExtendedKeyUsage: int(request.extendedKeyUsage)})
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	// The standard shared transport pools connections; a request-specific client
	// has no cookie jar and uses only the complete-operation context deadline.
	response, err := (&http.Client{}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, message("CertificateServiceHTTPStatus", response.StatusCode)
	}
	if response.ContentLength > int64(maxResponseBytes) {
		return nil, message("CertificateServiceResponseTooLarge")
	}
	body, err = io.ReadAll(io.LimitReader(response.Body, int64(maxResponseBytes)))
	if err != nil {
		return nil, err
	}
	// Probe one more byte without overflowing an int64 limit at MaxInt.
	var extra [1]byte
	n, err := io.ReadFull(response.Body, extra[:])
	if n != 0 {
		return nil, message("CertificateServiceResponseTooLarge")
	}
	if err != nil && err != io.EOF {
		return nil, err
	}
	var envelope struct{ Certificates []string }
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("%w: %w", message("CertificateServiceResponseInvalid"), err)
	}
	if envelope.Certificates == nil || len(envelope.Certificates) != len(requests) {
		return nil, message("CertificateServiceResponseInvalid")
	}
	result := make([]*x509.Certificate, len(requests))
	for index, value := range envelope.Certificates {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		der, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", message("CertificateServiceResponseInvalid"), err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", message("CertificateServiceResponseInvalid"), err)
		}
		key, ok := cert.PublicKey.(interface{ Equal(x crypto.PublicKey) bool })
		if !ok || !key.Equal(requests[index].certificate.PublicKey) {
			return nil, message("CertificateServicePublicKeyMismatch")
		}
		result[index] = cert
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// certificateSigningRequest retains the original DER and standard-library parsed
// public key, avoiding the dependency's assumptions about ECDSA integer widths.
type certificateSigningRequest struct {
	kind             enums.CertificateType
	extendedKeyUsage enums.ExtendedKeyUsage
	certificate      *x509.CertificateRequest
}
