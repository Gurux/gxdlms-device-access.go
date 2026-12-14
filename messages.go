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
	"errors"
	gxcommon "github.com/Gurux/gxcommon-go/v2"
	"github.com/Gurux/gxdlms-go/enums"
	textmessage "golang.org/x/text/message"
)

// ErrDisposed identifies an operation on a terminally disposed reader.
var ErrDisposed = errors.New("deviceaccess: disposed")

// ErrNotConnected identifies an operation without an established session.
var ErrNotConnected = errors.New("deviceaccess: not connected")

// ErrAccessDenied identifies a locally denied attribute or method operation.
var ErrAccessDenied = errors.New("deviceaccess: access denied")

// ProtocolError reports a meter's DLMS error code; use errors.As to inspect Code.
type ProtocolError struct {
	// Code is the unmodified DLMS result code returned by the meter.
	Code enums.ErrorCode
}

// Error returns the protocol-defined error description.
func (e *ProtocolError) Error() string { return e.Code.String() }

// Diagnostic retains a catalog key, arguments and an optional sentinel cause.
// Error uses the current Gurux locale with readable English fallback.
type Diagnostic struct {
	key   string
	args  []any
	cause error
}

// Error formats the complete localized diagnostic.
func (e *Diagnostic) Error() string {
	format, ok := catalog[e.key]
	if !ok {
		format = e.key
	}
	return textmessage.NewPrinter(gxcommon.Language()).Sprintf(format, e.args...)
}

// Unwrap returns the sentinel or underlying failure for errors.Is/As.
func (e *Diagnostic) Unwrap() error { return e.cause }

func message(key string, args ...any) error { return &Diagnostic{key: key, args: args} }
func diagnostic(cause error, key string, args ...any) error {
	return &Diagnostic{key: key, args: args, cause: cause}
}

// catalog keeps full English messages as fallback resources. Applications may
// register translations through golang.org/x/text/message.SetString.
var catalog = map[string]string{
	"InvalidCompactData":                  "Invalid compact data template or buffer.",
	"CompactColumnMismatch":               "The compact-data row does not match its capture columns.",
	"InvalidAssociationRights":            "The meter returned invalid association access rights.",
	"MissingFramingSettings":              "The protocol client has no framing settings for the selected transport.",
	"InvalidAccessResponse":               "The access-service response is invalid.",
	"FrameSizeExceeded":                   "The received frame exceeds the 16 MiB size limit.",
	"ImageIdentifierRequired":             "An image identifier is required.",
	"FirmwareImageEmpty":                  "The firmware image must not be empty.",
	"ImageTransferDisabled":               "Image transfer is disabled on the meter.",
	"InvalidImageBlockSize":               "The meter returned an invalid image block size.",
	"ImageBlocksIncomplete":               "The meter has not received all image blocks.",
	"ImageVerificationRequired":           "The image must be verified before activation.",
	"VerifiedImageMismatch":               "The verified image identifier or size does not match the firmware.",
	"FirmwareStatusFailed":                "The firmware update failed with status %v.",
	"InvalidImageUpdateOption":            "The image update option %s is invalid.",
	"NilImageTransferTarget":              "The image transfer object must not be nil.",
	"FirmwareImageTooLarge":               "The firmware image exceeds the supported size.",
	"ImageAttributeAccessDenied":          "Local access rights deny image attribute %d.",
	"ImageMethodAccessDenied":             "Local access rights deny image method %d.",
	"CertificateServiceResponseTooLarge":  "The certificate service response exceeds the configured size limit.",
	"CertificateServiceResponseInvalid":   "The certificate service returned an invalid response.",
	"CertificateServicePublicKeyMismatch": "The certificate service returned a certificate with an unexpected public key.",
	"InvalidCertificateServiceSettings":   "The certificate service timeout and response limit must be positive.",
	"InvalidCertificateRequest":           "The certificate signing request is invalid or uses an unsupported certificate type.",
	"CertificateServiceHTTPStatus":        "The certificate service returned HTTP status %d.",
	"InvalidServerCertificate":            "The meter returned a different certificate.",
	"ServerSystemTitleMismatch":           "The certificate request subject does not match the server system title.",
	"InvalidCertificateDirectory":         "The certificate output directory must not be empty.",
	"InvalidSecuritySetup":                "The security setup must not be nil.",
	"HighAuthenticationRequired":          "High authentication is required.",
	"TargetRequired":                      "The target object must not be nil.",
	"InvalidAttributeIndex":               "The attribute or method index %d is invalid.",
	"InvalidAccessOverride":               "Supply at most one local access override.",
	"ReadAccessDenied":                    "Local access rights deny reading object %s attribute %d.",
	"WriteAccessDenied":                   "Local access rights deny writing object %s attribute %d.",
	"MethodAccessDenied":                  "Local access rights deny invoking object %s method %d.",
	"InvalidXMLSettings":                  "Supply at most one XML writer settings value.",
	"AttributeValue":                      "Attribute %d: %s",
	"ReadResponseCountMismatch":           "The read response contains an unexpected number of values.",
	"InvalidDateRange":                    "The profile start time must not be after the end time.",
	"MissingExchange":                     "The raw transport callback must not be nil.",
	"InvalidReader":                       "The DLMS client and media must not be nil.",
	"InvalidOptions":                      "The timeout and retry count must be positive and delays must not be negative.",
	"Disposed":                            "The reader has been disposed.",
	"NotConnected":                        "The meter session is not connected.",
	"NilReply":                            "The reply must not be nil.",
	"EmptyPacket":                         "The request packet must not be empty.",
	"UnexpectedReply":                     "The media returned a reply that is not a byte slice.",
	"ModeECallbackRequired":               "An optical transport configuration callback is required.",
	"InvalidOpticalReply":                 "The optical identification response or baud-rate code is invalid.",
	"InvalidInvocationCounter":            "The invocation counter is invalid or cannot be incremented.",
	"AccessDenied":                        "Local access rights deny this operation.",
	"NilTarget":                           "The target object must not be nil.",
	"InvalidAttribute":                    "The attribute index is invalid.",
	"InvalidMethod":                       "The method index is invalid.",
}
