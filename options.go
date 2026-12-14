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
	"context"
	gxcommon "github.com/Gurux/gxcommon-go/v2"
	"time"
)

// ReaderOptions configures one reader. NewReader copies the supplied options.
// Start with DefaultReaderOptions when overriding individual defaults.
type ReaderOptions struct {
	// WaitTime bounds each complete response, including fragmented receives.
	WaitTime time.Duration
	// RetryCount is the maximum total attempts for explicitly rejected requests.
	// Timeouts are never retried, because the meter may have executed a request.
	RetryCount int
	// FrameDelay is the minimum interval between transmitted requests.
	FrameDelay time.Duration
	// CheckAccessRights enables local permission checks; meters always enforce theirs.
	CheckAccessRights bool
	// AssociationViewLoaded marks a caller-supplied, previously discovered object view.
	AssociationViewLoaded bool
	// InitializeMedia optionally replaces built-in optical initialization.
	// It runs under the session gate and must not call reader operations.
	InitializeMedia func(context.Context) error
	// TraceLevel controls diagnostic trace callbacks.
	TraceLevel gxcommon.TraceLevel
	// OnTrace receives developer diagnostics under the session gate.
	OnTrace func(string)
	// OnPacket receives owned copies of transmitted and received packets.
	OnPacket func(PacketTrace)
	// OnNotification receives unsolicited decoded values during an exchange.
	OnNotification func(any)
	// OnModeE performs host-owned serial configuration and recovery operations.
	OnModeE func(context.Context, ModeEOperation, int) error
	// CertificateServiceTimeout bounds signing HTTP requests and response bodies.
	CertificateServiceTimeout time.Duration
	// CertificateServiceMaxResponseBytes bounds a signing response body.
	CertificateServiceMaxResponseBytes int
}

// DefaultReaderOptions returns the C# reader defaults using Go durations.
func DefaultReaderOptions() ReaderOptions {
	return ReaderOptions{WaitTime: 5 * time.Second, RetryCount: 3, CheckAccessRights: true, CertificateServiceTimeout: 100 * time.Second, CertificateServiceMaxResponseBytes: 1 << 20}
}

// ConnectOptions configures the handshake. Nil options reuse the last settings.
// Start with DefaultConnectOptions when changing individual defaults.
type ConnectOptions struct {
	// WaitTime bounds opening and each handshake response.
	WaitTime time.Duration
	// RetryCount limits attempts following explicit rejection.
	RetryCount int
	// InvocationCounter is the logical name of a public counter, or empty to skip.
	InvocationCounter string
	// IgnoreSNRMWithPreEstablished skips HDLC negotiation on an existing association.
	IgnoreSNRMWithPreEstablished bool
	// ReadAssociationView discovers objects after the handshake.
	ReadAssociationView bool
	// OpticalHeadInitialDelay precedes optical identification.
	OpticalHeadInitialDelay time.Duration
	// OpticalHeadSwitchDelay follows the mode E acknowledgement.
	OpticalHeadSwitchDelay time.Duration
	// OpticalHeadReadyDelay follows switching the serial settings.
	OpticalHeadReadyDelay time.Duration
	// OpticalHeadEchoWaitTime bounds the optional acknowledgement echo.
	OpticalHeadEchoWaitTime time.Duration
	// OpticalHeadInvalidResponseWaitTime bounds draining invalid identification data.
	OpticalHeadInvalidResponseWaitTime time.Duration
}

// DefaultConnectOptions returns connection and optical negotiation defaults.
func DefaultConnectOptions() ConnectOptions {
	return ConnectOptions{WaitTime: 5 * time.Second, RetryCount: 3, ReadAssociationView: true, OpticalHeadInitialDelay: time.Second, OpticalHeadSwitchDelay: 200 * time.Millisecond, OpticalHeadReadyDelay: 800 * time.Millisecond, OpticalHeadEchoWaitTime: 2 * time.Second, OpticalHeadInvalidResponseWaitTime: 100 * time.Millisecond}
}

// ModeEOperation identifies an optical configuration operation delegated to the host.
type ModeEOperation uint8

const (
	// ModeESwitch changes to the supplied baud rate and 8N1 framing.
	ModeESwitch ModeEOperation = iota
	// ModeEDisconnect sends the host-specific IEC disconnect exchange.
	ModeEDisconnect
	// ModeERecover restores optical settings after unsuccessful identification.
	ModeERecover
	// ModeEInitialize restores 300 baud and 7E1 before opening an optical session.
	ModeEInitialize
)

// PacketTrace describes a packet copy delivered synchronously during an exchange.
type PacketTrace struct {
	// Time records the packet timestamp.
	Time time.Time
	// Sent distinguishes outgoing packets from incoming fragments.
	Sent bool
	// Data is a copy owned by the callback recipient.
	Data []byte
}

// GXDLMSReaderOptions is the C#-style name for ReaderOptions.
type GXDLMSReaderOptions = ReaderOptions

// GXDLMSConnectOptions is the C#-style name for ConnectOptions.
type GXDLMSConnectOptions = ConnectOptions
