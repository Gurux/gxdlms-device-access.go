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
	"errors"
	"math"
	"time"

	gxcommon "github.com/Gurux/gxcommon-go/v2"
	"github.com/Gurux/gxdlms-go/enums"
	"github.com/Gurux/gxdlms-go/objects"
)

func (r *Reader) connect(ctx context.Context, options *ConnectOptions, discover bool) (result error) {
	if options != nil {
		if options.WaitTime <= 0 || options.RetryCount <= 0 || options.OpticalHeadInitialDelay < 0 || options.OpticalHeadSwitchDelay < 0 || options.OpticalHeadReadyDelay < 0 || options.OpticalHeadEchoWaitTime <= 0 || options.OpticalHeadInvalidResponseWaitTime <= 0 {
			return message("InvalidOptions")
		}
		r.connectOptions = *options
	}
	if r.connected && r.media.IsOpen() {
		if discover {
			_, result = r.ensureAssociationView(ctx, false)
		}
		return result
	}
	r.connected = false
	savedWait, savedRetry := r.options.WaitTime, r.options.RetryCount
	r.options.WaitTime, r.options.RetryCount = r.connectOptions.WaitTime, r.connectOptions.RetryCount
	defer func() {
		r.options.WaitTime, r.options.RetryCount = savedWait, savedRetry
		if result != nil {
			cleanup, cancel := context.WithTimeout(context.Background(), savedWait)
			defer cancel()
			r.connected = false
			_ = r.media.CloseContext(cleanup)
			r.media.ResetSynchronousBuffer()
			_, _ = r.client.DisconnectRequest()
		}
	}()
	if err := r.prepareMedia(ctx); err != nil {
		return err
	}
	if err := r.updateInvocationCounter(ctx); err != nil {
		return err
	}
	if err := r.handshake(ctx); err != nil {
		return err
	}
	r.connected = true
	// Discovery uses operation settings, matching the C# connection contract.
	r.options.WaitTime, r.options.RetryCount = savedWait, savedRetry
	if discover {
		_, result = r.ensureAssociationView(ctx, false)
	}
	return result
}

func (r *Reader) prepareMedia(ctx context.Context) error {
	if !r.media.IsOpen() {
		if r.options.InitializeMedia == nil && r.client.InterfaceType() == enums.InterfaceTypeHdlcWithModeE {
			if r.options.OnModeE == nil {
				return message("ModeECallbackRequired")
			}
			if err := r.options.OnModeE(ctx, ModeEInitialize, 300); err != nil {
				return err
			}
		}
		if err := r.openMedia(ctx); err != nil {
			return err
		}
	}
	if r.options.InitializeMedia != nil {
		return r.options.InitializeMedia(ctx)
	}
	return r.initializeOpticalHead(ctx)
}

func (r *Reader) handshake(ctx context.Context) error {
	if !r.client.PreEstablishedConnection() || !r.connectOptions.IgnoreSNRMWithPreEstablished {
		if err := r.snrm(ctx); err != nil {
			return err
		}
	}
	if r.client.PreEstablishedConnection() {
		return nil
	}
	return r.aarq(ctx)
}

// SNRMRequest negotiates HDLC parameters. It also supports transports for which
// the protocol client produces no SNRM packet. The media must already be open.
func (r *Reader) SNRMRequest(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	return r.snrm(ctx)
}
func (r *Reader) snrm(ctx context.Context) error {
	switch r.client.InterfaceType() {
	case enums.InterfaceTypeHDLC, enums.InterfaceTypeHdlcWithModeE, enums.InterfaceTypePlcHdlc:
	default:
		return nil
	}
	if r.client.HdlcSettings() == nil || (r.client.InterfaceType() == enums.InterfaceTypePlcHdlc && r.client.Plc() == nil) {
		return message("MissingFramingSettings")
	}
	packet, err := r.client.SNRMRequest()
	if err != nil {
		return err
	}
	if len(packet) == 0 {
		return nil
	}
	reply, err := r.exchange(ctx, [][]byte{packet})
	if err != nil {
		return err
	}
	return r.client.ParseUAResponse(reply.Data)
}

// AARQRequest performs application association, including HLS authentication.
// The transport and any required HDLC negotiation must already be established.
func (r *Reader) AARQRequest(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	return r.aarq(ctx)
}
func (r *Reader) aarq(ctx context.Context) error {
	packets, err := r.client.AARQRequest()
	if err != nil {
		return err
	}
	reply, err := r.exchange(ctx, packets)
	if err != nil {
		return err
	}
	if err = r.client.ParseAAREResponse(reply.Data); err != nil {
		return err
	}
	if r.client.IsAuthenticationRequired() {
		packets, err = r.client.GetApplicationAssociationRequest()
		if err != nil {
			return err
		}
		reply, err = r.exchange(ctx, packets)
		if err != nil {
			return err
		}
		return r.client.ParseApplicationAssociationResponse(reply.Data)
	}
	return nil
}

func (r *Reader) updateInvocationCounter(ctx context.Context) (result error) {
	cipher := r.client.Ciphering()
	if r.connectOptions.InvocationCounter == "" || cipher == nil || cipher.Security() == enums.SecurityNone {
		return nil
	}
	clientAddress, serverAddress, auth := r.client.ClientAddress(), r.client.ServerAddress(), r.client.Authentication()
	security, signing := cipher.Security(), cipher.Signing()
	challenge, title := append([]byte(nil), r.client.CtoSChallenge()...), append([]byte(nil), r.client.ServerSystemTitle()...)
	preEstablished := r.client.Settings().PreEstablishedSystemTitle
	defer func() {
		_ = r.client.SetClientAddress(clientAddress)
		_ = r.client.SetServerAddress(serverAddress)
		_ = r.client.SetAuthentication(auth)
		_ = cipher.SetSecurity(security)
		_ = cipher.SetSigning(signing)
		_ = r.client.SetCtoSChallenge(challenge)
		_ = r.client.SetServerSystemTitle(title)
		r.client.Settings().PreEstablishedSystemTitle = preEstablished
		if preEstablished != nil {
			_ = r.client.SetNegotiatedConformance(r.client.NegotiatedConformance() | enums.ConformanceGeneralProtection)
		}
	}()
	_ = r.client.SetClientAddress(16)
	_ = r.client.SetAuthentication(enums.AuthenticationNone)
	_ = cipher.SetSecurity(enums.SecurityNone)
	_ = cipher.SetSigning(enums.SigningNone)
	_ = r.client.SetServerSystemTitle(nil)
	r.client.Settings().PreEstablishedSystemTitle = nil
	// A public temporary association must not be skipped for pre-established clients.
	if err := r.snrm(ctx); err != nil {
		return err
	}
	if err := r.aarq(ctx); err != nil {
		return err
	}
	target, err := objects.NewGXDLMSData(r.connectOptions.InvocationCounter, 0)
	if err != nil {
		return err
	}
	packets, err := r.client.Read(target, 2)
	if err != nil {
		return err
	}
	reply, err := r.exchange(ctx, packets)
	if err != nil {
		return err
	}
	var counter uint64
	switch value := reply.Value.(type) {
	case uint32:
		counter = uint64(value)
	case uint64:
		counter = value
	case uint16:
		counter = uint64(value)
	case int:
		if value < 0 {
			return message("InvalidInvocationCounter")
		}
		counter = uint64(value)
	default:
		return message("InvalidInvocationCounter")
	}
	if counter >= math.MaxUint32 {
		return message("InvalidInvocationCounter")
	}
	if err = cipher.SetInvocationCounter(uint32(counter + 1)); err != nil {
		return err
	}
	packet, err := r.client.DisconnectRequest()
	if err != nil {
		return err
	}
	if len(packet) > 0 {
		_, err = r.exchange(ctx, [][]byte{packet})
	}
	if err != nil {
		return err
	}
	if r.client.InterfaceType() == enums.InterfaceTypeHdlcWithModeE {
		if err = r.media.CloseContext(ctx); err != nil {
			return err
		}
		if r.options.OnModeE != nil {
			if err = r.options.OnModeE(ctx, ModeERecover, 300); err != nil {
				return err
			}
		}
		return r.prepareMedia(ctx)
	}
	return nil
}

func (r *Reader) initializeOpticalHead(ctx context.Context) error {
	if r.client.InterfaceType() != enums.InterfaceTypeHdlcWithModeE {
		return nil
	}
	if r.options.OnModeE == nil {
		return message("ModeECallbackRequired")
	}
	scope := r.media.BeginSynchronous()
	defer func() { _ = scope.Close() }()
	if err := waitContext(ctx, r.connectOptions.OpticalHeadInitialDelay); err != nil {
		return err
	}
	request := []byte("/?!\r\n")
	var line []byte
	for attempt := 0; attempt < 2; attempt++ {
		if err := r.media.SendContext(ctx, request, ""); err != nil {
			return err
		}
		var err error
		line, err = r.receiveOptical(ctx, r.options.WaitTime)
		if err == nil && bytes.Equal(line, request) {
			line, err = r.receiveOptical(ctx, r.options.WaitTime)
		}
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt == 1 {
			return err
		}
		if err = r.options.OnModeE(ctx, ModeEDisconnect, 0); err != nil {
			return err
		}
	}
	start := bytes.IndexByte(line, '/')
	if start < 0 || len(line) < start+5 {
		return message("InvalidOpticalReply")
	}
	baudID := line[start+4]
	rates := []int{300, 600, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200}
	if baudID < '0' || baudID > '9' {
		return message("InvalidOpticalReply")
	}
	ack := []byte{6, '2', baudID, '2', 13, 10}
	if err := r.media.SendContext(ctx, ack, ""); err != nil {
		return err
	}
	if err := waitContext(ctx, r.connectOptions.OpticalHeadSwitchDelay); err != nil {
		return err
	}
	echo, err := r.receiveOptical(ctx, r.connectOptions.OpticalHeadEchoWaitTime)
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err == nil && !bytes.Equal(echo, ack) {
		return message("InvalidOpticalReply")
	}
	if err = r.options.OnModeE(ctx, ModeESwitch, rates[baudID-'0']); err != nil {
		return err
	}
	return waitContext(ctx, r.connectOptions.OpticalHeadReadyDelay)
}

func (r *Reader) receiveOptical(ctx context.Context, timeout time.Duration) ([]byte, error) {
	rx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	p := gxcommon.NewReceiveParameters[[]byte]()
	p.EOP = byte('\n')
	p.WaitTime = max(1, int(timeout.Milliseconds()))
	ok, err := r.media.ReceiveContext(rx, p)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, context.DeadlineExceeded
	}
	value, ok := p.Reply.([]byte)
	if !ok {
		return nil, message("UnexpectedReply")
	}
	return value, nil
}

// Release ends an open WRAPPER or secured application association, leaving media
// open. Pre-established and plain HDLC sessions are unchanged. A subsequent
// Connect reestablishes the released association. Transport failures close media.
func (r *Reader) Release(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	return r.releaseAssociation(ctx)
}

func (r *Reader) releaseAssociation(ctx context.Context) error {
	if !r.media.IsOpen() || r.client.PreEstablishedConnection() {
		return nil
	}
	if r.client.InterfaceType() != enums.InterfaceTypeWRAPPER && (r.client.Ciphering() == nil || r.client.Ciphering().Security() == enums.SecurityNone) {
		return nil
	}
	packets, err := r.client.ReleaseRequest()
	if err != nil {
		return err
	}
	if _, err = r.exchange(ctx, packets); err != nil {
		return err
	}
	r.connected = false
	return nil
}

// Disconnect releases and disconnects the protocol association while retaining
// the open transport. It does not send protocol disconnection on pre-established
// associations. The reader is marked disconnected even when the exchange fails.
func (r *Reader) Disconnect(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	return r.disconnect(ctx)
}

func (r *Reader) disconnect(ctx context.Context) error {
	defer func() { r.connected = false }()
	if !r.media.IsOpen() || r.client.PreEstablishedConnection() {
		return nil
	}
	if err := r.releaseAssociation(ctx); err != nil {
		var protocol *ProtocolError
		if !errors.As(err, &protocol) {
			return err
		}
		// Some peers reject release while still accepting the HDLC disconnect.
		r.readoutFailure(err)
	}
	packet, err := r.client.DisconnectRequest()
	if err != nil {
		return err
	}
	if len(packet) > 0 {
		_, err = r.exchange(ctx, [][]byte{packet})
	}
	return err
}
