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
	"errors"
	"time"

	gxcommon "github.com/Gurux/gxcommon-go/v2"
	dlms "github.com/Gurux/gxdlms-go"
	"github.com/Gurux/gxdlms-go/enums"
	"github.com/Gurux/gxdlms-go/types"
)

func (r *Reader) openMedia(ctx context.Context) error {
	openCtx, cancel := context.WithTimeout(ctx, r.options.WaitTime)
	defer cancel()
	return r.media.OpenContext(openCtx)
}

func (r *Reader) invalidateTransport() {
	r.connected = false
	cleanup, cancel := context.WithTimeout(context.Background(), r.options.WaitTime)
	defer cancel()
	_ = r.media.CloseContext(cleanup)
	r.media.ResetSynchronousBuffer()
}

// PrepareTransport initializes closed media, including Mode E, without a DLMS handshake.
func (r *Reader) PrepareTransport(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if r.media.IsOpen() {
		return nil
	}
	if err := r.prepareMedia(ctx); err != nil {
		r.invalidateTransport()
		return err
	}
	return nil
}

// ExecuteRawTransport opens media without initialization and runs exchange under
// the session gate. The callback owns buffering and receive deadlines. It must
// not retain media or call Reader methods. Return nil, nil for expected silence.
func (r *Reader) ExecuteRawTransport(ctx context.Context, exchange func(context.Context, Media) (any, error)) (any, error) {
	if exchange == nil {
		return nil, message("MissingExchange")
	}
	if err := r.acquire(ctx); err != nil {
		return nil, err
	}
	defer r.release()
	if !r.media.IsOpen() {
		if err := r.openMedia(ctx); err != nil {
			r.invalidateTransport()
			return nil, err
		}
	}
	result, err := exchange(ctx, r.media)
	if err != nil {
		r.invalidateTransport()
	}
	return result, err
}

// Exchange generates and exchanges protocol requests under the session gate.
// The factory must not call reader methods. The result contains the last reply.
func (r *Reader) Exchange(ctx context.Context, create func(*dlms.GXDLMSClient) ([][]byte, error)) (*dlms.GXReplyData, error) {
	if err := r.acquire(ctx); err != nil {
		return nil, err
	}
	defer r.release()
	if err := r.requireConnected(); err != nil {
		return nil, err
	}
	if create == nil {
		return nil, message("EmptyPacket")
	}
	packets, err := create(&r.client.GXDLMSClient)
	if err != nil {
		return nil, err
	}
	return r.exchange(ctx, packets)
}

// ReadDLMSPacket exchanges one packet without requiring an associated session.
// Media must already be open. reply belongs to the caller. Response timeouts are
// never resent; only an explicit rejected result may trigger bounded retries.
func (r *Reader) ReadDLMSPacket(ctx context.Context, data []byte, reply *dlms.GXReplyData) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	return r.readPacket(ctx, data, reply)
}

// ReadDataBlock exchanges a packet and all continuation blocks. Media must be open.
func (r *Reader) ReadDataBlock(ctx context.Context, data []byte, reply *dlms.GXReplyData) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	return r.readDataBlock(ctx, data, reply)
}

// ReadDataBlocks exchanges a sequence, returning the final reply in reply.
func (r *Reader) ReadDataBlocks(ctx context.Context, data [][]byte, reply *dlms.GXReplyData) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if reply == nil {
		return message("NilReply")
	}
	for _, packet := range data {
		reply.Clear()
		if err := r.readDataBlock(ctx, packet, reply); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reader) exchange(ctx context.Context, packets [][]byte) (*dlms.GXReplyData, error) {
	reply := dlms.NewGXReplyData()
	for _, packet := range packets {
		reply.Clear()
		if err := r.readDataBlock(ctx, packet, reply); err != nil {
			return nil, err
		}
	}
	return reply, nil
}

func (r *Reader) readDataBlock(ctx context.Context, data []byte, reply *dlms.GXReplyData) error {
	if reply == nil {
		return message("NilReply")
	}
	scope := r.media.BeginSynchronous()
	defer func() { _ = scope.Close() }()
	if err := r.readPacket(ctx, data, reply); err != nil {
		return err
	}
	for reply.IsMoreData() {
		var err error
		data = nil
		if !reply.IsStreaming() {
			data, err = r.client.ReceiverReady(reply)
			if err != nil {
				return err
			}
		}
		if err = r.readPacket(ctx, data, reply); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reader) readPacket(ctx context.Context, data []byte, reply *dlms.GXReplyData) (result error) {
	if reply == nil {
		return message("NilReply")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(data) == 0 && !reply.IsStreaming() {
		return message("EmptyPacket")
	}
	if !r.media.IsOpen() {
		return diagnostic(ErrNotConnected, "NotConnected")
	}
	scope := r.media.BeginSynchronous()
	defer func() { _ = scope.Close() }()
	defer func() {
		var protocol *ProtocolError
		if result != nil && (!errors.As(result, &protocol) || protocol.Code == enums.ErrorCodeDisconnectMode) {
			r.invalidateTransport()
		}
	}()
	for attempt := 0; attempt < r.options.RetryCount; attempt++ {
		reply.Error = 0
		err := r.packetAttempt(ctx, data, reply)
		var pe *ProtocolError
		if !errors.As(err, &pe) || pe.Code != enums.ErrorCodeRejected || attempt+1 == r.options.RetryCount {
			return err
		}
		reply.Clear()
		if err = waitContext(ctx, 100*time.Millisecond); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reader) packetAttempt(ctx context.Context, data []byte, reply *dlms.GXReplyData) error {
	if len(data) > 0 {
		if delay := r.options.FrameDelay - time.Since(r.lastSend); delay > 0 {
			if err := waitContext(ctx, delay); err != nil {
				return err
			}
		}
	}
	packetCtx, cancel := context.WithTimeout(ctx, r.options.WaitTime)
	defer cancel()
	if len(data) > 0 && !reply.IsStreaming() {
		r.packetTrace(true, data)
		r.lastSend = time.Now()
		if err := r.media.SendContext(packetCtx, data, ""); err != nil {
			return err
		}
	}
	buffer := types.NewGXByteBuffer()
	notify := dlms.NewGXReplyData()
	for {
		if err := packetCtx.Err(); err != nil {
			return err
		}
		p := gxcommon.NewReceiveParameters[[]byte]()
		p.AllData = false
		p.Count = max(1, r.client.FrameSize(buffer))
		if r.client.InterfaceType() == enums.InterfaceTypeHDLC || r.client.InterfaceType() == enums.InterfaceTypeHdlcWithModeE {
			p.EOP = byte(0x7e)
			// An embedded 0x7e (including either FCS byte) can split a frame.
			// Only the first receive needs to skip the opening flag.
			if buffer.Available() == 0 {
				p.Count = 5
			} else {
				p.Count = 1
			}
		}
		deadline, _ := packetCtx.Deadline()
		p.WaitTime = max(1, int(time.Until(deadline).Milliseconds()))
		received, err := r.media.ReceiveContext(packetCtx, p)
		if err != nil {
			return err
		}
		if p.Reply != nil {
			fragment, ok := p.Reply.([]byte)
			if !ok {
				return message("UnexpectedReply")
			}
			r.packetTrace(false, fragment)
			if buffer.Size()+len(fragment) > 16*1024*1024 {
				return message("FrameSizeExceeded")
			}
			if err = buffer.Set(fragment); err != nil {
				return err
			}
			hadResponseData := reply.Data.Size() != 0 || reply.IsMoreData()
			complete, parseErr := r.client.GetData(buffer, reply, notify)
			if parseErr != nil {
				return parseErr
			}
			if notify.IsComplete() && !notify.IsMoreData() {
				if notify.Command() == enums.CommandDataNotification && notify.InvokeId()&0x40000000 != 0 {
					frames, err := r.client.DataNotificationConfirm(notify)
					if err != nil {
						return err
					}
					for _, frame := range frames {
						r.packetTrace(true, frame)
						r.lastSend = time.Now()
						if err := r.media.SendContext(packetCtx, frame, ""); err != nil {
							return err
						}
					}
				}
				if r.options.OnNotification != nil {
					observe(func() { r.options.OnNotification(notify.Value) })
				}
				notify.Clear()
				buffer.Trim()
				// The Go parser moves notification data into notify but retains the main
				// reply's value read position. A later ordinary response must start fresh.
				// Preserve any accumulated blocks or a response already completed in
				// this call; only discard state from a notification promoted through
				// an otherwise empty main reply by the dependency parser.
				if !complete && !hadResponseData {
					reply.Clear()
				}
			}
			if complete {
				if reply.Error != 0 {
					return &ProtocolError{Code: enums.ErrorCode(reply.Error)}
				}
				return nil
			}
		}
		if !received {
			return context.DeadlineExceeded
		}
	}
}

func (r *Reader) packetTrace(sent bool, data []byte) {
	if r.options.OnPacket != nil {
		event := PacketTrace{Time: time.Now(), Sent: sent, Data: append([]byte(nil), data...)}
		observe(func() { r.options.OnPacket(event) })
	}
}

// observe isolates host-observer panics from the session and its cleanup. Observer
// failures cannot replace protocol results; cancellation uses the operation context.
func observe(callback func()) {
	defer func() { _ = recover() }()
	callback()
}

func waitContext(ctx context.Context, delay time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
}
