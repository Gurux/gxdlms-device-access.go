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
	"reflect"
	"time"

	gxcommon "github.com/Gurux/gxcommon-go/v2"
	v44 "github.com/Gurux/gxcompression-go"
	dlms "github.com/Gurux/gxdlms-go"
	"github.com/Gurux/gxdlms-go/compression"
	"github.com/Gurux/gxdlms-go/enums"
	"github.com/Gurux/gxdlms-go/objects"
)

// Media is the cancelable buffered transport contract needed by Reader.
// The caller owns the transport and must not share it between active readers.
type Media interface {
	// OpenContext opens the transport or succeeds if already open.
	OpenContext(context.Context) error
	// CloseContext closes the transport and finishes its resource cleanup.
	CloseContext(context.Context) error
	// SendContext sends the supplied bytes without retaining caller-owned memory.
	SendContext(context.Context, []byte, string) error
	// ReceiveContext respects byte counts, terminators, deadlines and cancellation.
	ReceiveContext(context.Context, *gxcommon.ReceiveParameters) (bool, error)
	// BeginSynchronous enables receive buffering until the returned scope is closed.
	BeginSynchronous() *gxcommon.SynchronousScope
	// IsOpen reports whether transport operations are available.
	IsOpen() bool
	// ResetSynchronousBuffer discards unread bytes after an invalidated session.
	ResetSynchronousBuffer()
}

// Reader manages one DLMS session. Public operations serialize with a cancelable
// gate. Do not copy a Reader or invoke its methods from one of its callbacks.
// Client and media access outside a session must be coordinated by the caller.
type Reader struct {
	client            *dlms.GXDLMSSecureClient
	media             Media
	options           ReaderOptions
	connectOptions    ConnectOptions
	gate              chan struct{}
	connected         bool
	disposed          bool
	associationLoaded bool
	lastSend          time.Time
}

// NewReader validates and copies options. Nil options select documented defaults.
// It does not open media or take ownership of the client or transport.
func NewReader(client *dlms.GXDLMSSecureClient, media Media, options *ReaderOptions) (*Reader, error) {
	if client == nil || isNil(media) {
		return nil, message("InvalidReader")
	}
	o := DefaultReaderOptions()
	if options != nil {
		o = *options
	}
	if o.WaitTime <= 0 || o.RetryCount <= 0 || o.FrameDelay < 0 || o.CertificateServiceTimeout <= 0 || o.CertificateServiceMaxResponseBytes <= 0 {
		return nil, message("InvalidOptions")
	}
	if client.Settings().CompressionHandler == nil {
		client.SetOnCompression(handleCompression)
	}
	r := &Reader{client: client, media: media, options: o, connectOptions: DefaultConnectOptions(), gate: make(chan struct{}, 1), associationLoaded: o.AssociationViewLoaded}
	return r, nil
}

func handleCompression(args *compression.GXCompressionArgs) error {
	codec := v44.Decompress
	if args.Operation() == enums.CompressionOperationCompress {
		codec = v44.Compress
	}
	out, err := codec(args.InputData())
	if err != nil {
		return err
	}
	args.SetOutputData(out)
	return nil
}

func isNil(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return rv.IsNil()
	}
	return false
}

// acquire holds the session gate across protocol generation and I/O: the DLMS
// client mutates framing, block indices and cipher counters during both stages.
func (r *Reader) acquire(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case r.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		r.release()
		return err
	}
	if r.disposed {
		r.release()
		return diagnostic(ErrDisposed, "Disposed")
	}
	return nil
}
func (r *Reader) release() { <-r.gate }
func (r *Reader) requireConnected() error {
	if !r.connected || !r.media.IsOpen() {
		return diagnostic(ErrNotConnected, "NotConnected")
	}
	return nil
}

// Client returns the caller-owned protocol client. Do not mutate it concurrently
// with reader operations. Configuration changes require closing the session first.
func (r *Reader) Client() *dlms.GXDLMSSecureClient { return r.client }

// Connect opens media, performs the association handshake and optionally loads
// objects. Nil options reuse the last handshake configuration. Failed setup closes
// media; a later Connect may retry. Cancellation reaches all transport operations.
func (r *Reader) Connect(ctx context.Context, options *ConnectOptions) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	discover := true
	if options != nil {
		discover = options.ReadAssociationView
	}
	return r.connect(ctx, options, discover)
}

// InitializeConnection establishes a session without association-view discovery.
func (r *Reader) InitializeConnection(ctx context.Context, options *ConnectOptions) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	return r.connect(ctx, options, false)
}

// EnsureAssociationView returns discovered objects. force refreshes an already
// loaded view. Merely adding objects to Client does not mark discovery complete.
func (r *Reader) EnsureAssociationView(ctx context.Context, force bool) (*objects.GXDLMSObjectCollection, error) {
	if err := r.acquire(ctx); err != nil {
		return nil, err
	}
	defer r.release()
	if err := r.requireConnected(); err != nil {
		return nil, err
	}
	return r.ensureAssociationView(ctx, force)
}
func (r *Reader) ensureAssociationView(ctx context.Context, force bool) (*objects.GXDLMSObjectCollection, error) {
	if !r.associationLoaded || force {
		packets, err := r.client.ObjectsRequest()
		if err != nil {
			return nil, err
		}
		reply, err := r.exchange(ctx, packets)
		if err != nil {
			return nil, err
		}
		previous := *r.client.Objects()
		values, err := r.client.ParseObjects(reply.Data, true)
		// ParseObjects installs its result as a side effect. Keep the previous
		// view until every discovery step, including SN permissions, succeeds.
		r.client.SetObjects(previous)
		if err != nil {
			return nil, err
		}
		if !r.client.UseLogicalNameReferencing() {
			if association, ok := values.FindBySN(0xfa00).(*objects.GXDLMSAssociationShortName); ok && association.Version > 0 {
				association.ObjectList = values
				packets, err = r.client.Read2(uint16(association.ShortName), association.ObjectType(), 3, nil, 0)
				if err != nil {
					return nil, err
				}
				reply, err = r.exchange(ctx, packets)
				if err != nil {
					return nil, err
				}
				if err = applyShortNameRights(&values, reply.Value); err != nil {
					return nil, err
				}
			}
		}
		r.client.SetObjects(values)
		r.associationLoaded = true
	}
	return r.client.Objects(), nil
}

// Close releases the association and closes media. It can be called repeatedly;
// the caller may reconnect afterward. Cleanup closes media even if release fails.
func (r *Reader) Close(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		if errors.Is(err, ErrDisposed) {
			return nil
		}
		return err
	}
	defer r.release()
	return r.close(ctx)
}
func (r *Reader) close(ctx context.Context) error {
	var result error
	if r.connected {
		result = r.disconnect(ctx)
	}
	r.connected = false
	// Cleanup has its own finite deadline so canceled operations cannot leave
	// the transport alive, and never borrows an already canceled caller context.
	cleanup, cancel := context.WithTimeout(context.Background(), r.options.WaitTime)
	defer cancel()
	result = errors.Join(result, r.media.CloseContext(cleanup))
	r.media.ResetSynchronousBuffer()
	return result
}

// Dispose permanently closes the reader. It does not dispose caller-owned media.
// A canceled context can interrupt waiting for another operation; retry Dispose
// in that case to guarantee cleanup.
func (r *Reader) Dispose(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		if errors.Is(err, ErrDisposed) {
			return nil
		}
		return err
	}
	defer r.release()
	err := r.close(ctx)
	r.disposed = true
	return err
}

// GXDLMSReader is the C#-style name for Reader.
type GXDLMSReader = Reader

// NewGXDLMSReader constructs a Reader using the C#-style entry point.
func NewGXDLMSReader(client *dlms.GXDLMSSecureClient, media Media, options *ReaderOptions) (*Reader, error) {
	return NewReader(client, media, options)
}
