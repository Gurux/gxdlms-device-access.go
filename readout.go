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
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	common "github.com/Gurux/gxcommon-go/v2"
	dlms "github.com/Gurux/gxdlms-go"
	"github.com/Gurux/gxdlms-go/enums"
	"github.com/Gurux/gxdlms-go/objects"
	"github.com/Gurux/gxdlms-go/types"
)

// ReadAll connects, discovers the association, reads available values and closes
// the connection even after failure. A nonempty outputFilePath loads a cached
// association if available and saves the final XML; optional settings include values when Values
// is true. Individual attribute failures are traced and skipped; cancellation,
// connection, discovery, export and cleanup failures are returned.
func (r *Reader) ReadAll(ctx context.Context, outputFilePath string, settings ...*objects.GXXMLWriterSettings) (err error) {
	if len(settings) > 1 {
		return message("InvalidXMLSettings")
	}
	if err = r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), r.options.WaitTime)
		defer cancel()
		err = errors.Join(err, r.close(cleanup))
	}()
	if err = r.connect(ctx, nil, false); err != nil {
		return err
	}
	var discovered bool
	if discovered, err = r.getAssociationView(ctx, outputFilePath, false); err != nil {
		return err
	}
	if discovered {
		if err = r.getScalersAndUnits(ctx); err != nil {
			return err
		}
		if err = r.getProfileGenericColumns(ctx); err != nil {
			return err
		}
	}
	if err = r.getReadOut(ctx); err != nil {
		return err
	}
	if outputFilePath != "" {
		var xmlSettings *objects.GXXMLWriterSettings
		if len(settings) != 0 {
			xmlSettings = settings[0]
		}
		if xmlSettings == nil {
			xmlSettings = &objects.GXXMLWriterSettings{Values: false}
		}
		return saveAssociationView(ctx, r.client.Objects(), outputFilePath, xmlSettings)
	}
	return nil
}

// GetScalersAndUnits reads register and demand-register scaling metadata. It uses
// negotiated access or multiple-reference services and falls back to individual
// reads if bulk reading fails. Individual meter errors are traced and skipped.
func (r *Reader) GetScalersAndUnits(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if err := r.requireConnected(); err != nil {
		return err
	}
	return r.getScalersAndUnits(ctx)
}

func (r *Reader) getScalersAndUnits(ctx context.Context) error {
	list := make([]Attribute, 0)
	for _, target := range *r.client.Objects() {
		index := 0
		switch target.Base().ObjectType() {
		case enums.ObjectTypeRegister, enums.ObjectTypeExtendedRegister:
			index = 3
		case enums.ObjectTypeDemandRegister:
			index = 4
		}
		if index != 0 && r.client.CanRead(target, index) {
			list = append(list, Attribute{Key: target, Value: index})
		}
	}
	if len(list) == 0 {
		return ctx.Err()
	}
	conformance := r.client.NegotiatedConformance()
	if conformance&enums.ConformanceAccess != 0 && (r.client.Ciphering().Security() == enums.SecurityNone || conformance&enums.ConformanceGeneralProtection != 0) {
		access := make([]dlms.GXDLMSAccessItem, len(list))
		for i, item := range list {
			access[i] = *dlms.NewGXDLMSAccessItem(enums.AccessServiceCommandTypeGet, item.Key, uint8(item.Value))
		}
		messages, err := r.client.AccessRequest(nil, access)
		if err == nil {
			var reply *dlms.GXReplyData
			reply, err = r.exchange(ctx, messages)
			if err == nil {
				err = r.applyAccessReadResponse(list, reply.Data)
			}
		}
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !r.connected {
			return err
		}
		r.readoutFailure(err)
	}
	if conformance&enums.ConformanceMultipleReferences != 0 {
		if err := r.readList(ctx, list, nil); err == nil {
			return nil
		} else {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !r.connected {
				return err
			}
			r.readoutFailure(err)
		}
		if err := r.client.SetNegotiatedConformance(conformance &^ enums.ConformanceMultipleReferences); err != nil {
			return err
		}
	}
	for _, item := range list {
		if _, err := r.read(ctx, item.Key, item.Value, nil); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !r.connected {
				return err
			}
			r.readoutFailure(err)
		}
	}
	return ctx.Err()
}

// GetProfileGenericColumns reads capture-column definitions for every profile.
// Meter errors are traced and skipped, and cancellation stops the operation.
func (r *Reader) GetProfileGenericColumns(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if err := r.requireConnected(); err != nil {
		return err
	}
	return r.getProfileGenericColumns(ctx)
}

func (r *Reader) getProfileGenericColumns(ctx context.Context) error {
	for _, target := range *r.client.Objects() {
		if target.Base().ObjectType() != enums.ObjectTypeProfileGeneric || !r.client.CanRead(target, 3) {
			continue
		}
		if _, err := r.read(ctx, target, 3, nil); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !r.connected {
				return err
			}
			r.readoutFailure(err)
		}
	}
	return ctx.Err()
}

// GetReadOut reads readable attributes of non-profile objects. Each failed
// attribute is traced and remaining attributes are processed; cancellation stops
// the readout. Profile buffers require explicit selective reads.
func (r *Reader) GetReadOut(ctx context.Context) error {
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if err := r.requireConnected(); err != nil {
		return err
	}
	return r.getReadOut(ctx)
}

func (r *Reader) getReadOut(ctx context.Context) error {
	for _, target := range *r.client.Objects() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if target.Base().ObjectType() == enums.ObjectTypeProfileGeneric {
			continue
		}
		for _, index := range target.GetAttributeIndexToRead(true) {
			if !r.client.CanRead(target, index) {
				continue
			}
			value, err := r.read(ctx, target, index, nil)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if !r.connected {
					return err
				}
				r.readoutFailure(err)
				continue
			}
			r.showValue(value, index)
		}
	}
	return ctx.Err()
}

// GetProfileGenerics reads available entry counts, the first row, and rows from
// today's local midnight onward when selective access was negotiated. Failed
// selective reads are traced and skipped. Context cancellation is returned.
func (r *Reader) GetProfileGenerics(ctx context.Context, items []*objects.GXDLMSProfileGeneric) error {
	// Keep this outer gate across the complete readout. Selective operations below
	// use the private form to avoid recursively acquiring it.
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if err := r.requireConnected(); err != nil {
		return err
	}
	for _, target := range items {
		if err := validateAttribute(target, 2, false); err != nil {
			return err
		}
		for _, index := range []int{7, 8} {
			if r.client.CanRead(target, index) {
				value, err := r.read(ctx, target, index, nil)
				if err != nil {
					if ctx.Err() != nil {
						return ctx.Err()
					}
					if !r.connected {
						return err
					}
					r.readoutFailure(err)
				} else {
					r.showValue(value, index)
				}
			}
		}
		if target.EntriesInUse == 0 || len(target.CaptureObjects) == 0 {
			continue
		}
		if r.client.NegotiatedConformance()&(enums.ConformanceParameterizedAccess|enums.ConformanceSelectiveAccess) == 0 {
			continue
		}
		now := time.Now()
		start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
		end := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
		requests := []func() ([][]byte, error){func() ([][]byte, error) { return r.client.ReadRowsByEntry(target, 1, 1) }, func() ([][]byte, error) { return r.client.ReadRowsByRange2(target, start, end) }}
		for _, request := range requests {
			rows, err := r.readProfileLocked(ctx, target, request, nil)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if !r.connected {
					return err
				}
				r.readoutFailure(err)
				continue
			}
			r.showValue(rows, 2)
		}
	}
	return ctx.Err()
}

// ShowValue traces a decoded attribute value when informational tracing is
// enabled. Byte slices use uppercase hexadecimal, including nested slices.
func (r *Reader) ShowValue(value any, index int) { r.showValue(value, index) }

func (r *Reader) showValue(value any, index int) {
	if r.options.TraceLevel >= common.TraceLevelInfo && r.options.OnTrace != nil {
		r.readoutTrace(message("AttributeValue", index, formatReadoutValue(value)).Error())
	}
}
func (r *Reader) readoutFailure(err error) {
	if r.options.TraceLevel >= common.TraceLevelError && r.options.OnTrace != nil {
		r.readoutTrace(err.Error())
	}
}

// readoutTrace isolates application observer panics, matching other observers.
func (r *Reader) readoutTrace(line string) { defer func() { _ = recover() }(); r.options.OnTrace(line) }

func formatReadoutValue(value any) string {
	if value == nil {
		return ""
	}
	if bytes, ok := value.([]byte); ok {
		encoded := strings.ToUpper(hex.EncodeToString(bytes))
		parts := make([]string, len(bytes))
		for i := range bytes {
			parts[i] = encoded[2*i : 2*i+2]
		}
		return strings.Join(parts, " ")
	}
	rv := reflect.ValueOf(value)
	if rv.Kind() == reflect.Array || rv.Kind() == reflect.Slice {
		parts := make([]string, rv.Len())
		for i := range parts {
			parts[i] = formatReadoutValue(rv.Index(i).Interface())
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return fmt.Sprint(value)
}

// applyAccessReadResponse decodes values and statuses before mutating objects.
// The dependency's parser ranges over value copies and loses decoded values.
func (r *Reader) applyAccessReadResponse(list []Attribute, data *types.GXByteBuffer) error {
	count, err := types.GetObjectCount(data)
	if err != nil {
		return err
	}
	if count != len(list) {
		return message("ReadResponseCountMismatch")
	}
	values := make([]any, count)
	for i := range values {
		values[i], err = r.client.GetValue(data, r.client.UseUtc2NormalTime())
		if err != nil {
			return err
		}
	}
	count, err = types.GetObjectCount(data)
	if err != nil {
		return err
	}
	if count != len(list) {
		return message("ReadResponseCountMismatch")
	}
	for range list {
		command, err := data.Uint8()
		if err != nil {
			return err
		}
		if command != byte(enums.AccessServiceCommandTypeGet) {
			return message("InvalidAccessResponse")
		}
		status, err := data.Uint8()
		if err != nil {
			return err
		}
		if enums.ErrorCode(status) != enums.ErrorCodeOk {
			return &ProtocolError{Code: enums.ErrorCode(status)}
		}
	}
	for i, item := range list {
		if _, err = r.client.UpdateValue(item.Key, item.Value, values[i], nil); err != nil {
			return err
		}
	}
	return nil
}
