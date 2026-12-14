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
	"reflect"
	"time"

	dlms "github.com/Gurux/gxdlms-go"
	"github.com/Gurux/gxdlms-go/enums"
	"github.com/Gurux/gxdlms-go/objects"
	"github.com/Gurux/gxdlms-go/types"
)

// Attribute identifies a COSEM object and one-based attribute index.
// It is an alias of the DLMS client's native list entry.
type Attribute = types.GXKeyValuePair[objects.IGXDLMSBase, int]

func validateAttribute(target objects.IGXDLMSBase, index int, method bool) error {
	if target == nil || (reflect.ValueOf(target).Kind() == reflect.Pointer && reflect.ValueOf(target).IsNil()) {
		return message("TargetRequired")
	}
	count := target.GetAttributeCount()
	if method {
		count = target.GetMethodCount()
	}
	if index < 1 || index > count || index > 255 {
		return message("InvalidAttributeIndex", index)
	}
	return nil
}

// rightsOverride accepts at most one override; nil selects the reader policy.
func rightsOverride(check []bool) (*bool, error) {
	if len(check) > 1 {
		return nil, message("InvalidAccessOverride")
	}
	if len(check) == 0 {
		return nil, nil
	}
	return &check[0], nil
}

func (r *Reader) ensureAccess(target objects.IGXDLMSBase, index int, check *bool, operation int) error {
	if err := validateAttribute(target, index, operation == 2); err != nil {
		return err
	}
	enabled := r.options.CheckAccessRights
	if check != nil {
		enabled = *check
	}
	if !enabled {
		return nil
	}
	var allowed bool
	key := "ReadAccessDenied"
	switch operation {
	case 0:
		allowed = r.client.CanRead(target, index)
	case 1:
		allowed = r.client.CanWrite(target, index)
		key = "WriteAccessDenied"
	case 2:
		allowed = r.client.CanInvoke(target, index)
		key = "MethodAccessDenied"
	}
	if !allowed {
		return diagnostic(ErrAccessDenied, key, target.Base().LogicalName(), index)
	}
	return nil
}

// Read reads an attribute, updates its cached value and discovers its wire type.
// The optional boolean overrides local access checks. Context cancellation applies
// to acquiring the session and exchanging messages; meter errors propagate.
func (r *Reader) Read(ctx context.Context, target objects.IGXDLMSBase, index int, check ...bool) (any, error) {
	override, err := rightsOverride(check)
	if err != nil {
		return nil, err
	}
	if err = r.acquire(ctx); err != nil {
		return nil, err
	}
	defer r.release()
	if err = r.requireConnected(); err != nil {
		return nil, err
	}
	return r.read(ctx, target, index, override)
}

// read requires the caller to hold the session gate and have a connection.
func (r *Reader) read(ctx context.Context, target objects.IGXDLMSBase, index int, check *bool) (any, error) {
	if err := r.ensureAccess(target, index, check, 0); err != nil {
		return nil, err
	}
	messages, err := r.client.Read(target, index)
	if err != nil {
		return nil, err
	}
	reply, err := r.exchange(ctx, messages)
	if err != nil {
		return nil, err
	}
	dt, err := target.GetDataType(index)
	if err != nil {
		return nil, err
	}
	if dt == enums.DataTypeNone {
		target.Base().SetDataType(index, reply.DataType)
	}
	return r.client.UpdateValue(target, index, reply.Value, nil)
}

// Write writes a candidate wire value and updates the cached attribute only after
// meter acceptance. Values use the DLMS client's wire representation; register
// scaling and UI conversions are applied when the accepted value is cached.
// The optional boolean controls local access checks. Boolean values are values.
func (r *Reader) Write(ctx context.Context, target objects.IGXDLMSBase, index int, value any, check ...bool) error {
	override, err := rightsOverride(check)
	if err != nil {
		return err
	}
	if err = r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if err = r.requireConnected(); err != nil {
		return err
	}
	return r.write(ctx, target, index, value, override)
}

func (r *Reader) write(ctx context.Context, target objects.IGXDLMSBase, index int, value any, check *bool) error {
	if err := r.ensureAccess(target, index, check, 1); err != nil {
		return err
	}
	dt, err := target.GetDataType(index)
	if err != nil {
		return err
	}
	if dt == enums.DataTypeNone && value != nil {
		dt, err = (&dlms.GXDLMSConverter{}).GetDLMSDataType(value)
		if err != nil {
			return err
		}
	}
	var name any = target.Base().LogicalName()
	if !r.client.UseLogicalNameReferencing() {
		name = uint16(target.Base().ShortName)
	}
	messages, err := r.client.Write2(name, value, dt, target.Base().ObjectType(), index, int(target.Base().GetAccess3(index)))
	if err != nil {
		return err
	}
	if _, err = r.exchange(ctx, messages); err != nil {
		return err
	}
	_, err = r.client.UpdateValue(target, index, value, nil)
	return err
}

// WriteCurrent writes the attribute value currently cached in the object using
// its COSEM encoder. The optional boolean overrides local access checks.
func (r *Reader) WriteCurrent(ctx context.Context, target objects.IGXDLMSBase, index int, check ...bool) error {
	override, err := rightsOverride(check)
	if err != nil {
		return err
	}
	if err = r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if err = r.requireConnected(); err != nil {
		return err
	}
	return r.writeCurrent(ctx, target, index, override)
}

func (r *Reader) writeCurrent(ctx context.Context, target objects.IGXDLMSBase, index int, check *bool) error {
	if err := r.ensureAccess(target, index, check, 1); err != nil {
		return err
	}
	messages, err := r.client.Write(target, index)
	if err != nil {
		return err
	}
	_, err = r.exchange(ctx, messages)
	return err
}

// Method invokes a COSEM method and returns its decoded result. The optional
// boolean overrides local rights checks; the meter always enforces its own rights.
func (r *Reader) Method(ctx context.Context, target objects.IGXDLMSBase, index int, value any, dt enums.DataType, check ...bool) (any, error) {
	override, err := rightsOverride(check)
	if err != nil {
		return nil, err
	}
	if err = r.acquire(ctx); err != nil {
		return nil, err
	}
	defer r.release()
	if err = r.requireConnected(); err != nil {
		return nil, err
	}
	return r.method(ctx, target, index, value, dt, override)
}

func (r *Reader) method(ctx context.Context, target objects.IGXDLMSBase, index int, value any, dt enums.DataType, check *bool) (any, error) {
	if err := r.ensureAccess(target, index, check, 2); err != nil {
		return nil, err
	}
	messages, err := r.client.Method(target, index, value, dt)
	if err != nil {
		return nil, err
	}
	reply, err := r.exchange(ctx, messages)
	if err != nil {
		return nil, err
	}
	return reply.Value, nil
}

// ReadList reads attributes in order and updates their cached values. Every entry
// is validated before transmission. If multiple references were not negotiated,
// individual requests are sent while retaining the session gate.
func (r *Reader) ReadList(ctx context.Context, list []Attribute, check ...bool) error {
	override, err := rightsOverride(check)
	if err != nil {
		return err
	}
	if err = r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if err = r.requireConnected(); err != nil {
		return err
	}
	return r.readList(ctx, list, override)
}

func (r *Reader) readList(ctx context.Context, list []Attribute, check *bool) error {
	for _, item := range list {
		if err := r.ensureAccess(item.Key, item.Value, check, 0); err != nil {
			return err
		}
	}
	if len(list) == 0 {
		return nil
	}
	if r.client.NegotiatedConformance()&enums.ConformanceMultipleReferences == 0 {
		for _, item := range list {
			if _, err := r.read(ctx, item.Key, item.Value, check); err != nil {
				return err
			}
		}
		return nil
	}
	messages, err := r.client.ReadList(list)
	if err != nil {
		return err
	}
	values := make([]any, 0, len(list))
	for _, data := range messages {
		reply, err := r.exchange(ctx, [][]byte{data})
		if err != nil {
			return err
		}
		switch value := reply.Value.(type) {
		case []any:
			values = append(values, value...)
		case types.GXArray:
			values = append(values, value...)
		default:
			return message("ReadResponseCountMismatch")
		}
	}
	if len(values) != len(list) {
		return message("ReadResponseCountMismatch")
	}
	return r.client.UpdateValues(list, values)
}

// WriteList writes the cached values of all listed attributes. Every entry is
// validated before transmission. Individual fallback writes can partly succeed.
func (r *Reader) WriteList(ctx context.Context, list []Attribute, check ...bool) error {
	override, err := rightsOverride(check)
	if err != nil {
		return err
	}
	if err = r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if err = r.requireConnected(); err != nil {
		return err
	}
	for _, item := range list {
		if err = r.ensureAccess(item.Key, item.Value, override, 1); err != nil {
			return err
		}
	}
	if len(list) == 0 {
		return nil
	}
	if r.client.NegotiatedConformance()&enums.ConformanceMultipleReferences == 0 {
		for _, item := range list {
			if err = r.writeCurrent(ctx, item.Key, item.Value, override); err != nil {
				return err
			}
		}
		return nil
	}
	messages, err := r.client.WriteList(list)
	if err != nil {
		return err
	}
	_, err = r.exchange(ctx, messages)
	return err
}

// ReadRowsByEntry reads profile rows using a one-based entry index and row count.
// A failed request restores the previous profile buffer. The optional boolean
// overrides local access checks for buffer attribute 2.
func (r *Reader) ReadRowsByEntry(ctx context.Context, target *objects.GXDLMSProfileGeneric, index, count uint32, check ...bool) ([][]any, error) {
	return r.readProfile(ctx, target, func() ([][]byte, error) { return r.client.ReadRowsByEntry(target, index, count) }, check)
}

// ReadRowsByRange reads profile rows in the supplied inclusive time range.
// An end before start is rejected. Failed reads preserve the previous buffer.
func (r *Reader) ReadRowsByRange(ctx context.Context, target *objects.GXDLMSProfileGeneric, start, end time.Time, check ...bool) ([][]any, error) {
	if end.Before(start) {
		return nil, message("InvalidDateRange")
	}
	return r.readProfile(ctx, target, func() ([][]byte, error) { return r.client.ReadRowsByRange2(target, start, end) }, check)
}

// readProfile owns the gate because request encoders may clear the profile buffer.
func (r *Reader) readProfile(ctx context.Context, target *objects.GXDLMSProfileGeneric, request func() ([][]byte, error), check []bool) (rows [][]any, err error) {
	override, err := rightsOverride(check)
	if err != nil {
		return nil, err
	}
	if err = r.acquire(ctx); err != nil {
		return nil, err
	}
	defer r.release()
	if err = r.requireConnected(); err != nil {
		return nil, err
	}
	return r.readProfileLocked(ctx, target, request, override)
}

// readProfileLocked preserves the buffer while the caller owns the session gate.
func (r *Reader) readProfileLocked(ctx context.Context, target *objects.GXDLMSProfileGeneric, request func() ([][]byte, error), check *bool) (rows [][]any, err error) {
	if err = r.ensureAccess(target, 2, check, 0); err != nil {
		return nil, err
	}
	saved := target.Buffer
	target.Buffer = nil
	defer func() {
		if err != nil {
			target.Buffer = saved
		}
	}()
	messages, err := request()
	if err != nil {
		return nil, err
	}
	reply, err := r.exchange(ctx, messages)
	if err != nil {
		return nil, err
	}
	if _, err = r.client.UpdateValue(target, 2, reply.Value, nil); err != nil {
		return nil, err
	}
	return target.Buffer, nil
}
