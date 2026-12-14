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
	"fmt"

	dlms "github.com/Gurux/gxdlms-go"
	"github.com/Gurux/gxdlms-go/enums"
	"github.com/Gurux/gxdlms-go/objects"
	"github.com/Gurux/gxdlms-go/types"
)

// GXDLMSCompactData stores the class 62 capture definitions and raw data.
// The client uses GXDLMSData for access metadata only. Requests explicitly
// specify class 62 because gxdlms-go v1.0.19 has no class 62 object factory.
type GXDLMSCompactData struct {
	objects.GXDLMSObject
	CaptureObjects              []types.GXKeyValuePair[objects.IGXDLMSBase, *objects.GXDLMSCaptureObject]
	TemplateDescription, Buffer []byte
}

// NewGXDLMSCompactData creates a compact data target.
func NewGXDLMSCompactData(ln string, sn int16) (*GXDLMSCompactData, error) {
	target := &GXDLMSCompactData{}
	if err := target.SetLogicalName(ln); err != nil {
		return nil, err
	}
	target.ShortName = sn
	target.Version = 1
	return target, nil
}

// Keep the metadata adapter private so generic reads cannot address class 1.
type compactAccess struct {
	objects.GXDLMSData
	target *GXDLMSCompactData
}

func (a *compactAccess) Base() *objects.GXDLMSObject    { return &a.target.GXDLMSObject }
func (*compactAccess) GetAttributeCount() int           { return 6 }
func (*compactAccess) GetMethodCount() int              { return 2 }
func (*GXDLMSCompactData) ObjectType() enums.ObjectType { return enums.ObjectTypeCompactData }

func (r *Reader) compactName(t *GXDLMSCompactData) any {
	if r.client.UseLogicalNameReferencing() {
		return t.LogicalName()
	}
	return uint16(t.ShortName)
}

func (r *Reader) compactCaptures(t *GXDLMSCompactData, value any) error {
	array, ok := value.(types.GXArray)
	if !ok {
		return message("CompactColumnMismatch")
	}
	cols := make([]types.GXKeyValuePair[objects.IGXDLMSBase, *objects.GXDLMSCaptureObject], len(array))
	for i, raw := range array {
		row, ok := raw.(types.GXStructure)
		if !ok || (len(row) != 4 && len(row) != 5) {
			return message("CompactColumnMismatch")
		}
		class, cok := row[0].(uint16)
		ln, lok := row[1].([]byte)
		attr, aok := row[2].(int8)
		index, iok := row[3].(uint16)
		if !cok || !lok || len(ln) != 6 || !aok || !iok {
			return message("CompactColumnMismatch")
		}
		id := enums.ObjectType(class)
		obj, err := r.client.Objects().FindByLNBytes(id, ln)
		if err != nil {
			return err
		}
		if obj == nil {
			name := fmt.Sprintf("%d.%d.%d.%d.%d.%d", ln[0], ln[1], ln[2], ln[3], ln[4], ln[5])
			obj, err = objects.CreateObject(id, name, 0)
			if err != nil {
				return err
			}
			if obj == nil {
				return message("CompactColumnMismatch")
			}
		}
		cols[i].Key = obj
		cols[i].Value = objects.NewGXDLMSCaptureObject(int(attr), index)
	}
	t.CaptureObjects = cols
	return nil
}

// ReadCompactData reads capture definitions, the compact template and the buffer,
// then returns decoded rows. Structure rows contain types.GXStructure values;
// nested arrays retain types.GXArray values. Octet-string columns use their
// configured UI data types when known. The optional boolean overrides local
// access checks; every required attribute is checked before transmission.
// Context cancellation and meter or malformed-data errors are returned.
func (r *Reader) ReadCompactData(ctx context.Context, target *GXDLMSCompactData, check ...bool) ([]any, error) {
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
	if target == nil {
		return nil, message("TargetRequired")
	}
	for _, index := range []int{3, 5, 2} {
		if err = r.ensureAccess(&compactAccess{target: target}, index, override, 0); err != nil {
			return nil, err
		}
	}
	for _, index := range []int{3, 5, 2} {
		packets, err := r.client.Read2(r.compactName(target), enums.ObjectTypeCompactData, index, nil, int(target.GetAccess3(index)))
		if err != nil {
			return nil, err
		}
		reply, err := r.exchange(ctx, packets)
		if err != nil {
			return nil, err
		}
		if index == 3 {
			if err = r.compactCaptures(target, reply.Value); err != nil {
				return nil, err
			}
			continue
		}
		data, ok := reply.Value.([]byte)
		if !ok {
			return nil, message("CompactColumnMismatch")
		}
		if index == 5 {
			target.TemplateDescription = data
		} else {
			target.Buffer = data
		}
	}
	rows, err := target.DecodedValues()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, value := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		row, ok := value.(types.GXStructure)
		if !ok {
			continue
		}
		if len(target.CaptureObjects) != 0 && len(row) != len(target.CaptureObjects) {
			return nil, message("CompactColumnMismatch")
		}
		for index, column := range target.CaptureObjects {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if column.Key == nil || column.Value == nil {
				return nil, message("CompactColumnMismatch")
			}
			bytes, ok := row[index].([]byte)
			dt := column.Key.GetUIDataType(column.Value.AttributeIndex)
			if ok && dt != enums.DataTypeNone {
				row[index], err = dlms.ChangeTypeFromByteArray(bytes, dt, r.client.UseUtc2NormalTime())
				if err != nil {
					return nil, err
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return rows, nil
}

// GetCompactData reads and decodes a compact-data object, tracing decoded rows
// when informational tracing is enabled. It provides the C# readout helper name.
func (r *Reader) GetCompactData(ctx context.Context, target *GXDLMSCompactData, check ...bool) ([]any, error) {
	rows, err := r.ReadCompactData(ctx, target, check...)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		r.showValue(row, 2)
	}
	return rows, nil
}

// CaptureCompactData asks the meter to capture a new compact row. ReadCompactData
// retrieves the resulting buffer. The optional boolean overrides local method rights.
func (r *Reader) CaptureCompactData(ctx context.Context, target *GXDLMSCompactData, check ...bool) error {
	return r.compactMethod(ctx, target, 2, check)
}

// ResetCompactData asks the meter to reset the compact buffer and clears the local
// buffer only after acceptance. The optional boolean overrides local method rights.
func (r *Reader) ResetCompactData(ctx context.Context, target *GXDLMSCompactData, check ...bool) error {
	return r.compactMethod(ctx, target, 1, check)
}

func (r *Reader) compactMethod(ctx context.Context, target *GXDLMSCompactData, index int, check []bool) error {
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
	if target == nil {
		return message("TargetRequired")
	}
	if err = r.ensureAccess(&compactAccess{target: target}, index, override, 2); err != nil {
		return err
	}
	packets, err := r.client.Method2(r.compactName(target), enums.ObjectTypeCompactData, index, int8(0), enums.DataTypeInt8, 0)
	if err != nil {
		return err
	}
	if _, err = r.exchange(ctx, packets); err != nil {
		return err
	}
	if index == 1 {
		target.Buffer = nil
	}
	return nil
}
