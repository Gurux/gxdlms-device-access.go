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
	dlms "github.com/Gurux/gxdlms-go"
	"github.com/Gurux/gxdlms-go/enums"
	"github.com/Gurux/gxdlms-go/types"
	"io"
)

// A compact array stores its element descriptor once, regardless of length.
type compactField struct {
	kind     enums.DataType
	count    int
	children []compactField
}

func parseCompactField(b *types.GXByteBuffer, depth int) (compactField, error) {
	var f compactField
	if depth > 64 {
		return f, message("InvalidCompactData")
	}
	tag, err := b.Uint8()
	if err != nil {
		return f, io.ErrUnexpectedEOF
	}
	f.kind = enums.DataType(tag)
	switch f.kind {
	case enums.DataTypeStructure:
		n, err := types.GetObjectCount(b)
		if err != nil || n < 0 || n > b.Available() {
			return f, message("InvalidCompactData")
		}
		f.count = n
	case enums.DataTypeArray:
		n, err := b.Uint16()
		if err != nil {
			return f, io.ErrUnexpectedEOF
		}
		f.count = int(n)
		child, err := parseCompactField(b, depth+1)
		f.children = []compactField{child}
		return f, err
	case enums.DataTypeNone, enums.DataTypeBoolean, enums.DataTypeBitString, enums.DataTypeBcd,
		enums.DataTypeInt8, enums.DataTypeInt16, enums.DataTypeInt32, enums.DataTypeInt64,
		enums.DataTypeUint8, enums.DataTypeUint16, enums.DataTypeUint32, enums.DataTypeUint64,
		enums.DataTypeFloat32, enums.DataTypeFloat64, enums.DataTypeEnum, enums.DataTypeString,
		enums.DataTypeStringUTF8, enums.DataTypeOctetString, enums.DataTypeDate, enums.DataTypeTime, enums.DataTypeDateTime:
		return f, nil
	default:
		return f, message("InvalidCompactData")
	}
	for range f.count {
		child, err := parseCompactField(b, depth+1)
		if err != nil {
			return f, err
		}
		f.children = append(f.children, child)
	}
	return f, nil
}

func (f compactField) read(b *types.GXByteBuffer, budget *int) (any, error) {
	if *budget <= 0 {
		return nil, message("InvalidCompactData")
	}
	*budget--
	switch f.kind {
	case enums.DataTypeNone:
		return nil, nil
	case enums.DataTypeStructure, enums.DataTypeArray:
		if f.count > *budget {
			return nil, message("InvalidCompactData")
		}
		values := make([]any, f.count)
		for i := range values {
			k := i
			if f.kind == enums.DataTypeArray {
				k = 0
			}
			v, err := f.children[k].read(b, budget)
			if err != nil {
				return nil, err
			}
			values[i] = v
		}
		if f.kind == enums.DataTypeArray {
			return types.GXArray(values), nil
		}
		return types.GXStructure(values), nil
	case enums.DataTypeString, enums.DataTypeStringUTF8, enums.DataTypeOctetString:
		n, err := types.GetObjectCount(b)
		if err != nil || n < 0 || n > b.Available() {
			return nil, io.ErrUnexpectedEOF
		}
		data := make([]byte, n)
		if err = b.Get(data); err != nil {
			return nil, err
		}
		if f.kind == enums.DataTypeOctetString {
			return data, nil
		}
		return string(data), nil
	}
	before := b.Available()
	value, err := dlms.ChangeType(b, f.kind, false)
	if err != nil {
		return nil, err
	}
	if value == nil || b.Available() >= before {
		return nil, io.ErrUnexpectedEOF
	}
	return value, nil
}

// DecodedValues decodes untagged rows using the meter's template description.
func (t *GXDLMSCompactData) DecodedValues() ([]any, error) {
	if len(t.TemplateDescription) > 65536 {
		return nil, message("InvalidCompactData")
	}
	template := types.NewGXByteBufferWithData(t.TemplateDescription)
	field, err := parseCompactField(template, 0)
	if err != nil {
		return nil, err
	}
	if template.Available() != 0 {
		return nil, message("InvalidCompactData")
	}
	b := types.NewGXByteBufferWithData(t.Buffer)
	budget := 1 << 20
	var rows []any
	for b.Available() > 0 {
		before := b.Available()
		row, err := field.read(b, &budget)
		if err != nil {
			return nil, err
		}
		if before == b.Available() {
			return nil, message("InvalidCompactData")
		}
		rows = append(rows, row)
	}
	return rows, nil
}
