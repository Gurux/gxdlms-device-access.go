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
	"github.com/Gurux/gxdlms-go/enums"
	"github.com/Gurux/gxdlms-go/objects"
	"github.com/Gurux/gxdlms-go/types"
)

// applyShortNameRights validates every received rights entry before changing
// any local policy. It accepts the decoder's distinct array/structure types and
// updates the discovered objects directly, avoiding the legacy setter's []any
// assertions against nested GXArray/GXStructure values.
func applyShortNameRights(collection *objects.GXDLMSObjectCollection, value any) error {
	rows, ok := associationElements(value)
	if !ok {
		return message("InvalidAssociationRights")
	}
	type update struct {
		target      objects.IGXDLMSBase
		index, mode int
		method      bool
	}
	var updates []update
	for _, value := range rows {
		row, ok := associationElements(value)
		if !ok || len(row) != 3 {
			return message("InvalidAssociationRights")
		}
		sn, ok := associationInteger(row[0])
		if !ok {
			return message("InvalidAssociationRights")
		}
		target := collection.FindBySN(uint16(sn))
		for part := 1; part <= 2; part++ {
			entries, ok := associationElements(row[part])
			if !ok {
				return message("InvalidAssociationRights")
			}
			for _, value := range entries {
				entry, ok := associationElements(value)
				if !ok || len(entry) < 2 {
					return message("InvalidAssociationRights")
				}
				index, ok := associationInteger(entry[0])
				if !ok {
					return message("InvalidAssociationRights")
				}
				mode, ok := associationInteger(entry[1])
				if !ok {
					return message("InvalidAssociationRights")
				}
				if target == nil || index < 1 {
					continue
				}
				count := target.GetAttributeCount()
				if part == 2 {
					count = target.GetMethodCount()
				}
				if index > count || mode < 0 || mode > 255 {
					return message("InvalidAssociationRights")
				}
				updates = append(updates, update{target: target, index: index, mode: mode, method: part == 2})
			}
		}
	}
	for _, u := range updates {
		if u.method {
			if err := u.target.Base().SetMethodAccess(u.index, enums.MethodAccessMode(u.mode)); err != nil {
				return err
			}
		} else {
			u.target.Base().SetAccess(u.index, enums.AccessMode(u.mode))
		}
	}
	return nil
}

func associationElements(value any) ([]any, bool) {
	switch value := value.(type) {
	case types.GXArray:
		return []any(value), true
	case types.GXStructure:
		return []any(value), true
	case []any:
		return value, true
	}
	return nil, false
}
func associationInteger(value any) (int, bool) {
	switch v := value.(type) {
	case types.GXEnum:
		return int(v.Value), true
	case int8:
		return int(v), true
	case uint8:
		return int(v), true
	case int16:
		return int(v), true
	case uint16:
		return int(v), true
	case int32:
		return int(v), true
	case uint32:
		return int(v), true
	case int:
		return v, true
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}
