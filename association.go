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
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/Gurux/gxdlms-go/objects"
)

// GetAssociationView loads a caller-selected XML cache or discovers objects from
// the meter. It returns true only when discovery occurred. An unreadable cache is
// replaced after successful discovery. force bypasses both memory and disk caches.
// The caller must already have connected the reader.
func (r *Reader) GetAssociationView(ctx context.Context, cache string, force bool) (bool, error) {
	if err := r.acquire(ctx); err != nil {
		return false, err
	}
	defer r.release()
	if err := r.requireConnected(); err != nil {
		return false, err
	}
	return r.getAssociationView(ctx, cache, force)
}

func (r *Reader) getAssociationView(ctx context.Context, cache string, force bool) (bool, error) {
	if r.associationLoaded && !force {
		return false, nil
	}
	if !force && cache != "" {
		var collection objects.GXDLMSObjectCollection
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if err := collection.LoadFromFile(cache); err == nil {
			r.client.SetObjects(collection)
			r.associationLoaded = true
			return false, nil
		}
	}
	collection, err := r.ensureAssociationView(ctx, true)
	if err != nil {
		return false, err
	}
	if cache != "" {
		err = saveAssociationView(ctx, collection, cache, &objects.GXXMLWriterSettings{Values: false})
	}
	return true, err
}

// saveAssociationView works around the dependency's 199-object save limit by
// serializing one object at a time. Including the logical-name association in
// each temporary collection preserves the collection-wide access-rights version.
// The destination is replaced only after successful, complete serialization.
func saveAssociationView(ctx context.Context, collection *objects.GXDLMSObjectCollection, filename string, settings *objects.GXXMLWriterSettings) (result error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	output, err := os.CreateTemp(filepath.Dir(filename), ".deviceaccess-*.xml")
	if err != nil {
		return err
	}
	temporary := output.Name()
	defer func() { _ = output.Close(); _ = os.Remove(temporary) }()
	var association *objects.GXDLMSAssociationLogicalName
	for _, target := range *collection {
		if item, ok := target.(*objects.GXDLMSAssociationLogicalName); ok {
			association = item
			break
		}
	}
	encoder := xml.NewEncoder(output)
	if settings == nil || (!settings.OmitXmlDeclaration && !settings.IgnoreDescription) {
		if err = encoder.EncodeToken(xml.ProcInst{Target: "xml", Inst: []byte(`version="1.0" encoding="UTF-8"`)}); err != nil {
			return err
		}
	}
	root := xml.StartElement{Name: xml.Name{Local: "Objects"}}
	if err = encoder.EncodeToken(root); err != nil {
		return err
	}
	for _, target := range *collection {
		if err = ctx.Err(); err != nil {
			return err
		}
		batch := objects.GXDLMSObjectCollection{target}
		skip := false
		if association != nil && target != association {
			batch = objects.GXDLMSObjectCollection{association, target}
			skip = true
		}
		var buffer bytes.Buffer
		if err = batch.SaveToStream(bufio.NewWriter(&buffer), settings); err != nil {
			return err
		}
		decoder := xml.NewDecoder(&buffer)
		depth := 0
		child := 0
		for {
			token, decodeErr := decoder.Token()
			if errors.Is(decodeErr, io.EOF) {
				break
			}
			if decodeErr != nil {
				return decodeErr
			}
			switch token.(type) {
			case xml.StartElement:
				depth++
				if depth == 2 {
					child++
				}
			case xml.EndElement:
			}
			if depth >= 2 && (!skip || child > 1) {
				if err = encoder.EncodeToken(token); err != nil {
					return err
				}
			}
			if _, ok := token.(xml.EndElement); ok {
				depth--
			}
		}
	}
	if err = encoder.EncodeToken(root.End()); err != nil {
		return err
	}
	if err = encoder.Flush(); err != nil {
		return err
	}
	if err = output.Close(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return os.Rename(temporary, filename)
}
