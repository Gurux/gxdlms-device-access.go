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
	"io"
	"math"
	"net"
	"os"
	"time"

	"github.com/Gurux/gxdlms-go/dlmserrors"
	"github.com/Gurux/gxdlms-go/enums"
	"github.com/Gurux/gxdlms-go/objects"
	"github.com/Gurux/gxdlms-go/types"
)

// ImageUpdateStage identifies the currently executing firmware-update phase.
type ImageUpdateStage int

const (
	// ImageUpdateStageInitiating starts or resumes an identified image transfer.
	ImageUpdateStageInitiating ImageUpdateStage = iota
	// ImageUpdateStageTransferring sends blocks missing from the confirmed bitmap.
	ImageUpdateStageTransferring
	// ImageUpdateStageVerifying waits for the meter to verify the complete image.
	ImageUpdateStageVerifying
	// ImageUpdateStageActivating waits for the meter to confirm activation.
	ImageUpdateStageActivating
	// ImageUpdateStageCompleted means every requested phase succeeded.
	ImageUpdateStageCompleted
)

// ImageUpdateProgress describes one firmware-update progress observation.
type ImageUpdateProgress struct {
	// Stage is the current transfer, verification, or activation phase.
	Stage ImageUpdateStage
	// TransferredBlocks counts known or acknowledged blocks in the current pass.
	TransferredBlocks int
	// TotalBlocks is the image size rounded up to the meter's block size.
	TotalBlocks int
	// TransferredBytes estimates image bytes, excluding overhead and retries.
	// The estimate never exceeds the firmware image length.
	TransferredBytes int64
}

// ImageUpdateOptions controls firmware transfer, polling, and phase deadlines.
// Use [DefaultImageUpdateOptions] to obtain the default configuration before
// changing selected fields. A nil options argument uses those defaults.
type ImageUpdateOptions struct {
	// Verify requests verification after every block is confirmed.
	Verify bool
	// Activate requests activation after successful verification and identity checks.
	Activate bool
	// Resume reuses only an initiated transfer with the same identifier and size.
	Resume bool
	// ReconnectAfterActivation reopens a lost connection to confirm activation.
	// The activation method itself is never repeated.
	ReconnectAfterActivation bool
	// PollInterval is the positive delay between status reads or reconnect attempts.
	PollInterval time.Duration
	// VerificationTimeout bounds both the verification action and status polling.
	VerificationTimeout time.Duration
	// ActivationTimeout bounds activation, reconnection, and status confirmation.
	ActivationTimeout time.Duration
	// MaxBlockTransferRetries is the number of additional missing-block passes.
	MaxBlockTransferRetries int
	// OnProgress runs synchronously with the session held. It must not call another
	// operation on the same Reader. A callback panic is isolated from the update;
	// cancel the operation's context to stop an update.
	OnProgress func(ImageUpdateProgress)
}

// DefaultImageUpdateOptions enables verification, activation, and activation
// reconnection, with one-second polling, separate 30-minute phase deadlines,
// and three additional passes for missing blocks. Resume is disabled.
func DefaultImageUpdateOptions() ImageUpdateOptions {
	return ImageUpdateOptions{
		Verify: true, Activate: true, ReconnectAfterActivation: true,
		PollInterval: time.Second, VerificationTimeout: 30 * time.Minute,
		ActivationTimeout: 30 * time.Minute, MaxBlockTransferRetries: 3,
	}
}

// GXImageUpdateOptions retains the Gurux name for [ImageUpdateOptions].
type GXImageUpdateOptions = ImageUpdateOptions

// GXImageUpdateProgress retains the Gurux name for [ImageUpdateProgress].
type GXImageUpdateProgress = ImageUpdateProgress

// ImageUpdate transfers firmware and confirms every requested phase before
// returning nil. Resume requires an exact identifier and image-size match;
// missing blocks are retransmitted using the meter's confirmed bitmap.
// The connected reader is held exclusively for the entire operation. All I/O,
// waits, and reconnections respect ctx; verification and activation have separate
// deadlines. check overrides the reader's cached access-rights policy.
// Caller-owned target, identifier, image, and options must not be changed during
// the call. The method returns validation, permission, protocol, transport, or
// context errors, and never reports successful activation merely from its action
// response. A meter that disconnects during verification causes an error.
func (r *Reader) ImageUpdate(ctx context.Context, target *objects.GXDLMSImageTransfer, identification, image []byte, options *ImageUpdateOptions, check *bool) error {
	o := DefaultImageUpdateOptions()
	if options != nil {
		o = *options
	}
	if err := imageValidate(target, identification, image, o); err != nil {
		return err
	}
	if err := r.acquire(ctx); err != nil {
		return err
	}
	defer r.release()
	if err := r.requireConnected(); err != nil {
		return err
	}
	// Preflight the entire requested sequence before an initiation can replace
	// a meter's in-progress image or any firmware bytes can be sent.
	enforce := r.options.CheckAccessRights
	if check != nil {
		enforce = *check
	}
	if enforce {
		attributes := []int{2, 3, 5}
		if o.Verify || o.Activate || o.Resume {
			attributes = append(attributes, 6)
		}
		if o.Activate || o.Resume {
			attributes = append(attributes, 7)
		}
		for _, index := range attributes {
			if !r.client.CanRead(target, index) {
				return diagnostic(ErrAccessDenied, "ImageAttributeAccessDenied", index)
			}
		}
		methods := []int{1, 2}
		if o.Verify {
			methods = append(methods, 3)
		}
		if o.Activate {
			methods = append(methods, 4)
		}
		for _, index := range methods {
			if !r.client.CanInvoke(target, index) {
				return diagnostic(ErrAccessDenied, "ImageMethodAccessDenied", index)
			}
		}
	}
	return runImageUpdate(ctx, target, identification, image, o, imageUpdateIO{
		maxBlockSize: uint32(r.client.Settings().MaxPduSize()),
		read: func(ctx context.Context, index int) error {
			_, err := r.read(ctx, target, index, check)
			return err
		},
		invoke: func(ctx context.Context, index int, value any, dt enums.DataType) error {
			_, err := r.method(ctx, target, index, value, dt, check)
			return err
		},
		reconnect: func(ctx context.Context) error {
			// A rebooted peer cannot receive graceful release/disconnect requests.
			// Close directly using the activation deadline before a fresh handshake.
			r.connected = false
			_ = r.media.CloseContext(ctx)
			r.media.ResetSynchronousBuffer()
			if err := ctx.Err(); err != nil {
				return err
			}
			return r.connect(ctx, nil, false)
		},
	})
}

// imageUpdateIO is the protocol boundary of the firmware workflow. All callbacks
// run with the reader session held; read refreshes the corresponding target field.
type imageUpdateIO struct {
	// maxBlockSize is the negotiated PDU size, or zero if unspecified.
	maxBlockSize uint32
	read         func(context.Context, int) error
	invoke       func(context.Context, int, any, enums.DataType) error
	reconnect    func(context.Context) error
}

func imageValidate(target *objects.GXDLMSImageTransfer, identification, image []byte, o ImageUpdateOptions) error {
	if target == nil {
		return message("NilImageTransferTarget")
	}
	if len(identification) == 0 {
		return message("ImageIdentifierRequired")
	}
	if len(image) == 0 {
		return message("FirmwareImageEmpty")
	}
	if uint64(len(image)) > math.MaxUint32 {
		return message("FirmwareImageTooLarge")
	}
	var invalid string
	switch {
	case o.PollInterval <= 0:
		invalid = "PollInterval"
	case o.VerificationTimeout <= 0:
		invalid = "VerificationTimeout"
	case o.ActivationTimeout <= 0:
		invalid = "ActivationTimeout"
	case o.MaxBlockTransferRetries < 0:
		invalid = "MaxBlockTransferRetries"
	}
	if invalid != "" {
		return message("InvalidImageUpdateOption", invalid)
	}
	return nil
}

// runImageUpdate owns no transport or session resources. It confirms remote
// bitmap and status state instead of treating successful action replies as proof.
func runImageUpdate(ctx context.Context, target *objects.GXDLMSImageTransfer, identification, image []byte, o ImageUpdateOptions, transport imageUpdateIO) error {
	if err := imageValidate(target, identification, image, o); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := transport.read(ctx, 5); err != nil {
		return err
	}
	if !target.ImageTransferEnabled {
		return message("ImageTransferDisabled")
	}
	if err := transport.read(ctx, 2); err != nil {
		return err
	}
	if target.ImageBlockSize == 0 || uint64(target.ImageBlockSize) > uint64(math.MaxInt) || transport.maxBlockSize != 0 && target.ImageBlockSize > transport.maxBlockSize {
		return message("InvalidImageBlockSize")
	}
	size := int(target.ImageBlockSize)
	blocks := 1 + (len(image)-1)/size
	resume := false
	if o.Resume {
		if err := transport.read(ctx, 6); err != nil {
			return err
		}
		if err := transport.read(ctx, 7); err != nil {
			return err
		}
		resume = target.ImageTransferStatus == enums.ImageTransferStatusTransferInitiated && imageMatches(target, identification, len(image))
	}
	imageReport(o, ImageUpdateStageInitiating, 0, blocks, len(image), size)
	if !resume {
		if err := transport.invoke(ctx, 1, types.GXStructure{identification, uint32(len(image))}, enums.DataTypeStructure); err != nil {
			return err
		}
	}
	if err := transport.read(ctx, 3); err != nil {
		return err
	}
	for pass := 0; ; pass++ {
		transferred := imageCountTransferred(target.ImageTransferredBlocksStatus, blocks)
		for index := 0; index < blocks; index++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			status := target.ImageTransferredBlocksStatus
			if index < len(status) && status[index] == '1' {
				continue
			}
			offset := index * size
			length := min(size, len(image)-offset)
			data := append([]byte(nil), image[offset:offset+length]...)
			if err := transport.invoke(ctx, 2, types.GXStructure{uint32(index), data}, enums.DataTypeStructure); err != nil {
				return err
			}
			transferred++
			imageReport(o, ImageUpdateStageTransferring, transferred, blocks, len(image), size)
		}
		if err := transport.read(ctx, 3); err != nil {
			return err
		}
		if imageCountTransferred(target.ImageTransferredBlocksStatus, blocks) == blocks {
			break
		}
		if pass >= o.MaxBlockTransferRetries {
			return message("ImageBlocksIncomplete")
		}
	}
	if o.Verify {
		imageReport(o, ImageUpdateStageVerifying, blocks, blocks, len(image), size)
		if err := imagePhase(ctx, target, o, transport, 3, enums.ImageTransferStatusVerificationSuccessful, o.VerificationTimeout, false); err != nil {
			return err
		}
	}
	if o.Activate {
		if err := transport.read(ctx, 6); err != nil {
			return err
		}
		if target.ImageTransferStatus != enums.ImageTransferStatusVerificationSuccessful {
			return message("ImageVerificationRequired")
		}
		if err := transport.read(ctx, 7); err != nil {
			return err
		}
		if !imageMatches(target, identification, len(image)) {
			return message("VerifiedImageMismatch")
		}
		imageReport(o, ImageUpdateStageActivating, blocks, blocks, len(image), size)
		if err := imagePhase(ctx, target, o, transport, 4, enums.ImageTransferStatusActivationSuccessful, o.ActivationTimeout, o.ReconnectAfterActivation); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	imageReport(o, ImageUpdateStageCompleted, blocks, blocks, len(image), size)
	return nil
}

// imagePhase starts its deadline before sending the action. Only activation
// permits connection recovery, and recovery never repeats the activation action.
func imagePhase(ctx context.Context, target *objects.GXDLMSImageTransfer, o ImageUpdateOptions, transport imageUpdateIO, method int, expected enums.ImageTransferStatus, timeout time.Duration, reconnect bool) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err := transport.invoke(ctx, method, int8(0), enums.DataTypeInt8)
	needReconnect := false
	if err != nil && !imageTemporaryFailure(err) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !reconnect || !imageConnectionFailure(err) {
			return err
		}
		needReconnect = true
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if needReconnect {
			err = transport.reconnect(ctx)
			if err == nil {
				needReconnect = false
			}
		} else {
			err = nil
		}
		if err == nil {
			err = transport.read(ctx, 6)
			if err == nil {
				if target.ImageTransferStatus == expected {
					return ctx.Err()
				}
				if target.ImageTransferStatus == enums.ImageTransferStatusVerificationFailed || target.ImageTransferStatus == enums.ImageTransferStatusActivationFailed {
					return message("FirmwareStatusFailed", target.ImageTransferStatus)
				}
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !reconnect || !imageConnectionFailure(err) {
				return err
			}
			needReconnect = true
		}
		timer := time.NewTimer(o.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func imageTemporaryFailure(err error) bool {
	var protocol *ProtocolError
	return errors.As(err, &protocol) && protocol.Code == enums.ErrorCodeTemporaryFailure
}

func imageConnectionFailure(err error) bool {
	if errors.Is(err, context.Canceled) {
		return false
	}
	var protocol *ProtocolError
	if errors.As(err, &protocol) {
		return protocol.Code == enums.ErrorCodeDisconnectMode
	}
	var confirmed *dlmserrors.GXDLMSConfirmedServiceError
	if errors.As(err, &confirmed) {
		return confirmed.ConfirmedServiceError == enums.ConfirmedServiceErrorInitiateError && confirmed.ServiceError == enums.ServiceErrorService && confirmed.ServiceErrorValue == uint32(enums.ServiceUnsupported)
	}
	var network net.Error
	var path *os.PathError
	return errors.Is(err, ErrNotConnected) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &network) || errors.As(err, &path)
}

func imageMatches(target *objects.GXDLMSImageTransfer, identification []byte, length int) bool {
	for _, candidate := range target.ImageActivateInfo {
		if uint64(candidate.Size) == uint64(length) && bytes.Equal(candidate.Identification, identification) {
			return true
		}
	}
	return false
}

func imageCountTransferred(status string, count int) int {
	confirmed := 0
	for index := 0; index < min(len(status), count); index++ {
		if status[index] == '1' {
			confirmed++
		}
	}
	return confirmed
}

// imageReport isolates a host callback panic without masking protocol failures.
func imageReport(o ImageUpdateOptions, stage ImageUpdateStage, transferred, blocks, length, size int) {
	if o.OnProgress != nil {
		defer func() { _ = recover() }()
		o.OnProgress(ImageUpdateProgress{Stage: stage, TransferredBlocks: transferred, TotalBlocks: blocks, TransferredBytes: min(int64(length), int64(transferred)*int64(size))})
	}
}
