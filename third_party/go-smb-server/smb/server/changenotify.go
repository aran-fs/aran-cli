package server

import (
	"context"
	"encoding/binary"
	"errors"
	"time"

	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/signing"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/vfs"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/wire"
)

const (
	FileNotifyChangeFileName   uint32 = 0x00000001
	FileNotifyChangeDirName    uint32 = 0x00000002
	FileNotifyChangeAttributes uint32 = 0x00000004
	FileNotifyChangeSize       uint32 = 0x00000008
	FileNotifyChangeLastWrite  uint32 = 0x00000010
	FileNotifyChangeLastAccess uint32 = 0x00000020
	FileNotifyChangeCreation   uint32 = 0x00000040
	FileNotifyChangeEA         uint32 = 0x00000080
	FileNotifyChangeSecurity   uint32 = 0x00000100
	SMB2WatchTree              uint16 = 0x0001
)

const (
	fileActionAdded    uint32 = 0x00000001
	fileActionRemoved  uint32 = 0x00000002
	fileActionModified uint32 = 0x00000003
	fileActionRenamed  uint32 = 0x00000004
)

type ChangeNotifyRequest struct {
	Flags              uint16
	OutputBufferLength uint32
	FileId             [16]byte
	CompletionFilter   uint32
}

func (r *ChangeNotifyRequest) Parse(msg []byte) error {
	if len(msg) < 64+32 {
		return errors.New("wire: change_notify needs 32 bytes")
	}
	b := msg[64:]
	r.Flags = le16(b[2:4])
	r.OutputBufferLength = le32(b[4:8])
	copy(r.FileId[:], b[8:24])
	r.CompletionFilter = le32(b[24:28])
	return nil
}

type notifyEvent struct {
	action uint32
	name   string
}

func (c *conn) handleChangeNotify(ctx context.Context, msg []byte, hdr *wire.Header, tr *tree) (uint32, bool) {
	if tr == nil {
		return wire.StatusNetworkNameDeleted, false
	}
	var req ChangeNotifyRequest
	if err := req.Parse(msg); err != nil {
		return wire.StatusInvalidParameter, false
	}
	oh, ok := tr.opens[req.FileId]
	if !ok {
		return wire.StatusInvalidHandle, false
	}

	op := c.registerPending(hdr.MessageId, req.FileId)
	if op == nil {
		return wire.StatusInsufficientResources, false
	}
	c.out = append(c.out, c.buildAsyncInterim(hdr, op.asyncID)...)

	var signKey []byte
	var signAlgo signing.Algorithm
	if sess := c.getSession(hdr.SessionId); sess != nil && len(sess.signingKey) > 0 && !sess.requireEncrypt {
		signKey = append([]byte(nil), sess.signingKey...)
		signAlgo = sess.signingAlgo
	}

	snap := snapshotEntries(oh.h, ctx)
	go c.watchDirectory(ctx, op, *hdr, oh.h, snap, req, signKey, signAlgo)
	return wire.StatusPending, true
}

func (c *conn) watchDirectory(ctx context.Context, op *pendingOp, hdr wire.Header, h vfs.Handle, snap map[string]uint64, req ChangeNotifyRequest, signKey []byte, signAlgo signing.Algorithm) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			c.finalizeCN(op, hdr, wire.StatusCancelled, nil, signKey, signAlgo)
			return
		case <-op.done:
			c.finalizeCN(op, hdr, wire.StatusCancelled, nil, signKey, signAlgo)
			return
		case <-ticker.C:
		}
		cur := snapshotEntries(h, ctx)
		if events := diffEntries(snap, cur, req.CompletionFilter); len(events) > 0 {
			notifyData := buildChangeNotifyBody(events, req.OutputBufferLength)
			c.finalizeCN(op, hdr, wire.StatusSuccess, wrapChangeNotifyResponse(notifyData), signKey, signAlgo)
			return
		}
	}
}

func (c *conn) finalizeCN(op *pendingOp, hdr wire.Header, status uint32, body []byte, signKey []byte, signAlgo signing.Algorithm) {
	c.unregister(op)
	if status != wire.StatusSuccess && len(body) == 0 {
		var e wire.ErrorResponse
		body = e.Append(nil)
	}
	msg := finalizeAsync(&hdr, op.asyncID, status, body)
	if len(signKey) > 0 {
		flags := binary.LittleEndian.Uint32(msg[16:20]) | wire.FlagSigned
		binary.LittleEndian.PutUint32(msg[16:20], flags)
		_ = signing.Sign(msg, signKey, signAlgo)
	}
	c.sendFinal(msg)
}

func wrapChangeNotifyResponse(notifyData []byte) []byte {
	const fixed = 8
	bodyLen := fixed + len(notifyData)
	if len(notifyData) == 0 {
		// MS-SMB2 2.2.36: Buffer MUST be at least 1 byte even when OutputBufferLength is 0.
		bodyLen = fixed + 1
	}
	out := make([]byte, bodyLen)
	binary.LittleEndian.PutUint16(out[0:2], 9)                        // StructureSize
	binary.LittleEndian.PutUint16(out[2:4], uint16(wire.HeaderSize+fixed)) // OutputBufferOffset
	binary.LittleEndian.PutUint32(out[4:8], uint32(len(notifyData)))  // OutputBufferLength
	copy(out[fixed:], notifyData)
	return out
}

func snapshotEntries(h vfs.Handle, ctx context.Context) map[string]uint64 {
	out := make(map[string]uint64)
	for fi, err := range h.Enumerate(ctx, "*") {
		if err != nil {
			return out
		}
		out[fi.Name] = uint64(fi.Size)
	}
	return out
}

func diffEntries(old, cur map[string]uint64, filter uint32) []notifyEvent {
	var events []notifyEvent
	for name, sz := range cur {
		osz, existed := old[name]
		if !existed {
			events = append(events, notifyEvent{action: fileActionAdded, name: name})
			continue
		}
		if osz != sz && filter&FileNotifyChangeSize != 0 {
			events = append(events, notifyEvent{action: fileActionModified, name: name})
		}
	}
	if filter&(FileNotifyChangeFileName|FileNotifyChangeDirName) != 0 {
		for name := range old {
			if _, ok := cur[name]; !ok {
				events = append(events, notifyEvent{action: fileActionRemoved, name: name})
			}
		}
	}
	return events
}

func buildChangeNotifyBody(events []notifyEvent, maxLen uint32) []byte {
	if maxLen == 0 {
		return nil
	}
	var out []byte
	prevStart := -1
	for _, e := range events {
		name := wire.UTF16ToBytes(e.name)
		const fixed = 12
		padBefore := 0
		if prevStart >= 0 {
			padBefore = (4 - len(out)%4) % 4
		}
		if uint32(len(out)+padBefore+fixed+len(name)) > maxLen {
			break
		}
		if padBefore > 0 {
			out = append(out, make([]byte, padBefore)...)
		}
		start := len(out)
		if prevStart >= 0 {
			le32Put(out[prevStart:prevStart+4], uint32(start-prevStart))
		}
		out = append(out, make([]byte, fixed)...)
		out = append(out, name...)
		le32Put(out[start+4:start+8], e.action)
		le32Put(out[start+8:start+12], uint32(len(name)))
		prevStart = start
	}
	return out
}

func (c *conn) handleCancel(_ []byte, hdr *wire.Header) uint32 {
	c.cancelPending(hdr.AsyncId)
	c.out = append(c.out, 0x04, 0x00, 0x00, 0x00)
	return wire.StatusSuccess
}
