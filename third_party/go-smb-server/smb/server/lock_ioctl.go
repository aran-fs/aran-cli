package server

import (
	"context"
	"sync"

	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/vfs"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/wire"
)

type lockRange struct {
	start, end uint64
	exclusive  bool
	fileId     [16]byte
}

type lockManager struct {
	mu     sync.Mutex
	ranges []lockRange
}

type lockMgrSet struct {
	mu   sync.Mutex
	mgrs map[string]*lockManager
}

func newLockMgrSet() *lockMgrSet {
	return &lockMgrSet{mgrs: make(map[string]*lockManager)}
}

func (s *lockMgrSet) manager(path string) *lockManager {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.mgrs[path]
	if !ok {
		m = &lockManager{}
		s.mgrs[path] = m
	}
	return m
}

func (m *lockManager) conflicts(start, end uint64, exclusive bool) (int, bool) {
	for i, r := range m.ranges {
		overlap := start < r.end && r.start < end
		if overlap && (r.exclusive || exclusive) {
			return i, true
		}
	}
	return -1, false
}

func (m *lockManager) tryLock(fileId [16]byte, start, length uint64, exclusive, failImmediately bool) bool {
	end := start + length
	if end < start {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, conflict := m.conflicts(start, end, exclusive); conflict {
		if failImmediately {
			return false
		}
		return false
	}
	m.ranges = append(m.ranges, lockRange{start: start, end: end, exclusive: exclusive, fileId: fileId})
	return true
}

func (m *lockManager) unlock(fileId [16]byte, start, length uint64) {
	end := start + length
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, r := range m.ranges {
		if r.fileId == fileId && r.start == start && r.end == end {
			m.ranges = append(m.ranges[:i], m.ranges[i+1:]...)
			return
		}
	}
}

func (m *lockManager) releaseAll(fileId [16]byte) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.ranges[:0]
	for _, r := range m.ranges {
		if r.fileId != fileId {
			kept = append(kept, r)
		}
	}
	m.ranges = kept
	return len(m.ranges) == 0
}

func (s *lockMgrSet) releaseFile(path string, fileId [16]byte) {
	if s == nil {
		return
	}
	s.mu.Lock()
	m, ok := s.mgrs[path]
	s.mu.Unlock()
	if !ok {
		return
	}
	if m.releaseAll(fileId) {
		s.mu.Lock()
		if cur, ok := s.mgrs[path]; ok && cur == m {
			m.mu.Lock()
			empty := len(m.ranges) == 0
			m.mu.Unlock()
			if empty {
				delete(s.mgrs, path)
			}
		}
		s.mu.Unlock()
	}
}

func (c *conn) handleLock(_ context.Context, msg []byte, tr *tree) uint32 {
	var req wire.LockRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	oh, ok := tr.opens[req.FileId]
	if !ok {
		return c.errBody(wire.StatusInvalidHandle)
	}
	lm := tr.locks.manager(oh.path)
	for _, l := range req.Locks {
		switch {
		case l.Flags&wire.LockFlagUnlock != 0:
			lm.unlock(req.FileId, l.Offset, l.Length)
		case l.Flags&wire.LockFlagExclusiveLock != 0:
			if !lm.tryLock(req.FileId, l.Offset, l.Length, true, l.Flags&wire.LockFlagFailImmediately != 0) {
				return c.errBody(wire.StatusLockConflict)
			}
		case l.Flags&wire.LockFlagSharedLock != 0:
			if !lm.tryLock(req.FileId, l.Offset, l.Length, false, l.Flags&wire.LockFlagFailImmediately != 0) {
				return c.errBody(wire.StatusLockConflict)
			}
		default:
			return c.errBody(wire.StatusInvalidParameter)
		}
	}
	c.out = wire.LockResponseAppend(c.out)
	return wire.StatusSuccess
}

func (c *conn) handleIoctl(ctx context.Context, msg []byte, tr *tree) uint32 {
	var req wire.IoctlRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	switch req.CtlCode {
	case wire.FSCTLValidateNegotiateInfo:
		dialect := c.dialect
		if dialect == 0 {
			dialect = c.srv.dialect
		}
		resp := buildValidateNegotiateInfo(dialect, c.negotiateCapabilities(), c.srv.guid)
		c.out = wire.IoctlResponseAppend(c.out, req.CtlCode, req.FileId, nil, resp, req.Flags)
		return wire.StatusSuccess
	case wire.FSCTLQueryNetworkInterfaceInfo:
		c.out = wire.IoctlResponseAppend(c.out, req.CtlCode, req.FileId, nil, nil, req.Flags)
		return wire.StatusSuccess
	case wire.FSCTLPipeWait:
		c.out = wire.IoctlResponseAppend(c.out, req.CtlCode, req.FileId, nil, nil, req.Flags)
		return wire.StatusSuccess
	case wire.FSCTLPipeTransceive:
		if tr != nil {
			if oh, ok := tr.opens[req.FileId]; ok {
				if pp, ok2 := oh.h.(vfs.PipeProcessor); ok2 {
					result := pp.ProcessPipe(ctx, req.Input)
					c.out = wire.IoctlResponseAppend(c.out, req.CtlCode, req.FileId, nil, result, req.Flags)
					return wire.StatusSuccess
				}
			}
		}
		return c.errBody(wire.StatusNotSupported)
	default:
		if tr == nil {
			return c.errBody(wire.StatusInvalidDeviceRequest)
		}
		if _, ok := tr.opens[req.FileId]; !ok {
			return c.errBody(wire.StatusInvalidHandle)
		}
		return c.errBody(wire.StatusNotSupported)
	}
}

func buildValidateNegotiateInfo(dialect uint16, caps uint32, guid [16]byte) []byte {
	out := make([]byte, 24)
	for i := range 4 {
		out[i] = byte(caps >> (8 * i))
	}
	copy(out[4:20], guid[:])
	out[20] = byte(wire.SigningEnabled)
	out[21] = 0
	out[22] = byte(dialect)
	out[23] = byte(dialect >> 8)
	return out
}
