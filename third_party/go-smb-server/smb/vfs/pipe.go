package vfs

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"iter"
	"os"
	"strings"
	"sync"
	"time"
)

type PipeHandler func(rpcData []byte) []byte

type PipeBackend struct {
	mu       sync.Mutex
	handlers map[string]PipeHandler
}

func NewPipeBackend() *PipeBackend {
	return &PipeBackend{
		handlers: make(map[string]PipeHandler),
	}
}

func (b *PipeBackend) Register(name string, h PipeHandler) {
	b.mu.Lock()
	b.handlers[strings.ToLower(strings.TrimSpace(name))] = h
	b.mu.Unlock()
}

func (b *PipeBackend) Open(ctx context.Context, opts OpenOptions) (Handle, error) {
	b.mu.Lock()
	p := strings.ReplaceAll(strings.TrimSpace(opts.Path), "/", "\\")
	p = strings.TrimLeft(p, "\\")
	if len(p) >= 5 && strings.EqualFold(p[:5], "pipe\\") {
		p = p[5:]
	}
	handler, ok := b.handlers[strings.ToLower(p)]
	b.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("vfs: pipe %q: %w", p, os.ErrNotExist)
	}
	h := &pipeHandle{
		handler: handler,
		name:    p,
		info: FileInfo{
			Name:         p,
			CreationTime: time.Now(),
			LastWrite:    time.Now(),
			LastAccess:   time.Now(),
			ChangeTime:   time.Now(),
		},
	}
	h.cond = sync.NewCond(&h.mu)
	return h, nil
}

type pipeHandle struct {
	handler PipeHandler
	name    string
	info    FileInfo

	mu       sync.Mutex
	cond     *sync.Cond
	writeBuf []byte
	hasWrite bool
	readBuf  []byte
	readPos  int
	closed   bool
}

func (h *pipeHandle) Read(ctx context.Context, offset int64, p []byte) (int, error) {
	stop := context.AfterFunc(ctx, func() {
		h.mu.Lock()
		h.mu.Unlock()
		h.cond.Broadcast()
	})
	defer stop()

	h.mu.Lock()
	for !h.hasWrite && h.readPos >= len(h.readBuf) && !h.closed && ctx.Err() == nil {
		h.cond.Wait()
	}
	if h.closed {
		h.mu.Unlock()
		return 0, io.EOF
	}
	if !h.hasWrite && h.readPos >= len(h.readBuf) && ctx.Err() != nil {
		h.mu.Unlock()
		return 0, ctx.Err()
	}

	var data []byte
	var input []byte
	if h.readPos >= len(h.readBuf) && h.hasWrite {
		input = h.writeBuf
		h.readBuf = nil
		h.readPos = 0
		h.hasWrite = false
		h.writeBuf = nil
	} else if h.readPos < len(h.readBuf) {
		data = h.readBuf
	}
	h.mu.Unlock()

	if input != nil {
		data = h.handler(input)
		h.mu.Lock()
		h.readBuf = data
		h.readPos = 0
		h.mu.Unlock()
	}

	if len(data) == 0 {
		return 0, io.EOF
	}
	h.mu.Lock()
	n := copy(p, data[h.readPos:])
	h.readPos += n
	h.mu.Unlock()
	return n, nil
}

func (h *pipeHandle) Write(ctx context.Context, offset int64, p []byte) (int, error) {
	h.mu.Lock()
	h.writeBuf = append(h.writeBuf[:0], p...)
	h.hasWrite = true
	h.mu.Unlock()
	h.cond.Broadcast()
	return len(p), nil
}

func (h *pipeHandle) Close(ctx context.Context) error {
	h.mu.Lock()
	h.closed = true
	h.hasWrite = false
	h.writeBuf = nil
	h.readBuf = nil
	h.mu.Unlock()
	h.cond.Broadcast()
	return nil
}

func (h *pipeHandle) Stat(ctx context.Context) (FileInfo, error) { return h.info, nil }

func (h *pipeHandle) Enumerate(ctx context.Context, pattern string) iter.Seq2[FileInfo, error] {
	return func(yield func(FileInfo, error) bool) {}
}

func (h *pipeHandle) ProcessPipe(_ context.Context, input []byte) []byte {
	h.mu.Lock()
	inputCopy := append([]byte(nil), input...)
	h.mu.Unlock()
	return h.handler(inputCopy)
}

func toUTF16LE(s string) []byte {
	r := []rune(s)
	out := make([]byte, len(r)*2)
	for i, c := range r {
		v := uint16(c)
		out[i*2] = byte(v)
		out[i*2+1] = byte(v >> 8)
	}
	return out
}

func putLE32(b []byte, v uint32) {
	b[0], b[1], b[2], b[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
}

func putLE16(b []byte, v uint16) {
	b[0], b[1] = byte(v), byte(v>>8)
}

var srvsvcUUID = [16]byte{
	0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01,
	0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88,
}

const (
	srvsvcShareTypeDisk      uint32 = 0
	srvsvcShareTypePrint     uint32 = 1
	srvsvcShareTypeIPC       uint32 = 3
	srvsvcShareTypeIPCHidden uint32 = 0x80000003
)

func SrvsvcHandler(shares [][2]string) PipeHandler {
	return func(rpcData []byte) []byte {
		return handleSrvsvcRPC(rpcData, shares)
	}
}

func handleSrvsvcRPC(body []byte, shares [][2]string) []byte {
	if len(body) < 16 {
		return buildNackResponse(0)
	}
	pduType := body[2]
	callID := binary.LittleEndian.Uint32(body[12:16])

	switch pduType {
	case 0x0B:
		return buildBindAck(callID)
	case 0x00:
		opnum := uint16(0)
		if len(body) >= 24 {
			opnum = binary.LittleEndian.Uint16(body[22:24])
		}
		if opnum == 15 {
			stub := buildNetrShareEnumResponse(shares)
			return buildResponsePDU(callID, stub)
		}
		return buildNackResponse(callID)
	default:
		return buildNackResponse(callID)
	}
}

func buildBindAck(callID uint32) []byte {
	secAddr := "\\PIPE\\srvsvc\x00"
	secAddrLen := len(secAddr) // 13 bytes
	// After 2-byte length + 13-byte secAddr = 15 bytes, pad 1 byte to 4-byte boundary -> 16 bytes
	secAddrPad := (4 - ((2 + secAddrLen) & 3)) & 3
	// Header(16) + MaxXmit(2) + MaxRecv(2) + AssocGroup(4) + SecAddrLen(2) + SecAddr + Pad + ResultList(4+24)
	resultOff := 24 + 2 + secAddrLen + secAddrPad
	total := resultOff + 28
	b := make([]byte, total)
	b[0] = 5
	b[1] = 0
	b[2] = 0x0C
	b[3] = 0x03
	b[4], b[5], b[6], b[7] = 0x10, 0x00, 0x00, 0x00
	putLE16(b[8:10], uint16(total))
	putLE16(b[10:12], 0)
	putLE32(b[12:16], callID)
	putLE16(b[16:18], 5840)
	putLE16(b[18:20], 5840)
	putLE32(b[20:24], 0x000053b6)

	putLE16(b[24:26], uint16(secAddrLen))
	copy(b[26:26+secAddrLen], secAddr)

	putLE32(b[resultOff:resultOff+4], 1) // n_results = 1
	// result = 0 (acceptance), reason = 0
	tsUUID := [16]byte{
		0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
		0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
	}
	copy(b[resultOff+8:resultOff+24], tsUUID[:])
	putLE32(b[resultOff+24:resultOff+28], 2)

	return b
}

func buildResponsePDU(callID uint32, stub []byte) []byte {
	stubLen := len(stub)
	pad := (4 - stubLen) & 3
	total := 24 + stubLen + pad
	b := make([]byte, total)
	b[0] = 5
	b[1] = 0
	b[2] = 0x02
	b[3] = 0x03
	b[4], b[5], b[6], b[7] = 0x10, 0x00, 0x00, 0x00
	putLE16(b[8:10], uint16(total))
	putLE16(b[10:12], 0)
	putLE32(b[12:16], callID)
	putLE32(b[16:20], uint32(stubLen))
	putLE16(b[20:22], 0)
	putLE16(b[22:24], 0)
	copy(b[24:], stub)
	return b
}

func buildNackResponse(callID uint32) []byte {
	b := make([]byte, 32)
	b[0] = 5
	b[1] = 0
	b[2] = 0x03
	b[3] = 0x03
	b[4], b[5], b[6], b[7] = 0x10, 0x00, 0x00, 0x00
	putLE16(b[8:10], 32)
	putLE16(b[10:12], 0)
	putLE32(b[12:16], callID)
	putLE32(b[16:20], 20)
	putLE16(b[20:22], 0)
	putLE16(b[22:24], 0)
	putLE32(b[24:28], 0x000006E4)
	return b
}

func buildNetrShareEnumResponse(shares [][2]string) []byte {
	var buf []byte
	refID := uint32(0x00020000)
	nextRef := func() uint32 { r := refID; refID += 4; return r }

	addU32 := func(v uint32) {
		var tmp [4]byte
		putLE32(tmp[:], v)
		buf = append(buf, tmp[:]...)
	}
	addStr := func(s string) {
		cnt := uint32(len([]rune(s)) + 1)
		addU32(cnt)
		addU32(0)
		addU32(cnt)
		u := toUTF16LE(s)
		buf = append(buf, u...)
		buf = append(buf, 0x00, 0x00)
		for len(buf)&3 != 0 {
			buf = append(buf, 0)
		}
	}

	n := uint32(len(shares))

	// SHARE_ENUM_STRUCT (MS-SRVS 2.2.4.38):
	// Level = 1, Union switch = 1, Level1 pointer referent ID.
	addU32(1)
	addU32(1)
	ctrRef := nextRef()
	addU32(ctrRef)

	// SHARE_INFO_1_CONTAINER (MS-SRVS 2.2.4.33):
	// EntriesRead, Buffer pointer referent ID.
	addU32(n)
	bufRef := nextRef()
	addU32(bufRef)

	// Conformant array of SHARE_INFO_1 (MaxCount = n).
	addU32(n)
	for _, sh := range shares {
		shareType := srvsvcShareTypeDisk
		if strings.EqualFold(sh[0], "IPC$") {
			shareType = srvsvcShareTypeIPCHidden
		}
		addU32(nextRef())
		addU32(shareType)
		addU32(nextRef())
	}

	for _, sh := range shares {
		addStr(sh[0])
		addStr(sh[1])
	}

	// [out] TotalEntries, [in, out, unique] ResumeHandle (NULL), WERROR status (ERROR_SUCCESS).
	addU32(n)
	addU32(0)
	addU32(0)

	return buf
}
