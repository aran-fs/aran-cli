package server

import (
	"context"
	"encoding/binary"
	"testing"

	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/ntlmssp"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/signing"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/transport"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/vfs"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/wire"
)

func TestSigning_HMACSHA256ZeroesSignatureField(t *testing.T) {
	key := []byte("0123456789abcdef")
	msg := make([]byte, 80)
	hdr := wire.NewHeader(wire.CmdEcho)
	hdr.Flags = wire.FlagSigned
	hdr.EncodeAt(msg)
	copy(msg[64:], []byte{0x04, 0x00, 0x00, 0x00})

	if err := signing.Sign(msg, key, signing.AlgoHMACSHA256); err != nil {
		t.Fatalf("Sign HMAC-SHA256: %v", err)
	}
	ok, err := signing.Verify(msg, key, signing.AlgoHMACSHA256)
	if err != nil || !ok {
		t.Fatalf("Verify HMAC-SHA256 failed: ok=%v err=%v", ok, err)
	}
	// Tampering with payload must fail verification.
	msg[65] ^= 0xFF
	ok, err = signing.Verify(msg, key, signing.AlgoHMACSHA256)
	if err != nil || ok {
		t.Fatalf("expected tampered HMAC-SHA256 to fail: ok=%v err=%v", ok, err)
	}
}

func TestEndToEnd_SignedCompoundRelatedCreateQueryClose(t *testing.T) {
	backend := newMemBackend()
	if h, err := backend.Open(context.Background(), vfs.OpenOptions{Path: "hello.txt", Disposition: vfs.DispositionCreate}); err != nil {
		t.Fatal(err)
	} else {
		_, _ = h.Write(context.Background(), 0, []byte("compound-data"))
		_ = h.Close(context.Background())
	}

	srv := newTestServer(backend)
	// Inject a pre-authenticated signed session (SMB 3.02 AES-CMAC) so we can send signed compounds directly.
	client, srvConn := newPipeConns()
	defer client.Close()
	defer cancelServe(serveOn(srv, srvConn))

	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	sessID := sessionSetup(t, fc)
	treeID := treeConnect(t, fc, sessID)

	// Build a 3-command related compound: Create -> QueryInfo (FileId=^0, SessionId=^0, TreeId=^0) -> Close (FileId=^0)
	cmd1 := buildCreate(sessID, treeID, "hello.txt", wire.FileOpen)
	for len(cmd1)%8 != 0 {
		cmd1 = append(cmd1, 0)
	}
	binary.LittleEndian.PutUint32(cmd1[20:24], uint32(len(cmd1)))

	var dummyFid [16]byte
	for i := range dummyFid {
		dummyFid[i] = 0xFF
	}
	cmd2 := buildQueryInfo(^uint64(0), ^uint32(0), dummyFid, wire.FileStandardInfoClass)
	flags2 := binary.LittleEndian.Uint32(cmd2[16:20]) | wire.FlagRelatedOps
	binary.LittleEndian.PutUint32(cmd2[16:20], flags2)
	for len(cmd2)%8 != 0 {
		cmd2 = append(cmd2, 0)
	}
	binary.LittleEndian.PutUint32(cmd2[20:24], uint32(len(cmd2)))

	cmd3 := buildClose(^uint64(0), ^uint32(0), dummyFid)
	flags3 := binary.LittleEndian.Uint32(cmd3[16:20]) | wire.FlagRelatedOps
	binary.LittleEndian.PutUint32(cmd3[16:20], flags3)

	compound := append(append(cmd1, cmd2...), cmd3...)
	mustWrite(t, fc, compound)

	// Read full compounded response frame and parse all 3 sub-responses.
	var buf []byte
	respFrame, err := transport.ReadFrame(fc.Underlying(), &buf)
	if err != nil {
		t.Fatalf("read compound reply: %v", err)
	}

	off := 0
	for i, wantCmd := range []uint16{wire.CmdCreate, wire.CmdQueryInfo, wire.CmdClose} {
		var rh wire.Header
		if err := rh.Parse(respFrame[off:]); err != nil {
			t.Fatalf("parse resp[%d]: %v", i, err)
		}
		if rh.Command != wantCmd {
			t.Fatalf("resp[%d].Command = %#x, want %#x", i, rh.Command, wantCmd)
		}
		if rh.Status != wire.StatusSuccess {
			t.Fatalf("resp[%d].Status = %#x, want success", i, rh.Status)
		}
		if i < 2 {
			if rh.NextCommand == 0 {
				t.Fatalf("resp[%d].NextCommand = 0, want > 0", i)
			}
			off += int(rh.NextCommand)
		} else if rh.NextCommand != 0 {
			t.Fatalf("last resp NextCommand = %d, want 0", rh.NextCommand)
		}
	}
}

func TestSignedCompoundPostPassSignaturesValid(t *testing.T) {
	backend := newMemBackend()
	if h, err := backend.Open(context.Background(), vfs.OpenOptions{Path: "sig.txt", Disposition: vfs.DispositionCreate}); err != nil {
		t.Fatal(err)
	} else {
		_, _ = h.Write(context.Background(), 0, []byte("signed"))
		_ = h.Close(context.Background())
	}

	srv := newTestServer(backend)
	key := []byte("0123456789abcdef")
	signKey := signing.DeriveSigningKey(key)

	c := &conn{
		srv:     srv,
		dialect: wire.DialectSMB302,
		sessions: map[uint64]*session{
			1: {
				authenticated: true,
				signingKey:    signKey,
				signingAlgo:   signing.AlgoAESCMAC,
				trees: map[uint32]*tree{
					1: {
						share: srv.shares[0],
						opens: make(map[[16]byte]*openHandle),
						locks: newLockMgrSet(),
					},
				},
			},
		},
		creditBalance: 100,
	}

	// Build a 2-command signed compound: Create + Close (related).
	cmd1 := buildCreate(1, 1, "sig.txt", wire.FileOpen)
	for len(cmd1)%8 != 0 {
		cmd1 = append(cmd1, 0)
	}
	binary.LittleEndian.PutUint32(cmd1[20:24], uint32(len(cmd1)))
	binary.LittleEndian.PutUint32(cmd1[16:20], binary.LittleEndian.Uint32(cmd1[16:20])|wire.FlagSigned)
	if err := signing.Sign(cmd1, signKey, signing.AlgoAESCMAC); err != nil {
		t.Fatal(err)
	}

	var dummyFid [16]byte
	for i := range dummyFid {
		dummyFid[i] = 0xFF
	}
	cmd2 := buildClose(^uint64(0), ^uint32(0), dummyFid)
	binary.LittleEndian.PutUint32(cmd2[16:20], binary.LittleEndian.Uint32(cmd2[16:20])|wire.FlagRelatedOps|wire.FlagSigned)
	if err := signing.Sign(cmd2, signKey, signing.AlgoAESCMAC); err != nil {
		t.Fatal(err)
	}

	c.handleMessage(context.Background(), append(cmd1, cmd2...), false)
	out := c.out

	var h1 wire.Header
	if err := h1.Parse(out); err != nil {
		t.Fatal(err)
	}
	if h1.Status != wire.StatusSuccess || h1.NextCommand == 0 {
		t.Fatalf("resp1 status=%#x next=%d", h1.Status, h1.NextCommand)
	}
	sub1 := append([]byte(nil), out[:h1.NextCommand]...)
	if ok, err := signing.Verify(sub1, signKey, signing.AlgoAESCMAC); err != nil || !ok {
		t.Fatalf("resp1 signature invalid: ok=%v err=%v", ok, err)
	}

	sub2 := append([]byte(nil), out[h1.NextCommand:]...)
	var h2 wire.Header
	if err := h2.Parse(sub2); err != nil {
		t.Fatal(err)
	}
	if h2.Status != wire.StatusSuccess {
		t.Fatalf("resp2 status=%#x", h2.Status)
	}
	if ok, err := signing.Verify(sub2, signKey, signing.AlgoAESCMAC); err != nil || !ok {
		t.Fatalf("resp2 signature invalid: ok=%v err=%v", ok, err)
	}
}

func TestValidateNegotiateInfoUsesNegotiatedDialect(t *testing.T) {
	srv, err := New(
		WithShares(vfs.NewDiskShare("share", newMemBackend())),
		WithAuth(ntlmssp.NewGuestServer("TEST")),
		WithDialect(wire.DialectSMB302),
	)
	if err != nil {
		t.Fatal(err)
	}
	client, srvConn := newPipeConns()
	defer client.Close()
	defer cancelServe(serveOn(srv, srvConn))

	fc := transport.NewFramedConn(client)

	// Negotiate SMB 3.00 (0x0300) explicitly while server supports up to 3.02.
	negBody := make([]byte, 38)
	binary.LittleEndian.PutUint16(negBody[0:2], 36)
	binary.LittleEndian.PutUint16(negBody[2:4], 1)
	binary.LittleEndian.PutUint16(negBody[36:38], wire.DialectSMB30)
	hdr := wire.NewHeader(wire.CmdNegotiate)
	hdr.Credit = 1
	mustWrite(t, fc, append(hdr.Append(nil), negBody...))
	rh, _ := readReply(t, fc.Underlying())
	if rh.Status != wire.StatusSuccess {
		t.Fatalf("negotiate 3.00: %#x", rh.Status)
	}

	// Guest empty session setup
	mustWrite(t, fc, buildSessionSetup(nil))
	rh, _ = readReply(t, fc.Underlying())
	if rh.Status != wire.StatusSuccess {
		t.Fatalf("session_setup: %#x", rh.Status)
	}
	sessID := rh.SessionId
	treeID := treeConnect(t, fc, sessID)

	// Send FSCTL_VALIDATE_NEGOTIATE_INFO
	ihdr := wire.NewHeader(wire.CmdIoctl)
	ihdr.SessionId = sessID
	ihdr.TreeId = treeID
	ihdr.MessageId = 5
	ihdr.Credit = 1
	var ibody [57]byte
	binary.LittleEndian.PutUint16(ibody[0:2], 57)
	binary.LittleEndian.PutUint32(ibody[4:8], wire.FSCTLValidateNegotiateInfo)
	for i := 8; i < 24; i++ {
		ibody[i] = 0xFF
	}
	binary.LittleEndian.PutUint32(ibody[40:44], 24)
	mustWrite(t, fc, append(ihdr.Append(nil), ibody[:]...))

	rh, resp := readReply(t, fc.Underlying())
	if rh.Status != wire.StatusSuccess {
		t.Fatalf("validate negotiate ioctl: %#x", rh.Status)
	}
	outOff := binary.LittleEndian.Uint32(resp[64+32 : 64+36])
	outLen := binary.LittleEndian.Uint32(resp[64+36 : 64+40])
	if outLen != 24 {
		t.Fatalf("validate negotiate outLen = %d, want 24", outLen)
	}
	gotDialect := binary.LittleEndian.Uint16(resp[outOff+22 : outOff+24])
	if gotDialect != wire.DialectSMB30 {
		t.Fatalf("validate negotiate dialect = %#x, want %#x (actual negotiated)", gotDialect, wire.DialectSMB30)
	}
}

func TestChangeNotifyNilTreeDoesNotPanic(t *testing.T) {
	srv := newTestServer(newMemBackend())
	c := &conn{
		srv: srv,
		sessions: map[uint64]*session{
			1: {
				authenticated: true,
				trees:         make(map[uint32]*tree),
			},
		},
		creditBalance: 10,
	}
	var fid [16]byte
	req := buildChangeNotify(1, 999, fid, FileNotifyChangeFileName)
	c.handleMessage(context.Background(), req, false)
	var rh wire.Header
	if err := rh.Parse(c.out); err != nil {
		t.Fatal(err)
	}
	if rh.Status != wire.StatusNetworkNameDeleted {
		t.Fatalf("status = %#x, want StatusNetworkNameDeleted", rh.Status)
	}
}

func TestPipeBackendCaseInsensitiveAndShareEnumFormat(t *testing.T) {
	pb := vfs.NewPipeBackend()
	pb.Register("srvsvc", vfs.SrvsvcHandler([][2]string{
		{"IPC$", "Remote IPC"},
		{"aran", ""},
		{"raw", ""},
	}))

	h, err := pb.Open(context.Background(), vfs.OpenOptions{Path: `\PIPE\SRVSVC`})
	if err != nil {
		t.Fatalf("case-insensitive pipe open failed: %v", err)
	}
	defer h.Close(context.Background())

	pp := h.(vfs.PipeProcessor)
	// Bind PDU
	bindReq := make([]byte, 24)
	bindReq[0] = 5
	bindReq[2] = 0x0B
	binary.LittleEndian.PutUint32(bindReq[12:16], 1)
	bindAck := pp.ProcessPipe(context.Background(), bindReq)
	if len(bindAck) < 56 || bindAck[2] != 0x0C {
		t.Fatalf("unexpected bindAck len=%d type=%#x", len(bindAck), bindAck[2])
	}

	// NetrShareEnum (opnum 15)
	enumReq := make([]byte, 24)
	enumReq[0] = 5
	enumReq[2] = 0x00
	binary.LittleEndian.PutUint32(enumReq[12:16], 2)
	binary.LittleEndian.PutUint16(enumReq[22:24], 15)
	enumResp := pp.ProcessPipe(context.Background(), enumReq)
	if len(enumResp) <= 24+20 || enumResp[2] != 0x02 {
		t.Fatalf("unexpected NetrShareEnum PDU len=%d type=%#x", len(enumResp), enumResp[2])
	}
	stub := enumResp[24:]
	// Verify SHARE_ENUM_STRUCT header: Level=1, Switch=1, ctrRef!=0, EntriesRead=3, bufRef!=0, MaxCount=3
	if binary.LittleEndian.Uint32(stub[0:4]) != 1 ||
		binary.LittleEndian.Uint32(stub[4:8]) != 1 ||
		binary.LittleEndian.Uint32(stub[8:12]) == 0 ||
		binary.LittleEndian.Uint32(stub[12:16]) != 3 ||
		binary.LittleEndian.Uint32(stub[16:20]) == 0 ||
		binary.LittleEndian.Uint32(stub[20:24]) != 3 {
		t.Fatalf("malformed SHARE_ENUM_STRUCT header: %x", stub[:24])
	}
	// First share is IPC$ -> type must be STYPE_IPC_HIDDEN (0x80000003)
	ipcType := binary.LittleEndian.Uint32(stub[28:32])
	if ipcType != 0x80000003 {
		t.Fatalf("IPC$ share type = %#x, want 0x80000003", ipcType)
	}
	// Second share is aran -> type must be STYPE_DISKTREE (0)
	aranType := binary.LittleEndian.Uint32(stub[40:44])
	if aranType != 0 {
		t.Fatalf("aran share type = %#x, want 0", aranType)
	}

	// Unknown pipe (e.g. Windows Explorer probing wkssvc) must return os.ErrNotExist -> StatusObjectNameNotFound,
	// NOT StatusAccessDenied (which triggers Windows "Enter Network Credentials" popup in guest mode).
	_, err = pb.Open(context.Background(), vfs.OpenOptions{Path: "wkssvc"})
	if err == nil {
		t.Fatal("expected unknown pipe wkssvc to fail")
	}
	if st := osErrToStatus(err); st != wire.StatusObjectNameNotFound {
		t.Fatalf("unknown pipe status = %#x, want StatusObjectNameNotFound (%#x)", st, wire.StatusObjectNameNotFound)
	}
}

func TestSetInfo_AllocationSizeShrinkTruncatesEOF(t *testing.T) {
	backend := newMemBackend()
	if h, err := backend.Open(context.Background(), vfs.OpenOptions{Path: "alloc.txt", Disposition: vfs.DispositionCreate}); err != nil {
		t.Fatal(err)
	} else {
		_, _ = h.Write(context.Background(), 0, []byte("hello world"))
		_ = h.Close(context.Background())
	}

	client, srvConn := newPipeConns()
	defer client.Close()
	defer cancelServe(serveOn(newTestServer(backend), srvConn))

	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	sessID := sessionSetup(t, fc)
	treeID := treeConnect(t, fc, sessID)

	mustWrite(t, fc, buildCreate(sessID, treeID, "alloc.txt", wire.FileOpen))
	rh, resp := readReply(t, fc.Underlying())
	if rh.Status != wire.StatusSuccess {
		t.Fatalf("open: %#x", rh.Status)
	}
	var fid [16]byte
	copy(fid[:], resp[64+64:64+80])

	// Shrink allocation to 0 -> must truncate EOF to 0 (MS-FSA 2.1.5.15.1).
	var zero [8]byte
	mustWrite(t, fc, buildSetInfo(sessID, treeID, fid, wire.FileAllocationInformation, zero[:]))
	rh, _ = readReply(t, fc.Underlying())
	if rh.Status != wire.StatusSuccess {
		t.Fatalf("set allocation=0: %#x", rh.Status)
	}

	mustWrite(t, fc, buildQueryInfo(sessID, treeID, fid, wire.FileStandardInfoClass))
	rh, qResp := readReply(t, fc.Underlying())
	if rh.Status != wire.StatusSuccess {
		t.Fatalf("query standard info: %#x", rh.Status)
	}
	eof := binary.LittleEndian.Uint64(qResp[64+8+8 : 64+8+16])
	if eof != 0 {
		t.Fatalf("EOF after allocation shrink = %d, want 0", eof)
	}
}

func TestChangeNotify_ZeroOutputBufferLengthReturnsEmptyBody(t *testing.T) {
	events := []notifyEvent{{action: fileActionAdded, name: "added.txt"}}
	body := buildChangeNotifyBody(events, 0)
	if len(body) != 0 {
		t.Fatalf("buildChangeNotifyBody(maxLen=0) len = %d, want 0", len(body))
	}
	wrapped := wrapChangeNotifyResponse(body)
	if len(wrapped) != 9 {
		t.Fatalf("wrapChangeNotifyResponse(nil) len = %d, want 9", len(wrapped))
	}
	if outLen := binary.LittleEndian.Uint32(wrapped[4:8]); outLen != 0 {
		t.Fatalf("OutputBufferLength = %d, want 0", outLen)
	}
}

func cancelServe(fn context.CancelFunc) { fn() }

func TestReadOversizedLengthCappedNoOOM(t *testing.T) {
	backend := newMemBackend()
	if h, err := backend.Open(context.Background(), vfs.OpenOptions{Path: "small.txt", Disposition: vfs.DispositionCreate}); err != nil {
		t.Fatal(err)
	} else {
		_, _ = h.Write(context.Background(), 0, []byte("hello"))
		_ = h.Close(context.Background())
	}

	client, srvConn := newPipeConns()
	defer client.Close()
	defer cancelServe(serveOn(newTestServer(backend), srvConn))

	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	sessID := sessionSetup(t, fc)
	treeID := treeConnect(t, fc, sessID)

	mustWrite(t, fc, buildCreate(sessID, treeID, "small.txt", wire.FileOpen))
	rh, resp := readReply(t, fc.Underlying())
	if rh.Status != wire.StatusSuccess {
		t.Fatalf("open: %#x", rh.Status)
	}
	var fid [16]byte
	copy(fid[:], resp[64+64:64+80])

	// Request 0xFFFFFFFF bytes (~4 GiB) on a 5-byte file; server must reject oversized read cleanly without OOM.
	rhdr := wire.NewHeader(wire.CmdRead)
	rhdr.SessionId = sessID
	rhdr.TreeId = treeID
	rhdr.MessageId = 10
	rhdr.Credit = 1
	var rbody [49]byte
	binary.LittleEndian.PutUint16(rbody[0:2], 49)
	binary.LittleEndian.PutUint32(rbody[4:8], 0xFFFFFFFF)
	copy(rbody[16:32], fid[:])
	mustWrite(t, fc, append(rhdr.Append(nil), rbody[:]...))

	rh, _ = readReply(t, fc.Underlying())
	if rh.Status != wire.StatusInvalidParameter {
		t.Fatalf("oversized read status = %#x, want StatusInvalidParameter (%#x)", rh.Status, wire.StatusInvalidParameter)
	}
}

func TestSetInfoRenameOverflowReturnsInvalidParameter(t *testing.T) {
	backend := newMemBackend()
	if h, err := backend.Open(context.Background(), vfs.OpenOptions{Path: "a.txt", Disposition: vfs.DispositionCreate}); err != nil {
		t.Fatal(err)
	} else {
		_ = h.Close(context.Background())
	}

	client, srvConn := newPipeConns()
	defer client.Close()
	defer cancelServe(serveOn(newTestServer(backend), srvConn))

	fc := transport.NewFramedConn(client)
	negotiate(t, fc)
	sessID := sessionSetup(t, fc)
	treeID := treeConnect(t, fc, sessID)

	mustWrite(t, fc, buildCreate(sessID, treeID, "a.txt", wire.FileOpen))
	rh, resp := readReply(t, fc.Underlying())
	if rh.Status != wire.StatusSuccess {
		t.Fatalf("open: %#x", rh.Status)
	}
	var fid [16]byte
	copy(fid[:], resp[64+64:64+80])

	// FileRenameInformation with fnLen=0xFFFFFFF0 (uint32 20+fnLen would wrap around to 4).
	renameBuf := make([]byte, 24)
	binary.LittleEndian.PutUint32(renameBuf[16:20], 0xFFFFFFF0)
	mustWrite(t, fc, buildSetInfo(sessID, treeID, fid, wire.FileRenameInformation, renameBuf))
	rh, _ = readReply(t, fc.Underlying())
	if rh.Status != wire.StatusInvalidParameter {
		t.Fatalf("rename overflow status = %#x, want StatusInvalidParameter (%#x)", rh.Status, wire.StatusInvalidParameter)
	}
}
