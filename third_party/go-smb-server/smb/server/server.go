package server

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/auth"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/encryption"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/ntlmssp"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/signing"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/transport"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/vfs"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/wire"
)

const (
	defaultMaxTransact uint32 = 65536
	defaultMaxRead     uint32 = 1 << 20
	defaultMaxWrite    uint32 = 1 << 20
	defaultMaxCredits  uint32 = 8192
)

type Server struct {
	addr         string
	authFactory  auth.Factory
	shares       []vfs.Share
	hiddenShares []vfs.Share
	shareByName  map[string]vfs.Share
	shareAliases map[string]string
	dialect      uint16
	maxTransact  uint32
	maxRead      uint32
	maxWrite     uint32
	maxCredits   uint32
	requireEnc   bool
	log          *slog.Logger
	guid         [16]byte
	startTime    time.Time

	mu       sync.Mutex
	listener net.Listener
}

type Option func(*Server)

func WithAddr(addr string) Option { return func(s *Server) { s.addr = addr } }

func WithAuth(f auth.Factory) Option { return func(s *Server) { s.authFactory = f } }

func WithShares(shares ...vfs.Share) Option {
	return func(s *Server) { s.shares = append(s.shares, shares...) }
}

func WithHiddenShares(shares ...vfs.Share) Option {
	return func(s *Server) { s.hiddenShares = append(s.hiddenShares, shares...) }
}

func WithShareAlias(alias, target string) Option {
	return func(s *Server) {
		if s.shareAliases == nil {
			s.shareAliases = make(map[string]string)
		}
		s.shareAliases[strings.ToLower(strings.TrimSpace(alias))] = strings.ToLower(strings.TrimSpace(target))
	}
}

func WithLogger(l *slog.Logger) Option { return func(s *Server) { s.log = l } }

func WithMaxCredits(n uint32) Option { return func(s *Server) { s.maxCredits = n } }

func WithEncryptionRequired() Option { return func(s *Server) { s.requireEnc = true } }

func WithDialect(d uint16) Option { return func(s *Server) { s.dialect = d } }

func New(opts ...Option) (*Server, error) {
	s := &Server{
		addr:        ":445",
		dialect:     wire.DialectSMB302,
		maxTransact: defaultMaxTransact,
		maxRead:     defaultMaxRead,
		maxWrite:    defaultMaxWrite,
		maxCredits:  defaultMaxCredits,
		log:         slog.Default(),
		startTime:   time.Now().UTC(),
	}
	for _, opt := range opts {
		opt(s)
	}
	if len(s.shares) == 0 {
		return nil, errors.New("server: at least one share is required")
	}
	if s.authFactory == nil {
		s.authFactory = auth.AlwaysAllowFactory()
	}
	s.shareByName = make(map[string]vfs.Share, len(s.shares)+len(s.hiddenShares)+len(s.shareAliases))
	for _, sh := range s.shares {
		s.shareByName[strings.ToLower(sh.Name())] = sh
	}
	for _, sh := range s.hiddenShares {
		s.shareByName[strings.ToLower(sh.Name())] = sh
	}
	for alias, target := range s.shareAliases {
		if alias == "" {
			continue
		}
		if sh, ok := s.shareByName[target]; ok {
			s.shareByName[alias] = sh
		}
	}

	if _, ok := s.shareByName["ipc$"]; !ok {
		shareNames := make([][2]string, len(s.shares)+1)
		shareNames[0] = [2]string{"IPC$", "Remote IPC"}
		for i, sh := range s.shares {
			shareNames[i+1] = [2]string{sh.Name(), ""}
		}
		pb := vfs.NewPipeBackend()
		pb.Register("srvsvc", vfs.SrvsvcHandler(shareNames))
		ipcShare := vfs.NewDiskShare("IPC$", pb)
		s.shares = append(s.shares, ipcShare)
		s.shareByName["ipc$"] = ipcShare
	}

	if _, err := rand.Read(s.guid[:]); err != nil {
		return nil, fmt.Errorf("server: generate guid: %w", err)
	}
	return s, nil
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return fmt.Errorf("server: listen %s: %w", s.addr, err)
	}
	return s.Serve(ctx, ln)
}

func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.listener = nil
		s.mu.Unlock()
		_ = ln.Close()
	}()
	s.log.Info("smb server listening", "addr", ln.Addr().String())

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			return fmt.Errorf("server: accept: %w", err)
		}
		wg.Go(func() {
			s.serveConn(ctx, c)
		})
	}
}

func (s *Server) Shutdown() error {
	s.mu.Lock()
	ln := s.listener
	s.listener = nil
	s.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

type session struct {
	auth           auth.Authenticator
	identity       *auth.Identity
	authenticated  bool
	trees          map[uint32]*tree
	nextTreeID     uint32
	signingKey     []byte
	signingAlgo    signing.Algorithm
	requireSign    bool
	encryptionKey  []byte
	decryptionKey  []byte
	requireEncrypt bool
	encCCM         *encryption.AESCCM
	decCCM         *encryption.AESCCM
}

type tree struct {
	share   vfs.Share
	opens   map[[16]byte]*openHandle
	nextID  uint64
	locks   *lockMgrSet
	oplocks *oplockTable
}

type openHandle struct {
	h             vfs.Handle
	fileId        [16]byte
	path          string
	deletePending bool
	enumStarted   bool
	enumDone      bool
	enumOffset    int
	enumMu        sync.Mutex
}

type conn struct {
	srv           *Server
	fc            *transport.FramedConn
	log           *slog.Logger
	out           []byte
	sessions      map[uint64]*session
	nextSess      uint64
	creditBalance uint32
	dialect       uint16

	nextAsync    uint64
	pending      map[uint64]*pendingOp
	pendingByMsg map[uint64]*pendingOp
	pendingMu    sync.Mutex
	asyncResp    chan []byte

	preauthHash []byte
}

func (s *Server) serveConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	sha := sha512.New()
	sha.Write(nil)
	cn := &conn{
		srv:           s,
		fc:            transport.NewFramedConn(c),
		log:           s.log,
		sessions:      make(map[uint64]*session),
		creditBalance: 1,
		pending:       make(map[uint64]*pendingOp),
		pendingByMsg:  make(map[uint64]*pendingOp),
		asyncResp:     make(chan []byte, 64),
		preauthHash:   sha.Sum(nil),
	}
	defer cn.cleanup()

	for {
		if err := ctx.Err(); err != nil {
			return
		}
		cn.drainAsync()

		_ = cn.fc.Underlying().SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		msg, err := cn.fc.ReadMessage()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			if !errors.Is(err, net.ErrClosed) {
				cn.log.Debug("read error", "err", err)
			}
			return
		}
		_ = cn.fc.Underlying().SetReadDeadline(time.Time{})

		if len(msg) >= 35 && msg[0] == 0xFF && msg[1] == 'S' && msg[2] == 'M' && msg[3] == 'B' && msg[4] == 0x72 {
			cn.out = cn.out[:0]
			if cn.handleSMB1Negotiate(msg) {
				if err := cn.fc.WriteMessage(cn.out); err != nil {
					cn.log.Debug("write smb1 negotiate upgrade error", "err", err)
					return
				}
				continue
			}
			return
		}

		if len(msg) >= 4 && msg[0] == 0xFD {
			dec, dErr := cn.openTransform(msg)
			if dErr != nil {
				cn.log.Debug("decrypt error", "err", dErr)
				return
			}
			msg = dec
		} else if len(msg) >= wire.HeaderSize {
			sessID := binary.LittleEndian.Uint64(msg[40:48])
			if sess := cn.getSession(sessID); sess != nil && sess.requireEncrypt {
				cn.log.Debug("plaintext on encrypted session, dropping")
				return
			}
		}

		cn.out = cn.out[:0]
		cmdBefore := uint16(0)
		if len(msg) >= wire.HeaderSize {
			cmdBefore = binary.LittleEndian.Uint16(msg[12:14])
		}
		if cmdBefore == wire.CmdNegotiate || cmdBefore == wire.CmdSessionSetup {
			cn.updatePreauth(msg)
		}
		cn.handleMessage(connCtx, msg)
		if len(cn.out) > 0 {
			if sealed, ok := cn.maybeSealResponse(cn.out); ok {
				cn.out = sealed
			}
			if err := cn.fc.WriteMessage(cn.out); err != nil {
				cn.log.Debug("write error", "err", err)
				return
			}
		}
	}
}

func (c *conn) handleSMB1Negotiate(msg []byte) bool {
	// SMB1 header is 32 bytes, followed by WordCount(1), Words(2*WordCount), ByteCount(2), Dialects.
	if len(msg) < 35 {
		return false
	}
	wordCount := int(msg[32])
	bcOff := 33 + wordCount*2
	if bcOff+2 > len(msg) {
		return false
	}
	byteCount := int(binary.LittleEndian.Uint16(msg[bcOff : bcOff+2]))
	data := msg[bcOff+2:]
	if byteCount < len(data) {
		data = data[:byteCount]
	}
	hasWildcard := false
	hasSMB202 := false
	for i := 0; i < len(data); {
		if data[i] != 0x02 {
			i++
			continue
		}
		i++
		end := i
		for end < len(data) && data[end] != 0 {
			end++
		}
		d := string(data[i:end])
		switch d {
		case "SMB 2.???":
			hasWildcard = true
		case "SMB 2.002":
			hasSMB202 = true
		}
		i = end + 1
	}
	var dialect uint16
	switch {
	case hasWildcard:
		dialect = wire.DialectWildcard
	case hasSMB202:
		dialect = wire.DialectSMB202
		c.dialect = dialect
	default:
		return false
	}

	c.out = append(c.out, make([]byte, wire.HeaderSize)...)
	resp := wire.NegotiateResponse{
		SecurityMode:    wire.SigningEnabled,
		DialectRevision: dialect,
		ServerGuid:      c.srv.guid,
		Capabilities:    c.negotiateCapabilities(),
		MaxTransactSize: c.srv.maxTransact,
		MaxReadSize:     c.srv.maxRead,
		MaxWriteSize:    c.srv.maxWrite,
		SystemTime:      wire.TimeToFiletime(time.Now().UTC()),
		ServerStartTime: wire.TimeToFiletime(c.srv.startTime),
		SecurityBuffer:  ntlmssp.SPNEGONegTokenInit(),
	}
	c.out = resp.Append(c.out)
	hdr := wire.Header{
		Command:   wire.CmdNegotiate,
		Status:    wire.StatusSuccess,
		Credit:    1,
		Flags:     wire.FlagServerToRedir,
		MessageId: 0,
	}
	hdr.EncodeAt(c.out[:wire.HeaderSize])
	return true
}

func (c *conn) drainAsync() {
	for {
		select {
		case resp := <-c.asyncResp:
			if err := c.fc.WriteMessage(resp); err != nil {
				c.log.Debug("write async error", "err", err)
				return
			}
		default:
			return
		}
	}
}

func (c *conn) handleMessage(ctx context.Context, msg []byte) {
	type respEntry struct {
		start   int
		end     int
		sessID  uint64
		cmd     uint16
		preauth bool
	}

	off := 0
	first := true
	chainFailed := false
	lastStatus := uint32(wire.StatusSuccess)
	var lastSessionId uint64
	var lastTreeId uint32
	var lastFileId [16]byte
	prevRespStart := -1
	var entries []respEntry

	for off+wire.HeaderSize <= len(msg) {
		var hdr wire.Header
		if err := hdr.Parse(msg[off:]); err != nil {
			c.log.Debug("bad header in compound", "err", err)
			return
		}
		nextCmd := hdr.NextCommand
		subEnd := len(msg)
		if nextCmd != 0 {
			if int(nextCmd) < wire.HeaderSize || off+int(nextCmd) > len(msg) {
				c.log.Debug("bad NextCommand in compound", "next", nextCmd)
				return
			}
			subEnd = off + int(nextCmd)
		}
		sub := msg[off:subEnd]

		related := hdr.Flags&wire.FlagRelatedOps != 0 && !first
		if !related {
			chainFailed = false
		} else {
			if hdr.SessionId == ^uint64(0) {
				hdr.SessionId = lastSessionId
			}
			if hdr.TreeId == ^uint32(0) {
				hdr.TreeId = lastTreeId
			}
		}

		charge := uint32(hdr.CreditCharge)
		if c.creditBalance >= charge {
			c.creditBalance -= charge
		} else {
			c.creditBalance = 0
		}

		if sess := c.getSession(hdr.SessionId); sess != nil && sess.signingKey != nil {
			if hdr.Flags&wire.FlagSigned != 0 {
				ok, vErr := signing.Verify(sub, sess.signingKey, sess.signingAlgo)
				if vErr != nil || !ok {
					chainFailed = true
					lastStatus = wire.StatusAccessDenied
				}
			} else if sess.requireSign {
				chainFailed = true
				lastStatus = wire.StatusAccessDenied
			}
		}

		// Patch related FileId AFTER verifying the incoming signature over the unmodified sub-message.
		if related && !chainFailed {
			if fo := fileIdOffset(hdr.Command); fo >= 0 && fo+16 <= len(sub) {
				copy(sub[fo:fo+16], lastFileId[:])
			}
		}

		if prevRespStart >= 0 {
			for len(c.out)%8 != 0 {
				c.out = append(c.out, 0)
			}
			delta := uint32(len(c.out) - prevRespStart)
			binary.LittleEndian.PutUint32(c.out[prevRespStart+20:prevRespStart+24], delta)
			entries[len(entries)-1].end = len(c.out)
		}
		respStart := len(c.out)

		if hdr.Command == wire.CmdChangeNotify && !chainFailed {
			sess := c.getSession(hdr.SessionId)
			if sess == nil || !sess.authenticated {
				c.out = append(c.out, make([]byte, wire.HeaderSize)...)
				status := c.errBody(wire.StatusUserSessionDeleted)
				lastStatus = status
				chainFailed = true
				c.encodeResponseHeader(respStart, &hdr, status, related)
				entries = append(entries, respEntry{start: respStart, sessID: hdr.SessionId, cmd: hdr.Command})
				prevRespStart = respStart
				first = false
				if nextCmd == 0 {
					break
				}
				off += int(nextCmd)
				continue
			}
			trCN := sess.getTree(hdr.TreeId)
			status, pending := c.handleChangeNotify(ctx, sub, &hdr, trCN)
			if pending {
				entries = append(entries, respEntry{start: respStart, sessID: hdr.SessionId, cmd: hdr.Command})
				prevRespStart = respStart
				first = false
				if nextCmd == 0 {
					break
				}
				off += int(nextCmd)
				continue
			}
			c.out = append(c.out, make([]byte, wire.HeaderSize)...)
			status = c.errBody(status)
			lastStatus = status
			chainFailed = true
			c.encodeResponseHeader(respStart, &hdr, status, related)
			entries = append(entries, respEntry{start: respStart, sessID: hdr.SessionId, cmd: hdr.Command})
			prevRespStart = respStart
			first = false
			if nextCmd == 0 {
				break
			}
			off += int(nextCmd)
			continue
		}

		c.out = append(c.out, make([]byte, wire.HeaderSize)...)

		var status uint32
		switch {
		case chainFailed:
			status = c.errBody(lastStatus)
		case hdr.Command == wire.CmdCancel:
			status = c.handleCancel(sub, &hdr)
		default:
			status = c.dispatch(ctx, sub, &hdr, &lastFileId, related)
		}
		lastStatus = status
		if status != wire.StatusSuccess && status != wire.StatusMoreProcessingRequired {
			chainFailed = true
		} else {
			lastSessionId = hdr.SessionId
			lastTreeId = hdr.TreeId
		}

		c.encodeResponseHeader(respStart, &hdr, status, related)
		entries = append(entries, respEntry{
			start:   respStart,
			sessID:  hdr.SessionId,
			cmd:     hdr.Command,
			preauth: hdr.Command == wire.CmdNegotiate || hdr.Command == wire.CmdSessionSetup,
		})

		prevRespStart = respStart
		first = false
		if nextCmd == 0 {
			break
		}
		off += int(nextCmd)
	}

	if len(entries) > 0 {
		entries[len(entries)-1].end = len(c.out)
	}
	for _, e := range entries {
		subResp := c.out[e.start:e.end]
		if e.preauth {
			c.updatePreauth(subResp)
		}
		if sess := c.getSession(e.sessID); sess != nil && sess.signingKey != nil {
			encrypting := sess.requireEncrypt && e.cmd != wire.CmdNegotiate && e.cmd != wire.CmdSessionSetup
			if !encrypting {
				flags := binary.LittleEndian.Uint32(subResp[16:20]) | wire.FlagSigned
				binary.LittleEndian.PutUint32(subResp[16:20], flags)
				if err := signing.Sign(subResp, sess.signingKey, sess.signingAlgo); err != nil {
					c.log.Debug("sign response failed", "err", err)
				}
			}
		}
	}
}

func (c *conn) encodeResponseHeader(respStart int, hdr *wire.Header, status uint32, related bool) {
	grant := c.srv.maxCredits - c.creditBalance
	c.creditBalance += grant
	if grant > 0xFFFF {
		hdr.Credit = 0xFFFF
	} else {
		hdr.Credit = uint16(grant)
	}
	hdr.Flags |= wire.FlagServerToRedir
	if related {
		hdr.Flags |= wire.FlagRelatedOps
	} else {
		hdr.Flags &^= wire.FlagRelatedOps
	}
	hdr.Flags &^= wire.FlagAsyncCommand
	hdr.Flags &^= wire.FlagSigned
	hdr.NextCommand = 0
	hdr.Status = status
	hdr.Signature = [16]byte{}
	hdr.EncodeAt(c.out[respStart:])
}

func fileIdOffset(cmd uint16) int {
	switch cmd {
	case wire.CmdClose, wire.CmdFlush, wire.CmdQueryDirectory, wire.CmdLock, wire.CmdIoctl, wire.CmdChangeNotify:
		return 64 + 8
	case wire.CmdRead, wire.CmdWrite, wire.CmdSetInfo:
		return 64 + 16
	case wire.CmdQueryInfo:
		return 64 + 24
	default:
		return -1
	}
}

func (c *conn) getSession(id uint64) *session { return c.sessions[id] }

func (c *conn) cleanup() {
	c.pendingMu.Lock()
	for _, op := range c.pending {
		op.cancel()
	}
	c.pending = nil
	c.pendingByMsg = nil
	c.pendingMu.Unlock()

	for _, sess := range c.sessions {
		for _, tr := range sess.trees {
			c.closeAllOpens(tr)
		}
	}
}

func (c *conn) updatePreauth(msg []byte) {
	if len(c.preauthHash) == 0 {
		return
	}
	sha := sha512.New()
	sha.Write(c.preauthHash)
	sha.Write(msg)
	c.preauthHash = sha.Sum(nil)
}

func (s *session) getTree(id uint32) *tree { return s.trees[id] }
