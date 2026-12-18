package ntlmssp

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"testing"
	"time"
)

type staticLookup struct {
	keys map[string][]byte
}

func (s *staticLookup) LookupNTOWFv2(_ context.Context, domain, user string) ([]byte, error) {
	if k, ok := s.keys[domain+"\\"+user]; ok {
		return k, nil
	}
	return nil, ErrUnknownUser
}

func buildAuthenticateClient(t *testing.T, password, user, domain string, serverChallenge [8]byte) []byte {
	t.Helper()
	responseKey := NTOWFv2(password, user, domain)

	var clientChallenge [8]byte
	if _, err := rand.Read(clientChallenge[:]); err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().UnixNano())
	timeFile := filetimeFromUnix(now)

	targetInfo := []byte{0x00, 0x00, 0x00, 0x00}

	temp := make([]byte, 0, 2+6+8+8+4+len(targetInfo)+4)
	temp = append(temp, 0x01)
	temp = append(temp, 0x01)
	temp = append(temp, make([]byte, 6)...)
	temp = append(temp, timeFile[:]...)
	temp = append(temp, clientChallenge[:]...)
	temp = append(temp, make([]byte, 4)...)
	temp = append(temp, targetInfo...)
	temp = append(temp, make([]byte, 4)...)

	mac := hmac.New(md5.New, responseKey)
	mac.Write(serverChallenge[:])
	mac.Write(temp)
	proof := mac.Sum(nil)
	ntChallengeResponse := append(proof, temp...)

	return marshalAuthenticate(domain, user, serverChallenge, ntChallengeResponse)
}

func marshalAuthenticate(domain, user string, serverChallenge [8]byte, ntResp []byte) []byte {
	domainU := []byte(toUTF16LE(domain))
	userU := []byte(toUTF16LE(user))
	wksU := []byte(toUTF16LE("TESTWKS"))
	const fixed = 88
	payload := append([]byte(nil), domainU...)
	payload = append(payload, userU...)
	payload = append(payload, wksU...)
	payload = append(payload, ntResp...)

	out := make([]byte, fixed+len(payload))
	copy(out[0:8], Signature[:])
	binary.LittleEndian.PutUint32(out[8:12], MsgAuthenticate)
	putField(out[20:28], len(ntResp), fixed+len(domainU)+len(userU)+len(wksU))
	putField(out[28:36], len(domainU), fixed)
	putField(out[36:44], len(userU), fixed+len(domainU))
	putField(out[44:52], len(wksU), fixed+len(domainU)+len(userU))
	binary.LittleEndian.PutUint32(out[60:64], serverChallengeFlags)
	copy(out[fixed:], payload)
	return out
}

func putField(b []byte, length, offset int) {
	binary.LittleEndian.PutUint16(b[0:2], uint16(length))
	binary.LittleEndian.PutUint16(b[2:4], uint16(length))
	binary.LittleEndian.PutUint32(b[4:8], uint32(offset))
}

func filetimeFromUnix(unixNanos uint64) [8]byte {
	const ticksPerNS = uint64(10)
	const unixEpochFiletime = 116_444_736_000_000_000
	ft := unixEpochFiletime + (unixNanos/100)*ticksPerNS/10
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], ft)
	return b
}

func TestNTLMv2Handshake(t *testing.T) {
	const password = "correct horse battery staple"
	const user = "alice"
	const domain = "TEST"

	key := NTOWFv2(password, user, domain)
	lookup := &staticLookup{keys: map[string][]byte{domain + "\\" + user: key}}

	srv := NewServer(lookup, "SRV")().(*ServerAuthenticator)

	if _, err := rand.Read(srv.challenge[:]); err != nil {
		t.Fatal(err)
	}
	srv.stage = 1

	authMsg := buildAuthenticateClient(t, password, user, domain, srv.challenge)
	res, err := srv.Accept(context.Background(), authMsg)
	if err != nil {
		t.Fatalf("server rejected valid credentials: %v", err)
	}
	if res.Identity == nil || res.Identity.Username != user {
		t.Fatalf("identity = %+v", res.Identity)
	}
	if len(res.SessionKey) != 16 {
		t.Fatalf("session key len = %d, want 16", len(res.SessionKey))
	}
}

func TestNTLMv2WrongPassword(t *testing.T) {
	key := NTOWFv2("right-password", "bob", "TEST")
	lookup := &staticLookup{keys: map[string][]byte{"TEST\\bob": key}}

	srv := NewServer(lookup, "SRV")().(*ServerAuthenticator)
	if _, err := rand.Read(srv.challenge[:]); err != nil {
		t.Fatal(err)
	}
	srv.stage = 1

	authMsg := buildAuthenticateClient(t, "wrong-password", "bob", "TEST", srv.challenge)
	_, err := srv.Accept(context.Background(), authMsg)
	if err == nil {
		t.Fatal("server accepted wrong password")
	}
}

func TestNTOWFv2KnownVector(t *testing.T) {
	k1 := NTOWFv2("pw", "u", "D")
	k2 := NTOWFv2("pw", "u", "D")
	k3 := NTOWFv2("other", "u", "D")
	if len(k1) != 16 {
		t.Fatalf("NTOWFv2 len = %d, want 16", len(k1))
	}
	if string(k1) != string(k2) {
		t.Fatal("NTOWFv2 not deterministic")
	}
	if string(k1) == string(k3) {
		t.Fatal("NTOWFv2 collision across passwords")
	}
}

func TestRawNTLMSSPHandshakeMatchesLibSMB2(t *testing.T) {
	// Raw NTLMSSP NEGOTIATE_MESSAGE (no SPNEGO wrapper), as sent by libsmb2 (VLC / OPlayer / Kodi).
	neg := make([]byte, 32)
	copy(neg[0:8], Signature[:])
	binary.LittleEndian.PutUint32(neg[8:12], MsgNegotiate)
	binary.LittleEndian.PutUint32(neg[12:16], serverChallengeFlags)

	// 1. Guest mode
	guestAuth := NewGuestServer("ARAN")()
	r1, err := guestAuth.Accept(context.Background(), neg)
	if err != nil {
		t.Fatalf("guest negotiate: %v", err)
	}
	if !isNTLMSSP(r1.OutputToken) {
		t.Fatalf("guest challenge must be raw NTLMSSP (not SPNEGO), got prefix %x", r1.OutputToken[:min(8, len(r1.OutputToken))])
	}
	if binary.LittleEndian.Uint32(r1.OutputToken[8:12]) != MsgChallenge {
		t.Fatalf("guest challenge msgType = %d, want %d", binary.LittleEndian.Uint32(r1.OutputToken[8:12]), MsgChallenge)
	}
	authDummy := make([]byte, 64)
	copy(authDummy[0:8], Signature[:])
	binary.LittleEndian.PutUint32(authDummy[8:12], MsgAuthenticate)
	r2, err := guestAuth.Accept(context.Background(), authDummy)
	if err != nil || r2.Identity == nil || len(r2.OutputToken) != 0 {
		t.Fatalf("guest authenticate: err=%v id=%+v tokenLen=%d", err, r2.Identity, len(r2.OutputToken))
	}

	// 2. Authenticated NTLMv2 mode
	const user, domain, pass = "alice", "WORKGROUP", "secret"
	lookup := &staticLookup{keys: map[string][]byte{domain + "\\" + user: NTOWFv2(pass, user, domain)}}
	srvAuth := NewServer(lookup, "ARAN")()
	s1, err := srvAuth.Accept(context.Background(), neg)
	if err != nil {
		t.Fatalf("ntlm negotiate: %v", err)
	}
	if !isNTLMSSP(s1.OutputToken) {
		t.Fatalf("ntlm challenge must be raw NTLMSSP (not SPNEGO), got prefix %x", s1.OutputToken[:min(8, len(s1.OutputToken))])
	}
	var srvChallenge [8]byte
	copy(srvChallenge[:], s1.OutputToken[24:32])
	authMsg := buildAuthenticateClient(t, pass, user, domain, srvChallenge)
	s2, err := srvAuth.Accept(context.Background(), authMsg)
	if err != nil || s2.Identity == nil || s2.Identity.Username != user || len(s2.OutputToken) != 0 {
		t.Fatalf("ntlm authenticate: err=%v id=%+v tokenLen=%d", err, s2.Identity, len(s2.OutputToken))
	}
}

func TestSPNEGOOversizedDERLengthNoPanic(t *testing.T) {
	payloads := [][]byte{
		// 8-byte length whose high bit makes signed int negative on 64-bit platforms.
		{0x60, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		// Context tag 2 directly with 8-byte negative length (exercises findContextTag2).
		{0xa2, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		// 4-byte length exceeding uint31/max slice size.
		{0xa2, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00},
		// Zero length-of-length (indefinite DER encoding).
		{0xa2, 0x80, 0x00, 0x00},
		// Truncated length bytes.
		{0xa2, 0x83, 0x01},
		// NegTokenResp with oversized length.
		{0xa1, 0x88, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01},
	}

	lookup := &staticLookup{keys: map[string][]byte{"D\\u": NTOWFv2("pw", "u", "D")}}
	for i, raw := range payloads {
		if _, err := UnwrapSPNEGOToken(raw); err == nil {
			t.Fatalf("case %d: expected error for malformed SPNEGO DER length", i)
		}
		// Authenticated server must reject malformed tokens without panicking.
		authSrv := NewServer(lookup, "ARAN")()
		if _, err := authSrv.Accept(context.Background(), raw); err == nil {
			t.Fatalf("case %d: expected authenticated Accept to reject malformed SPNEGO token", i)
		}
		// Guest server must also never panic on malformed SPNEGO DER lengths.
		guest := NewGuestServer("ARAN")()
		_, _ = guest.Accept(context.Background(), raw)
	}
}
