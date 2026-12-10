package ntlmssp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/auth"
)

type CredentialLookup interface {
	LookupNTOWFv2(ctx context.Context, domain, user string) (key []byte, err error)
}

var ErrUnknownUser = errors.New("ntlmssp: unknown user")

type ServerAuthenticator struct {
	lookup CredentialLookup

	stage      int
	useSPNEGO  bool
	challenge  [8]byte
	targetName string
	negotiate  []byte

	domain string
	user   string
}

func NewServer(lookup CredentialLookup, serverName string) auth.Factory {
	return func() auth.Authenticator {
		return &ServerAuthenticator{lookup: lookup, targetName: serverName}
	}
}

// GuestServerAuthenticator performs a Windows-compatible SPNEGO/NTLMSSP handshake
// while accepting any credentials (including anonymous/guest) without password verification.
type GuestServerAuthenticator struct {
	stage      int
	useSPNEGO  bool
	challenge  [8]byte
	targetName string
}

func NewGuestServer(serverName string) auth.Factory {
	return func() auth.Authenticator {
		return &GuestServerAuthenticator{targetName: serverName}
	}
}

func (g *GuestServerAuthenticator) Accept(_ context.Context, token []byte) (auth.AcceptResult, error) {
	// Clients that send an empty security buffer (non-SPNEGO anonymous) succeed immediately.
	if len(token) == 0 && g.stage == 0 {
		g.stage = 2
		return auth.AcceptResult{Identity: &auth.Identity{Username: "guest"}}, nil
	}
	rawInput := isNTLMSSP(token)
	if g.stage == 0 {
		g.useSPNEGO = !rawInput
	}
	msg, err := UnwrapSPNEGOToken(token)
	if err != nil {
		// Fallback: accept as guest if client sent a non-NTLMSSP anonymous token.
		g.stage = 2
		var acceptToken []byte
		if g.useSPNEGO {
			acceptToken, _ = WrapSPNEGOAccept()
		}
		return auth.AcceptResult{Identity: &auth.Identity{Username: "guest"}, OutputToken: acceptToken}, nil
	}
	switch g.stage {
	case 0:
		if _, err := ParseNegotiateMessage(msg); err != nil {
			// If client jumped straight to authenticate or another token, accept as guest.
			g.stage = 2
			var acceptToken []byte
			if g.useSPNEGO {
				acceptToken, _ = WrapSPNEGOAccept()
			}
			return auth.AcceptResult{Identity: &auth.Identity{Username: "guest"}, OutputToken: acceptToken}, nil
		}
		if _, err := rand.Read(g.challenge[:]); err != nil {
			return auth.AcceptResult{}, fmt.Errorf("ntlmssp: generate challenge: %w", err)
		}
		g.stage = 1
		resp := &ChallengeMessage{
			Flags:           serverChallengeFlags,
			ServerChallenge: g.challenge,
			TargetName:      g.targetName,
			TargetInfo:      buildTargetInfo(g.targetName),
		}
		body, err := resp.Marshal()
		if err != nil {
			return auth.AcceptResult{}, err
		}
		out := body
		if g.useSPNEGO {
			out, err = WrapSPNEGOChallenge(body)
			if err != nil {
				return auth.AcceptResult{}, err
			}
		}
		return auth.AcceptResult{OutputToken: out}, nil
	case 1:
		g.stage = 2
		var acceptToken []byte
		if g.useSPNEGO {
			var err error
			acceptToken, err = WrapSPNEGOAccept()
			if err != nil {
				return auth.AcceptResult{}, fmt.Errorf("ntlmssp: wrap accept: %w", err)
			}
		}
		return auth.AcceptResult{
			Identity:    &auth.Identity{Username: "guest"},
			OutputToken: acceptToken,
		}, nil
	default:
		return auth.AcceptResult{}, errors.New("ntlmssp: handshake already complete")
	}
}

func (s *ServerAuthenticator) Accept(ctx context.Context, token []byte) (auth.AcceptResult, error) {
	if s.stage == 0 {
		s.useSPNEGO = !isNTLMSSP(token)
	}
	msg, err := UnwrapSPNEGOToken(token)
	if err != nil {
		return auth.AcceptResult{}, fmt.Errorf("ntlmssp: unwrap spnego: %w", err)
	}

	switch s.stage {
	case 0:
		return s.handleNegotiate(msg)
	case 1:
		return s.handleAuthenticate(ctx, msg)
	default:
		return auth.AcceptResult{}, errors.New("ntlmssp: handshake already complete")
	}
}

func (s *ServerAuthenticator) handleNegotiate(msg []byte) (auth.AcceptResult, error) {
	if _, err := ParseNegotiateMessage(msg); err != nil {
		return auth.AcceptResult{}, fmt.Errorf("ntlmssp: parse negotiate: %w", err)
	}
	if _, err := rand.Read(s.challenge[:]); err != nil {
		return auth.AcceptResult{}, fmt.Errorf("ntlmssp: generate challenge: %w", err)
	}
	s.negotiate = append([]byte(nil), msg...)
	s.stage = 1

	resp := &ChallengeMessage{
		Flags:           serverChallengeFlags,
		ServerChallenge: s.challenge,
		TargetName:      s.targetName,
		TargetInfo:      buildTargetInfo(s.targetName),
	}
	body, err := resp.Marshal()
	if err != nil {
		return auth.AcceptResult{}, err
	}
	out := body
	if s.useSPNEGO {
		out, err = WrapSPNEGOChallenge(body)
		if err != nil {
			return auth.AcceptResult{}, err
		}
	}
	return auth.AcceptResult{OutputToken: out}, nil
}

func (s *ServerAuthenticator) handleAuthenticate(ctx context.Context, msg []byte) (auth.AcceptResult, error) {
	am, err := ParseAuthenticateMessage(msg)
	if err != nil {
		return auth.AcceptResult{}, fmt.Errorf("ntlmssp: parse authenticate: %w", err)
	}
	s.domain = UTF16String(am.DomainName)
	s.user = UTF16String(am.UserName)

	if len(am.NtChallengeResponse) < 16 {
		return auth.AcceptResult{}, auth.ErrLogonFailed
	}

	key, err := s.lookup.LookupNTOWFv2(ctx, s.domain, s.user)
	if err != nil {
		return auth.AcceptResult{}, auth.ErrLogonFailed
	}

	proof := ComputeNTProofStr(key, s.challenge[:], am.NtChallengeResponse)
	if !ctEqual(proof, am.NtChallengeResponse[:16]) {
		return auth.AcceptResult{}, auth.ErrLogonFailed
	}

	sessionKey := SessionBaseKey(key, proof)
	if am.Flags&FlagNegotiateKeyExch != 0 && len(am.EncryptedSessionKey) == 16 {
		sessionKey = rc4Decrypt(sessionKey, am.EncryptedSessionKey)
	}

	s.stage = 2
	ident := &auth.Identity{
		Username: s.user,
		Domain:   s.domain,
	}
	var acceptToken []byte
	if s.useSPNEGO {
		acceptToken, err = WrapSPNEGOAccept()
		if err != nil {
			return auth.AcceptResult{}, fmt.Errorf("ntlmssp: wrap accept: %w", err)
		}
	}
	return auth.AcceptResult{Identity: ident, SessionKey: sessionKey, OutputToken: acceptToken}, nil
}

// AV_PAIR attribute IDs (MS-NLMP section 2.2.2.1).
const (
	avEOL        uint16 = 0x00
	avNbCompName uint16 = 0x01
	avNbDomName  uint16 = 0x02
	avDnsComp    uint16 = 0x03
	avDnsDom     uint16 = 0x04
	avTimestamp  uint16 = 0x07
)

// buildTargetInfo constructs the CHALLENGE_MESSAGE TargetInfo payload: a list
// of AV_PAIRs the client folds into its NTLMv2 response, terminated by
// MsvAvEOL. We include the server (NetBIOS computer) name so the client can
// compute a conformant response.
func buildTargetInfo(serverName string) []byte {
	if serverName == "" {
		serverName = "ARAN"
	}
	name := []byte(toUTF16LE(serverName))
	var ts [8]byte
	// Windows FILETIME: 100-ns intervals since 1601-01-01 UTC
	const epochFiletime = uint64(116_444_736_000_000_000)
	now := time.Now().UTC()
	ft := epochFiletime + uint64(now.Unix())*10_000_000 + uint64(now.Nanosecond())/100
	binary.LittleEndian.PutUint64(ts[:], ft)

	var out []byte
	out = appendAV(out, avNbDomName, name)
	out = appendAV(out, avNbCompName, name)
	out = appendAV(out, avDnsDom, name)
	out = appendAV(out, avDnsComp, name)
	out = appendAV(out, avTimestamp, ts[:])
	out = appendAV(out, avEOL, nil)
	return out
}

// appendAV encodes one AV_PAIR: AvId(2) + AvLen(2) + Value.
func appendAV(out []byte, id uint16, value []byte) []byte {
	out = append(out, byte(id), byte(id>>8))
	out = append(out, byte(len(value)), byte(len(value)>>8))
	return append(out, value...)
}
