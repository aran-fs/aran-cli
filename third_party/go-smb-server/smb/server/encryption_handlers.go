package server

import (
	"encoding/binary"
	"errors"

	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/encryption"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/wire"
)

func (c *conn) openTransform(transform []byte) ([]byte, uint64, error) {
	if len(transform) < encryption.TransformHeaderSize {
		return nil, 0, errors.New("server: transform shorter than header")
	}
	sessID := binary.LittleEndian.Uint64(transform[44:52])
	sess := c.getSession(sessID)
	if sess == nil || sess.decryptionKey == nil {
		return nil, 0, errors.New("server: no decryption key for session")
	}
	if sess.decCCM == nil {
		ccm, err := encryption.NewAESCCM(sess.decryptionKey)
		if err != nil {
			return nil, 0, err
		}
		sess.decCCM = ccm
	}
	plain, err := sess.decCCM.Open(transform)
	if err != nil {
		return nil, 0, err
	}
	return plain, sessID, nil
}

func (c *conn) maybeSealResponse(out []byte) ([]byte, bool, error) {
	if len(out) < wire.HeaderSize {
		return nil, false, nil
	}
	var targetSessID uint64
	var targetSess *session
	off := 0
	for off+wire.HeaderSize <= len(out) {
		sub := out[off:]
		cmd := binary.LittleEndian.Uint16(sub[12:14])
		nextCmd := binary.LittleEndian.Uint32(sub[20:24])
		if cmd != wire.CmdNegotiate && cmd != wire.CmdSessionSetup {
			sessID := binary.LittleEndian.Uint64(sub[40:48])
			if sess := c.getSession(sessID); sess != nil && sess.requireEncrypt {
				if targetSess != nil && targetSessID != sessID {
					return nil, false, errors.New("server: refusing to mix multiple encrypted sessions in one compound response")
				}
				targetSessID = sessID
				targetSess = sess
			}
		}
		if nextCmd == 0 {
			break
		}
		if int(nextCmd) < wire.HeaderSize || off+int(nextCmd) > len(out) {
			break
		}
		off += int(nextCmd)
	}
	if targetSess == nil {
		return nil, false, nil
	}
	if targetSess.encryptionKey == nil {
		return nil, false, errors.New("server: missing encryption key for encrypted session")
	}
	if targetSess.encCCM == nil {
		ccm, err := encryption.NewAESCCM(targetSess.encryptionKey)
		if err != nil {
			c.log.Debug("seal: new ccm", "err", err)
			return nil, false, err
		}
		targetSess.encCCM = ccm
	}
	sealed, err := targetSess.encCCM.Seal(out, targetSessID)
	if err != nil {
		c.log.Debug("seal response", "err", err)
		return nil, false, err
	}
	return sealed, true, nil
}

func (c *conn) negotiateCapabilities() uint32 {
	caps := wire.CapLargeMTU
	if c.srv.requireEnc {
		caps |= wire.CapEncryption
	}
	return caps
}
