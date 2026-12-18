package server

import (
	"context"
	"strings"

	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/vfs"
	"github.com/aran-fs/aran-cli/third_party/go-smb-server/smb/wire"
)

func (c *conn) handleQueryInfo(ctx context.Context, msg []byte, tr *tree) uint32 {
	var req wire.QueryInfoRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	oh, ok := tr.opens[req.FileId]
	if !ok {
		return c.errBody(wire.StatusInvalidHandle)
	}

	switch req.InfoType {
	case wire.InfoFile:
		fi, err := oh.h.Stat(ctx)
		if err != nil {
			return c.errBody(osErrToStatus(err))
		}
		basic := wire.FileBasicInformation{
			CreationTime:   wire.TimeToFiletime(fi.CreationTime),
			LastAccessTime: wire.TimeToFiletime(fi.LastAccess),
			LastWriteTime:  wire.TimeToFiletime(fi.LastWrite),
			ChangeTime:     wire.TimeToFiletime(fi.ChangeTime),
			FileAttributes: toFileAttributes(fi),
		}
		standard := wire.FileStandardInformation{
			AllocationSize: uint64(fi.Size),
			EndOfFile:      uint64(fi.Size),
			NumberOfLinks:  1,
			DeletePending:  boolToU8(oh.deletePending),
			Directory:      boolToU8(fi.IsDir),
		}
		var info []byte
		winPath := `\` + strings.ReplaceAll(strings.TrimPrefix(oh.path, "/"), "/", `\`)
		switch req.FileInfoClass {
		case wire.FileBasicInfoClass:
			info = basic.Append(nil)
		case wire.FileStandardInfoClass:
			info = standard.Append(nil)
		case wire.FileInternalInformation:
			info = make([]byte, 8)
		case wire.FileEaInformation:
			info = make([]byte, 4)
		case wire.FileAccessInformation:
			info = make([]byte, 4)
			put32LE(info, 0x001f01ff)
		case wire.FileNameInformation, wire.FileNormalizedNameInformation:
			nb := wire.UTF16ToBytes(winPath)
			info = make([]byte, 4+len(nb))
			put32LE(info[0:4], uint32(len(nb)))
			copy(info[4:], nb)
		case wire.FilePositionInformation:
			info = make([]byte, 8)
		case wire.FileModeInformation:
			info = make([]byte, 4)
		case wire.FileAlignmentInformation:
			info = make([]byte, 4)
		case wire.FileAllInformation:
			info = wire.FileAllInformationAppend(nil, basic, standard, winPath)
		case wire.FileStreamInformation:
			if fi.IsDir {
				info = nil
			} else {
				sn := wire.UTF16ToBytes("::$DATA")
				info = make([]byte, 24+len(sn))
				put32LE(info[4:8], uint32(len(sn)))
				putLE64(info[8:16], uint64(fi.Size))
				putLE64(info[16:24], uint64(fi.Size))
				copy(info[24:], sn)
			}
		case wire.FileCompressionInformation:
			info = make([]byte, 16)
			putLE64(info[0:8], uint64(fi.Size))
		case wire.FileNetworkOpenInformation:
			info = networkOpenInfo(basic, fi.Size)
		case wire.FileAttributeTagInformation:
			info = make([]byte, 8)
			put32LE(info[0:4], basic.FileAttributes)
		case wire.FileIdInformation:
			info = make([]byte, 24)
			putLE64(info[0:8], 0x4152414E)
			copy(info[8:24], oh.fileId[:])
		default:
			return c.errBody(wire.StatusNotSupported)
		}
		if uint32(len(info)) > req.OutputBufferLength {
			info = info[:req.OutputBufferLength]
		}
		c.out = wire.QueryInfoResponseAppend(c.out, info)
		return wire.StatusSuccess

	case wire.InfoFilesystem:
		info := c.filesystemInfo(req.FileInfoClass)
		if info == nil {
			return c.errBody(wire.StatusNotSupported)
		}
		if uint32(len(info)) > req.OutputBufferLength {
			info = info[:req.OutputBufferLength]
		}
		c.out = wire.QueryInfoResponseAppend(c.out, info)
		return wire.StatusSuccess

	default:
		return c.errBody(wire.StatusNotSupported)
	}
}

func put32LE(b []byte, v uint32) {
	b[0], b[1], b[2], b[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
}

func networkOpenInfo(basic wire.FileBasicInformation, size int64) []byte {
	out := make([]byte, 56)
	putLE64(out[0:8], basic.CreationTime)
	putLE64(out[8:16], basic.LastAccessTime)
	putLE64(out[16:24], basic.LastWriteTime)
	putLE64(out[24:32], basic.ChangeTime)
	putLE64(out[32:40], uint64(size))
	putLE64(out[40:48], uint64(size))
	put32LE(out[48:52], basic.FileAttributes)
	return out
}

func (c *conn) filesystemInfo(class uint8) []byte {
	switch class {
	case wire.FileFsAttributeInformation:
		name := wire.UTF16ToBytes("NTFS")
		out := make([]byte, 12+len(name))
		// FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK | FILE_PERSISTENT_ACLS
		put32LE(out[0:4], 0x00000006)
		put32LE(out[4:8], 255)
		put32LE(out[8:12], uint32(len(name)))
		copy(out[12:], name)
		return out
	case wire.FileFsSizeInformation:
		out := make([]byte, 24)
		// 1 TiB total, 512 GiB free (in 4 KiB allocation units: 8 sectors * 512 bytes)
		put64LE(out[0:8], 1<<28)
		put64LE(out[8:16], 1<<27)
		put32LE(out[16:20], 8)
		put32LE(out[20:24], 512)
		return out
	case wire.FileFsFullSizeInformation:
		out := make([]byte, 32)
		put64LE(out[0:8], 1<<28)  // TotalAllocationUnits
		put64LE(out[8:16], 1<<27) // CallerAvailableAllocationUnits
		put64LE(out[16:24], 1<<27) // ActualAvailableAllocationUnits
		put32LE(out[24:28], 8)    // SectorsPerAllocationUnit
		put32LE(out[28:32], 512)  // BytesPerSector
		return out
	case wire.FileFsDeviceInformation:
		out := make([]byte, 8)
		put32LE(out[0:4], 0x00000007) // FILE_DEVICE_DISK
		put32LE(out[4:8], 0x00000020) // FILE_DEVICE_IS_MOUNTED
		return out
	case wire.FileFsVolumeInformation:
		label := wire.UTF16ToBytes("Aran")
		out := make([]byte, 18+len(label))
		put64LE(out[0:8], wire.TimeToFiletime(c.srv.startTime))
		put32LE(out[8:12], 0x4152414E)
		put32LE(out[12:16], uint32(len(label)))
		out[16] = 0 // SupportsObjects
		out[17] = 0 // Reserved
		copy(out[18:], label)
		return out
	case wire.FileFsObjectIdInformation:
		return make([]byte, 64)
	case wire.FileFsSectorSizeInformation:
		out := make([]byte, 28)
		put32LE(out[0:4], 512)  // LogicalBytesPerSector
		put32LE(out[4:8], 4096) // PhysicalBytesPerSectorForAtomicity
		put32LE(out[8:12], 4096) // PhysicalBytesPerSectorForPerformance
		put32LE(out[12:16], 4096) // FileSystemEffectivePhysicalBytesPerSectorForAtomicity
		return out
	default:
		return nil
	}
}

func (c *conn) handleSetInfo(ctx context.Context, msg []byte, tr *tree) uint32 {
	var req wire.SetInfoRequest
	if err := req.Parse(msg); err != nil {
		return c.errBody(wire.StatusInvalidParameter)
	}
	oh, ok := tr.opens[req.FileId]
	if !ok {
		return c.errBody(wire.StatusInvalidHandle)
	}

	if req.InfoType == wire.InfoFile {
		switch req.FileInfoClass {
		case wire.FileDispositionInformation:
			if len(req.Buffer) < 1 {
				return c.errBody(wire.StatusInvalidParameter)
			}
			oh.deletePending = req.Buffer[0] != 0

		case wire.FileBasicInfoClass:
			var bi wire.FileBasicInformation
			if err := bi.Parse(req.Buffer); err != nil {
				return c.errBody(wire.StatusInvalidParameter)
			}
			if si, ok := oh.h.(vfs.SetInfoer); ok {
				var req vfs.SetInfoRequest
				if bi.CreationTime != 0 {
					t := wire.FiletimeToTime(bi.CreationTime)
					req.CreationTime = &t
				}
				if bi.LastAccessTime != 0 {
					t := wire.FiletimeToTime(bi.LastAccessTime)
					req.LastAccessTime = &t
				}
				if bi.LastWriteTime != 0 {
					t := wire.FiletimeToTime(bi.LastWriteTime)
					req.LastWriteTime = &t
				}
				if bi.ChangeTime != 0 {
					t := wire.FiletimeToTime(bi.ChangeTime)
					req.ChangeTime = &t
				}
				if bi.FileAttributes != 0 {
					req.Attributes = &bi.FileAttributes
				}
				if err := si.SetInfo(ctx, &req); err != nil {
					return c.errBody(osErrToStatus(err))
				}
			}

		case wire.FileAllocationInformation:
			if len(req.Buffer) < 8 {
				return c.errBody(wire.StatusInvalidParameter)
			}
			allocSize := readLE64(req.Buffer[0:8])
			if allocSize < 0 {
				return c.errBody(wire.StatusInvalidParameter)
			}
			fi, err := oh.h.Stat(ctx)
			if err != nil {
				return c.errBody(osErrToStatus(err))
			}
			// Per MS-FSA 2.1.5.15.1, shrinking allocation truncates EndOfFile.
			if !fi.IsDir && allocSize < fi.Size {
				si, ok := oh.h.(vfs.SetInfoer)
				if !ok {
					return c.errBody(wire.StatusNotSupported)
				}
				if err := si.SetInfo(ctx, &vfs.SetInfoRequest{EndOfFile: &allocSize}); err != nil {
					return c.errBody(osErrToStatus(err))
				}
			}

		case wire.FileEndOfFileInformation:
			if len(req.Buffer) < 8 {
				return c.errBody(wire.StatusInvalidParameter)
			}
			newSize := readLE64(req.Buffer[0:8])
			if newSize < 0 {
				return c.errBody(wire.StatusInvalidParameter)
			}
			if si, ok := oh.h.(vfs.SetInfoer); ok {
				if err := si.SetInfo(ctx, &vfs.SetInfoRequest{EndOfFile: &newSize}); err != nil {
					return c.errBody(osErrToStatus(err))
				}
			}

		case wire.FileRenameInformation:
			if len(req.Buffer) < 20 {
				return c.errBody(wire.StatusInvalidParameter)
			}
			replaceIfExist := req.Buffer[0] != 0
			fnLen := le32(req.Buffer[16:20])
			if uint64(fnLen) > uint64(len(req.Buffer)-20) {
				return c.errBody(wire.StatusInvalidParameter)
			}
			newName := wire.UTF16FromBytes(req.Buffer[20 : 20+int(fnLen)])
			if rn, ok := oh.h.(vfs.Renamer); ok {
				if err := rn.Rename(ctx, newName, replaceIfExist); err != nil {
					return c.errBody(osErrToStatus(err))
				}
				oldKey := oh.path
				newKey := normalizeSMBKey(newName)
				if oldKey != newKey {
					if tr.locks != nil {
						tr.locks.releaseFile(oldKey, req.FileId)
					}
					if tr.oplocks != nil {
						tr.oplocks.release(oldKey)
					}
					oh.path = newKey
				}
			} else {
				return c.errBody(wire.StatusNotSupported)
			}

		default:
			return c.errBody(wire.StatusNotSupported)
		}
		c.out = wire.SetInfoResponseAppend(c.out)
		return wire.StatusSuccess
	}
	return c.errBody(wire.StatusNotSupported)
}

func (c *conn) handleFlush(_ context.Context, _ []byte, _ *tree) uint32 {
	c.out = wire.FlushResponseAppend(c.out)
	return wire.StatusSuccess
}

func boolToU8(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

func put64LE(dst []byte, v uint64) {
	for i := range 8 {
		dst[i] = byte(v >> (8 * i))
	}
}

func putLE64(dst []byte, v uint64) {
	for i := range 8 {
		dst[i] = byte(v >> (8 * i))
	}
}

func readLE64(b []byte) int64 {
	return int64(uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56)
}
