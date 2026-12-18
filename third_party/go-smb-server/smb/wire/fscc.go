package wire

import (
	"encoding/binary"
	"unicode/utf16"
)

func UTF16FromBytes(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u := make([]uint16, n)
	for i := range n {
		u[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u))
}

func UTF16ToBytes(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		out[i*2] = byte(v)
		out[i*2+1] = byte(v >> 8)
	}
	return out
}

const (
	FileDirInfoMinSize         = 64
	FileFullDirInfoMinSize     = 68
	FileBothDirInfoMinSize     = 94
	FileNamesInfoMinSize       = 12
	FileIdBothDirInfoMinSize   = 104
	FileIdFullDirInfoMinSize   = 80
)

const (
	FileDirectoryInformation       = 0x01
	FileFullDirectoryInformation   = 0x02
	FileBothDirectoryInformation   = 0x03
	FileNamesInformation           = 0x0C
	FileIdBothDirectoryInformation = 0x25
	FileIdFullDirectoryInformation = 0x26
)

const (
	fileDirInfoFixed       = 64
	fileFullDirInfoFixed   = 68
	fileBothDirInfoFixed   = 94
	fileNamesInfoFixed     = 12
	fileIdBothDirInfoFixed = 104
	fileIdFullDirInfoFixed = 80
)

type FileInfo struct {
	Name           string
	EndOfFile      uint64
	AllocationSize uint64
	FileAttributes uint32
	CreationTime   uint64
	LastAccessTime uint64
	LastWriteTime  uint64
	ChangeTime     uint64
}

func AppendFileDirInfo(dst []byte, fi FileInfo) (out []byte, entryStart int) {
	name := UTF16ToBytes(fi.Name)
	entryStart = len(dst)
	out = append(dst, make([]byte, fileDirInfoFixed)...)
	out = append(out, name...)
	b := out[entryStart:]
	put32(b[0:4], 0)
	put32(b[4:8], 0)
	put64(b[8:16], fi.CreationTime)
	put64(b[16:24], fi.LastAccessTime)
	put64(b[24:32], fi.LastWriteTime)
	put64(b[32:40], fi.ChangeTime)
	put64(b[40:48], fi.EndOfFile)
	put64(b[48:56], fi.AllocationSize)
	put32(b[56:60], fi.FileAttributes)
	put32(b[60:64], uint32(len(name)))
	pad := (8 - len(out[entryStart:])%8) % 8
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
	}
	return out, entryStart
}

func AppendFileFullDirInfo(dst []byte, fi FileInfo) (out []byte, entryStart int) {
	name := UTF16ToBytes(fi.Name)
	entryStart = len(dst)
	out = append(dst, make([]byte, fileFullDirInfoFixed)...)
	out = append(out, name...)
	b := out[entryStart:]
	put64(b[8:16], fi.CreationTime)
	put64(b[16:24], fi.LastAccessTime)
	put64(b[24:32], fi.LastWriteTime)
	put64(b[32:40], fi.ChangeTime)
	put64(b[40:48], fi.EndOfFile)
	put64(b[48:56], fi.AllocationSize)
	put32(b[56:60], fi.FileAttributes)
	put32(b[60:64], uint32(len(name)))
	put32(b[64:68], 0) // EaSize
	pad := (8 - len(out[entryStart:])%8) % 8
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
	}
	return out, entryStart
}

func AppendFileBothDirInfo(dst []byte, fi FileInfo) (out []byte, entryStart int) {
	name := UTF16ToBytes(fi.Name)
	entryStart = len(dst)
	out = append(dst, make([]byte, fileBothDirInfoFixed)...)
	out = append(out, name...)
	b := out[entryStart:]
	put64(b[8:16], fi.CreationTime)
	put64(b[16:24], fi.LastAccessTime)
	put64(b[24:32], fi.LastWriteTime)
	put64(b[32:40], fi.ChangeTime)
	put64(b[40:48], fi.EndOfFile)
	put64(b[48:56], fi.AllocationSize)
	put32(b[56:60], fi.FileAttributes)
	put32(b[60:64], uint32(len(name)))
	put32(b[64:68], 0) // EaSize
	// b[68]=ShortNameLength(0), b[69]=Reserved(0), b[70:94]=ShortName(24 bytes)
	pad := (8 - len(out[entryStart:])%8) % 8
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
	}
	return out, entryStart
}

func AppendFileIdFullDirInfo(dst []byte, fi FileInfo) (out []byte, entryStart int) {
	name := UTF16ToBytes(fi.Name)
	entryStart = len(dst)
	out = append(dst, make([]byte, fileIdFullDirInfoFixed)...)
	out = append(out, name...)
	b := out[entryStart:]
	put64(b[8:16], fi.CreationTime)
	put64(b[16:24], fi.LastAccessTime)
	put64(b[24:32], fi.LastWriteTime)
	put64(b[32:40], fi.ChangeTime)
	put64(b[40:48], fi.EndOfFile)
	put64(b[48:56], fi.AllocationSize)
	put32(b[56:60], fi.FileAttributes)
	put32(b[60:64], uint32(len(name)))
	put32(b[64:68], 0) // EaSize
	put32(b[68:72], 0) // Reserved
	put64(b[72:80], 0) // FileId
	pad := (8 - len(out[entryStart:])%8) % 8
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
	}
	return out, entryStart
}

func AppendFileNamesInfo(dst []byte, fi FileInfo) (out []byte, entryStart int) {
	name := UTF16ToBytes(fi.Name)
	entryStart = len(dst)
	out = append(dst, make([]byte, fileNamesInfoFixed)...)
	out = append(out, name...)
	b := out[entryStart:]
	put32(b[8:12], uint32(len(name)))
	pad := (8 - len(out[entryStart:])%8) % 8
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
	}
	return out, entryStart
}

func SetNextEntryOffset(buf []byte, entryStart, nextEntryStart int) {
	put32(buf[entryStart:entryStart+4], uint32(nextEntryStart-entryStart))
}

func AppendFileIdBothDirInfo(dst []byte, fi FileInfo) (out []byte, entryStart int) {
	name := UTF16ToBytes(fi.Name)
	entryStart = len(dst)
	out = append(dst, make([]byte, fileIdBothDirInfoFixed)...)
	out = append(out, name...)
	b := out[entryStart:]
	put32(b[0:4], 0)
	put32(b[4:8], 0)
	put64(b[8:16], fi.CreationTime)
	put64(b[16:24], fi.LastAccessTime)
	put64(b[24:32], fi.LastWriteTime)
	put64(b[32:40], fi.ChangeTime)
	put64(b[40:48], fi.EndOfFile)
	put64(b[48:56], fi.AllocationSize)
	put32(b[56:60], fi.FileAttributes)
	put32(b[60:64], uint32(len(name)))
	put32(b[64:68], 0)
	b[68] = 0
	b[69] = 0
	put64(b[96:104], 0)
	pad := (8 - len(out[entryStart:])%8) % 8
	if pad > 0 {
		out = append(out, make([]byte, pad)...)
	}
	return out, entryStart
}
