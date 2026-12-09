//go:build !windows

package client

import (
	"context"
	"errors"
)

func platformDetectWinFsp() WinFspStatus {
	return WinFspStatus{Supported: false, Installed: false}
}

func platformInstallWinFsp(_ context.Context) (WinFspStatus, error) {
	return WinFspStatus{Supported: false, Installed: false}, errors.New("WinFsp 仅支持 Windows 系统")
}
