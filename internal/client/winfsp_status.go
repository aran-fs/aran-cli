package client

import (
	"context"
	"errors"
)

// DefaultWinFspInstallerURL is the official WinFsp MSI release fallback URL.
const DefaultWinFspInstallerURL = "https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-2.2.26323.msi"

// ErrWinFspNotInstalled is returned when WinFsp mounting is requested on Windows without WinFsp installed.
var ErrWinFspNotInstalled = errors.New("WinFsp 未安装，请确认下载并安装 WinFsp 后重试")

// WinFspStatus describes WinFsp availability and installer state on the current host.
type WinFspStatus struct {
	Supported    bool   `json:"supported"`
	Installed    bool   `json:"installed"`
	DLLPath      string `json:"dll_path,omitempty"`
	InstallerURL string `json:"installer_url,omitempty"`
	Installing   bool   `json:"installing"`
	LastError    string `json:"last_error,omitempty"`
}

// DetectWinFsp checks whether WinFsp is available on this OS.
func DetectWinFsp() WinFspStatus {
	return platformDetectWinFsp()
}

// InstallWinFsp downloads and launches the official WinFsp MSI installer (Windows only).
// Callers MUST obtain explicit user confirmation in Web UI or CLI before invoking this.
func InstallWinFsp(ctx context.Context) (WinFspStatus, error) {
	return platformInstallWinFsp(ctx)
}
