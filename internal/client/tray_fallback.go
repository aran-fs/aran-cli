//go:build (darwin && !cgo) || (!windows && !linux && !darwin)

package client

import (
	"context"
	"log"
)

// TrayOptions configures the resident tray experience.
type TrayOptions struct {
	UIURL          string
	AutoOpenUI     bool
	AutoMount      bool
	AutoMountPoint string
	AutoMountRaw   bool
	OnQuit         func()
}

// RunTray falls back to headless resident mode when cross-compiled without macOS CGO.
// Native macOS menu bar tray is enabled automatically when built on macOS with CGO_ENABLED=1.
func RunTray(ctx context.Context, mgr *Manager, opts TrayOptions) error {
	log.Printf("[aran-client] 当前二进制未启用原生菜单栏图标（在 macOS 上使用 CGO_ENABLED=1 编译可启用原生菜单栏托盘），已以 Web 控制台常驻模式运行: %s", opts.UIURL)
	if opts.AutoMount && mgr.LocalServer() != nil {
		mode := "decrypted"
		if opts.AutoMountRaw {
			mode = "raw"
		}
		if _, err := mgr.MountLocal(opts.AutoMountPoint, "auto", mode, false); err != nil {
			log.Printf("[aran-client] 自动挂载失败: %v", err)
		}
	}
	if opts.AutoOpenUI && opts.UIURL != "" {
		OpenBrowser(opts.UIURL)
	}
	<-ctx.Done()
	mgr.Shutdown()
	if opts.OnQuit != nil {
		opts.OnQuit()
	}
	return nil
}
