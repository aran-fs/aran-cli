//go:build windows

package client

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func platformDefaultMountPoint() string {
	// Auto-select first available drive letter from Z: down to H:
	for ch := 'Z'; ch >= 'H'; ch-- {
		drive := fmt.Sprintf("%c:", ch)
		if _, err := os.Stat(drive + `\`); err != nil {
			return drive
		}
	}
	return "Z:"
}

func platformMountHint(webdavURL, mountPoint string) string {
	if mountPoint == "" {
		mountPoint = platformDefaultMountPoint()
	}
	return fmt.Sprintf("net use %s %s  (或 rclone mount :webdav: %s --webdav-url %s --webdav-vendor other)", mountPoint, webdavURL, mountPoint, webdavURL)
}

func normalizeWindowsDrive(mp string) string {
	mp = strings.TrimSpace(mp)
	if mp == "" {
		return platformDefaultMountPoint()
	}
	mp = strings.TrimRight(mp, `\/`)
	if len(mp) == 1 {
		mp = strings.ToUpper(mp) + ":"
	}
	return mp
}

func platformMount(ctx context.Context, opts MountOptions) (*MountHandle, error) {
	mp := normalizeWindowsDrive(opts.MountPoint)
	opts.MountPoint = mp
	driver := strings.ToLower(strings.TrimSpace(opts.Driver))

	if driver == "winfsp" {
		return mountWithWinFsp(opts)
	}
	if driver == "rclone" {
		return mountWithRclone(ctx, opts)
	}
	// In auto mode on Windows, prefer direct native WinFsp (no 50MB limit, no HTTP hop, works without WebClient).
	if driver == "auto" && opts.LocalServer != nil && platformDetectWinFsp().Installed {
		if h, err := mountWithWinFsp(opts); err == nil {
			return h, nil
		}
	}

	// Native Windows WebDAV mount via `net use Z: http://127.0.0.1:18080/`
	urlArg := strings.TrimRight(opts.WebDAVURL, "/") + "/"
	cmd := exec.CommandContext(ctx, "net", "use", mp, urlArg, "/persistent:no")
	out, err := cmd.CombinedOutput()
	if err != nil {
		// If auto mode and rclone is installed, fall back seamlessly to rclone + WinFsp
		if driver == "auto" {
			if _, lookErr := exec.LookPath("rclone"); lookErr == nil {
				if h, rErr := mountWithRclone(ctx, opts); rErr == nil {
					return h, nil
				}
			}
		}
		return nil, fmt.Errorf("Windows native WebDAV mount failed (%v): %s\n提示: 请确认 Windows 的 WebClient 服务已启动 (管理员运行: net start WebClient)，或安装 rclone + WinFsp 后使用 --driver rclone", err, strings.TrimSpace(string(out)))
	}

	return &MountHandle{
		Driver:     "windows-webclient",
		MountPoint: mp,
		WebDAVURL:  urlArg,
		unmountFn: func() error {
			return platformUnmount(mp)
		},
	}, nil
}

func platformUnmount(mountPoint string) error {
	mp := normalizeWindowsDrive(mountPoint)
	out, err := exec.Command("net", "use", mp, "/delete", "/y").CombinedOutput()
	if err != nil {
		return fmt.Errorf("unmount %s: %v (%s)", mp, err, strings.TrimSpace(string(out)))
	}
	return nil
}
