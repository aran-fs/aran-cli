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

func isValidWindowsDrive(mp string) bool {
	return len(mp) == 2 && mp[1] == ':' && mp[0] >= 'A' && mp[0] <= 'Z'
}

func normalizeWindowsDrive(mp string) (string, error) {
	mp = strings.TrimSpace(mp)
	if mp == "" {
		return platformDefaultMountPoint(), nil
	}
	if strings.ContainsRune(mp, 0) || strings.HasPrefix(mp, "-") || strings.HasPrefix(mp, "/") || strings.HasPrefix(mp, `\\`) {
		return "", fmt.Errorf("invalid Windows mount point %q", mp)
	}
	mp = strings.TrimRight(mp, `\/`)
	if len(mp) == 1 {
		mp = strings.ToUpper(mp) + ":"
	} else if len(mp) == 2 && mp[1] == ':' {
		mp = strings.ToUpper(mp[:1]) + ":"
	}
	if !isValidWindowsDrive(mp) {
		return "", fmt.Errorf("invalid Windows drive letter %q (expected e.g. Z:)", mp)
	}
	return mp, nil
}

func platformMount(ctx context.Context, opts MountOptions) (*MountHandle, error) {
	mp, err := normalizeWindowsDrive(opts.MountPoint)
	if err != nil {
		return nil, err
	}
	opts.MountPoint = mp
	driver := strings.ToLower(strings.TrimSpace(opts.Driver))

	if driver == "winfsp" {
		return mountWithWinFsp(opts)
	}
	if driver == "rclone" {
		return mountWithRclone(ctx, opts)
	}
	// In auto mode on Windows, prefer direct native WinFsp (no 50MB limit, no HTTP hop, works without WebClient).
	wfInstalled := platformDetectWinFsp().Installed
	var winfspErr error
	if driver == "auto" && opts.LocalServer != nil && wfInstalled {
		h, err := mountWithWinFsp(opts)
		if err == nil {
			return h, nil
		}
		winfspErr = err
	}

	// Native Windows WebDAV mount via `net use Z: http://127.0.0.1:18080/`
	urlArg := strings.TrimRight(opts.WebDAVURL, "/") + "/"
	cmd := exec.CommandContext(ctx, "net", "use", mp, urlArg, "/persistent:no")
	out, err := cmd.CombinedOutput()
	if err != nil {
		// If auto mode and rclone is installed, fall back seamlessly to rclone + WinFsp
		var rcloneErr error
		if driver == "auto" {
			if _, lookErr := exec.LookPath("rclone"); lookErr == nil {
				h, rErr := mountWithRclone(ctx, opts)
				if rErr == nil {
					return h, nil
				}
				rcloneErr = rErr
			}
		}
		var details []string
		if winfspErr != nil {
			details = append(details, fmt.Sprintf("WinFsp 挂载失败: %v", winfspErr))
		}
		details = append(details, fmt.Sprintf("Windows WebClient (net use) 失败 (%v): %s", err, strings.TrimSpace(string(out))))
		if rcloneErr != nil {
			details = append(details, fmt.Sprintf("rclone 回退失败: %v", rcloneErr))
		}
		hint := "提示: 请检查目标盘符是否已被占用，或尝试更换 --mount 盘符；若需使用 WebClient 请先管理员运行 'net start WebClient'"
		if !wfInstalled {
			hint = "提示: 推荐运行 'aran-cli winfsp install' 安装原生 WinFsp 驱动（无 50MB 限制，无需 WebClient）；或启动 WebClient 服务 (管理员运行: net start WebClient)"
		}
		return nil, fmt.Errorf("%s\n%s", strings.Join(details, "\n"), hint)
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
	mp, err := normalizeWindowsDrive(mountPoint)
	if err != nil {
		return err
	}
	out, err := exec.Command("net", "use", mp, "/delete", "/y").CombinedOutput()
	if err != nil {
		return fmt.Errorf("unmount %s: %v (%s)", mp, err, strings.TrimSpace(string(out)))
	}
	return nil
}
