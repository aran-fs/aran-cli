//go:build linux

package client

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func platformDefaultMountPoint() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "/tmp/aran-mount"
	}
	return filepath.Join(home, "aran")
}

func platformMountHint(webdavURL, mountPoint string) string {
	if mountPoint == "" {
		mountPoint = platformDefaultMountPoint()
	}
	return fmt.Sprintf("rclone mount :webdav: %q --webdav-url %s --webdav-vendor other --vfs-cache-mode writes  (或 mount -t davfs %s %q)", mountPoint, webdavURL, webdavURL, mountPoint)
}

func platformMount(ctx context.Context, opts MountOptions) (*MountHandle, error) {
	mp := strings.TrimSpace(opts.MountPoint)
	if mp == "" {
		mp = platformDefaultMountPoint()
	}
	var err error
	mp, err = validateUnixMountPoint(mp)
	if err != nil {
		return nil, err
	}
	opts.MountPoint = mp
	driver := strings.ToLower(strings.TrimSpace(opts.Driver))
	urlArg := strings.TrimRight(opts.WebDAVURL, "/") + "/"

	// Clean up any stale FUSE mount ("Transport endpoint is not connected") before mounting
	if _, statErr := os.Stat(mp); statErr != nil && !os.IsNotExist(statErr) {
		_ = platformUnmount(mp)
	}

	// 1. rclone FUSE mount (no root required, best large-file & random-access performance)
	if driver == "rclone" || driver == "auto" {
		if _, err := exec.LookPath("rclone"); err == nil {
			if err := os.MkdirAll(mp, 0o755); err != nil {
				return nil, err
			}
			h, rErr := mountWithRclone(ctx, opts)
			if rErr == nil {
				return h, nil
			}
			if driver == "rclone" {
				return nil, rErr
			}
		} else if driver == "rclone" {
			return nil, fmt.Errorf("rclone not found in PATH")
		}
	}

	// 2. davfs2 (`mount -t davfs`)
	if driver == "davfs2" || driver == "native" || driver == "auto" {
		if _, err := exec.LookPath("mount.davfs"); err == nil {
			if err := os.MkdirAll(mp, 0o755); err != nil {
				return nil, err
			}
			mountOpts := fmt.Sprintf("uid=%d,gid=%d", os.Getuid(), os.Getgid())
			if opts.ReadOnly {
				mountOpts += ",ro"
			}
			cmd := exec.CommandContext(ctx, "mount", "-t", "davfs", "-o", mountOpts, "--", urlArg, mp)
			out, mErr := cmd.CombinedOutput()
			if mErr == nil {
				return &MountHandle{
					Driver:     "linux-davfs2",
					MountPoint: mp,
					WebDAVURL:  urlArg,
					unmountFn: func() error {
						return platformUnmount(mp)
					},
				}, nil
			}
			if driver == "davfs2" || driver == "native" {
				return nil, fmt.Errorf("mount -t davfs failed (%v): %s", mErr, strings.TrimSpace(string(out)))
			}
		} else if driver == "davfs2" {
			return nil, fmt.Errorf("mount.davfs not found; install davfs2 or rclone")
		}
	}

	// 3. GNOME / GVfs (`gio mount dav://...`) — works on Linux desktops without root
	if driver == "gio" || driver == "auto" {
		if _, err := exec.LookPath("gio"); err == nil {
			davURI := strings.Replace(urlArg, "http://", "dav://", 1)
			davURI = strings.Replace(davURI, "https://", "davs://", 1)
			cmd := exec.CommandContext(ctx, "gio", "mount", davURI)
			out, gErr := cmd.CombinedOutput()
			if gErr == nil {
				return &MountHandle{
					Driver:     "linux-gio",
					MountPoint: davURI,
					WebDAVURL:  urlArg,
					unmountFn: func() error {
						return exec.Command("gio", "mount", "-u", davURI).Run()
					},
				}, nil
			}
			if driver == "gio" {
				return nil, fmt.Errorf("gio mount failed (%v): %s", gErr, strings.TrimSpace(string(out)))
			}
		}
	}

	return nil, fmt.Errorf("no Linux mount driver available; install 'rclone' (recommended, no root) or 'davfs2', or run 'aran-client serve' and mount %s manually", urlArg)
}

func platformUnmount(mountPoint string) error {
	mp := strings.TrimSpace(mountPoint)
	if mp == "" {
		mp = platformDefaultMountPoint()
	}
	if strings.HasPrefix(mp, "dav://") || strings.HasPrefix(mp, "davs://") {
		if strings.ContainsAny(mp, "\x00\r\n") {
			return fmt.Errorf("invalid dav mount URI %q", mp)
		}
		return exec.Command("gio", "mount", "-u", "--", mp).Run()
	}
	var err error
	mp, err = validateUnixMountPoint(mp)
	if err != nil {
		return err
	}
	for _, cmdArgs := range [][]string{
		{"fusermount3", "-u", "--", mp},
		{"fusermount3", "-uz", "--", mp},
		{"fusermount", "-u", "--", mp},
		{"fusermount", "-uz", "--", mp},
		{"umount", "--", mp},
		{"umount", "-l", "--", mp},
	} {
		if _, err := exec.LookPath(cmdArgs[0]); err == nil {
			if err := exec.Command(cmdArgs[0], cmdArgs[1:]...).Run(); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("failed to unmount %s", mp)
}
