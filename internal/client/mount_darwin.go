//go:build darwin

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
	return filepath.Join(home, "Aran")
}

func platformMountHint(webdavURL, mountPoint string) string {
	if mountPoint == "" {
		mountPoint = platformDefaultMountPoint()
	}
	return fmt.Sprintf("mkdir -p %q && mount_webdav %s %q", mountPoint, webdavURL, mountPoint)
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
	if err := os.MkdirAll(mp, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", mp, err)
	}

	driver := strings.ToLower(strings.TrimSpace(opts.Driver))
	if driver == "rclone" {
		return mountWithRclone(ctx, opts)
	}

	urlArg := strings.TrimRight(opts.WebDAVURL, "/") + "/"
	args := []string{"-v", opts.VolumeName}
	if opts.ReadOnly {
		args = append(args, "-o", "rdonly")
	}
	args = append(args, urlArg, mp)

	cmd := exec.CommandContext(ctx, "mount_webdav", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if driver == "auto" {
			if _, lookErr := exec.LookPath("rclone"); lookErr == nil {
				if h, rErr := mountWithRclone(ctx, opts); rErr == nil {
					return h, nil
				}
			}
		}
		return nil, fmt.Errorf("macOS mount_webdav failed (%v): %s", err, strings.TrimSpace(string(out)))
	}

	return &MountHandle{
		Driver:     "darwin-mount_webdav",
		MountPoint: mp,
		WebDAVURL:  urlArg,
		unmountFn: func() error {
			return platformUnmount(mp)
		},
	}, nil
}

func platformUnmount(mountPoint string) error {
	mp := strings.TrimSpace(mountPoint)
	if mp == "" {
		mp = platformDefaultMountPoint()
	}
	var err error
	mp, err = validateUnixMountPoint(mp)
	if err != nil {
		return err
	}
	if err := exec.Command("umount", "--", mp).Run(); err == nil {
		return nil
	}
	out, err := exec.Command("diskutil", "unmount", mp).CombinedOutput()
	if err != nil {
		return fmt.Errorf("unmount %s: %v (%s)", mp, err, strings.TrimSpace(string(out)))
	}
	return nil
}
