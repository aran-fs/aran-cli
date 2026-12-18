package client

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func validateUnixMountPoint(mp string) (string, error) {
	mp = strings.TrimSpace(mp)
	if mp == "" {
		return "", fmt.Errorf("mount point is empty")
	}
	if strings.ContainsRune(mp, 0) || strings.HasPrefix(mp, "-") {
		return "", fmt.Errorf("invalid mount point %q", mp)
	}
	for _, seg := range strings.Split(strings.ReplaceAll(mp, "\\", "/"), "/") {
		if seg == ".." {
			return "", fmt.Errorf("mount point must not contain '..': %q", mp)
		}
	}
	cleaned := filepath.Clean(mp)
	if strings.HasPrefix(cleaned, "-") {
		return "", fmt.Errorf("invalid mount point %q", mp)
	}
	return cleaned, nil
}

type MountOptions struct {
	WebDAVURL   string       // e.g. http://127.0.0.1:18080/
	MountPoint  string       // e.g. Z:, ~/Aran, /mnt/aran (empty = OS default)
	Driver      string       // auto | winfsp | native | webclient | rclone | davfs2 | gio
	ReadOnly    bool
	RawMode     bool
	VolumeName  string
	LocalServer *LocalServer // optional in-process LocalServer for direct native drivers (e.g. WinFsp)
}

// MountHandle represents an active OS mount that can be unmounted cleanly.
type MountHandle struct {
	Driver     string
	MountPoint string
	WebDAVURL  string
	WaitCh     <-chan error // optional background mount process exit signal (e.g. rclone)
	unmountFn  func() error
}

func (h *MountHandle) Unmount() error {
	if h == nil || h.unmountFn == nil {
		return nil
	}
	return h.unmountFn()
}

// Mount mounts the local WebDAV server onto the host OS using the selected/auto-detected driver.
func Mount(ctx context.Context, opts MountOptions) (*MountHandle, error) {
	if opts.WebDAVURL == "" {
		return nil, fmt.Errorf("webdav url is required")
	}
	if opts.Driver == "" {
		opts.Driver = "auto"
	}
	if opts.VolumeName == "" {
		opts.VolumeName = "Aran"
	}
	return platformMount(ctx, opts)
}

// Unmount detaches an existing mount point (useful for `aran-client unmount`).
func Unmount(mountPoint string) error {
	return platformUnmount(mountPoint)
}

// DefaultMountPoint returns the recommended default mount path for the current OS.
func DefaultMountPoint() string {
	return platformDefaultMountPoint()
}

// MountHint returns a human-readable manual mount command for the current OS.
func MountHint(webdavURL, mountPoint string) string {
	return platformMountHint(webdavURL, mountPoint)
}

// mountWithRclone is shared across Windows, macOS, and Linux when rclone is chosen/available.
func mountWithRclone(ctx context.Context, opts MountOptions) (*MountHandle, error) {
	rclonePath, err := exec.LookPath("rclone")
	if err != nil {
		return nil, fmt.Errorf("rclone not found in PATH")
	}
	args := []string{
		"mount",
		"--webdav-url", strings.TrimRight(opts.WebDAVURL, "/") + "/",
		"--webdav-vendor", "other",
		"--vfs-cache-mode", "writes",
		"--volname", opts.VolumeName,
	}
	if opts.ReadOnly {
		args = append(args, "--read-only")
	}
	args = append(args, "--", ":webdav:", opts.MountPoint)
	cmd := exec.CommandContext(ctx, rclonePath, args...)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start rclone mount: %w", err)
	}
	waitCh := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		waitCh <- cmd.Wait()
		close(done)
		close(waitCh)
	}()
	return &MountHandle{
		Driver:     "rclone",
		MountPoint: opts.MountPoint,
		WebDAVURL:  opts.WebDAVURL,
		WaitCh:     waitCh,
		unmountFn: func() error {
			// Unmount cleanly first so --vfs-cache-mode writes flushes pending writes before stopping rclone.
			_ = platformUnmount(opts.MountPoint)
			select {
			case <-done:
				return nil
			case <-time.After(3 * time.Second):
			}
			select {
			case <-done:
				return nil
			default:
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
			return nil
		},
	}, nil
}
