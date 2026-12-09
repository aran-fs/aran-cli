//go:build !windows && !darwin && !linux

package client

import (
	"context"
	"fmt"
)

func platformDefaultMountPoint() string                    { return "/mnt/aran" }
func platformMountHint(webdavURL, mountPoint string) string { return webdavURL }
func platformMount(_ context.Context, _ MountOptions) (*MountHandle, error) {
	return nil, fmt.Errorf("native OS mount is not supported on this platform; use 'aran-client serve'")
}
func platformUnmount(_ string) error { return nil }
