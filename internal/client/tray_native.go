//go:build windows || linux || (darwin && cgo)

package client

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"fyne.io/systray"
)

// TrayOptions configures the resident system tray experience.
type TrayOptions struct {
	UIURL          string
	AutoOpenUI     bool
	AutoMount      bool
	AutoMountPoint string
	AutoMountRaw   bool
	OnQuit         func()
}

// RunTray starts the native system tray icon and blocks until the user clicks Quit
// or ctx is cancelled. Cleanly unmounts and calls OnQuit on exit.
func RunTray(ctx context.Context, mgr *Manager, opts TrayOptions) error {
	onReady := func() {
		systray.SetIcon(TrayIconBytes())
		systray.SetTitle("Aran")
		systray.SetTooltip("Aran Client — 本地缓存 WebDAV 与挂载")

		mStatus := systray.AddMenuItem("Aran Client — 初始化中…", "账号连接状态")
		mStatus.Disable()
		mMountInfo := systray.AddMenuItem("挂载状态: 未挂载", "当前本地挂载状态")
		mMountInfo.Disable()
		systray.AddSeparator()

		mOpenUI := systray.AddMenuItem("打开 Web 控制台", "在浏览器中打开 "+opts.UIURL)
		mToggleMount := systray.AddMenuItem("一键挂载磁盘", "挂载或卸载本地 WebDAV 磁盘")
		mOpenMount := systray.AddMenuItem("打开挂载目录", "在文件管理器中打开已挂载目录")
		mOpenMount.Disable()
		systray.AddSeparator()

		mSync := systray.AddMenuItem("立即同步云端配置", "从 MetaServer 拉取最新配置")
		mPurge := systray.AddMenuItem("清空本地缓存", "清空本地内存与磁盘块缓存")
		systray.AddSeparator()

		mQuit := systray.AddMenuItem("退出 Aran Client", "卸载磁盘并退出常驻服务")

		var errMu sync.Mutex
		var lastMountErr string
		lastServer := mgr.LocalServer()
		lastMounted, _, _ := mgr.MountStatus()
		setMountErr := func(msg string) {
			errMu.Lock()
			lastMountErr = msg
			errMu.Unlock()
		}
		reconcileMountErr := func(ls *LocalServer, mounted bool) string {
			errMu.Lock()
			defer errMu.Unlock()
			if ls == nil || ls != lastServer {
				lastMountErr = ""
				lastServer = ls
			}
			if mounted != lastMounted {
				lastMountErr = ""
				lastMounted = mounted
			}
			return lastMountErr
		}
		refreshMenu := func() {
			ls := mgr.LocalServer()
			if ls == nil {
				mStatus.SetTitle("未登录（点击“打开 Web 控制台”登录）")
				mToggleMount.Disable()
				mSync.Disable()
				mPurge.Disable()
			} else {
				ls.mu.RLock()
				who := ls.profile.Email
				if who == "" {
					who = ls.profile.TenantSlug
				}
				ver := int64(1)
				if ls.bundle != nil && ls.bundle.Config != nil {
					ver = ls.bundle.Config.Version
				}
				ls.mu.RUnlock()
				st := ls.Cache().Stats()
				mStatus.SetTitle(fmt.Sprintf("%s (v%d · 缓存 %.1fMB)", who, ver, float64(st.DiskBytes+st.MemBytes)/(1024*1024)))
				mToggleMount.Enable()
				mSync.Enable()
				mPurge.Enable()
			}

			mounted, mp, drv := mgr.MountStatus()
			curErr := reconcileMountErr(ls, mounted)
			if mounted {
				if curErr != "" {
					mMountInfo.SetTitle(fmt.Sprintf("卸载失败: %s（打开 Web 控制台查看详情）", mp))
				} else {
					mMountInfo.SetTitle(fmt.Sprintf("已挂载: %s (%s)", mp, drv))
				}
				mToggleMount.SetTitle(fmt.Sprintf("卸载磁盘 (%s)", mp))
				mOpenMount.Enable()
				systray.SetTooltip(fmt.Sprintf("Aran Client — 已挂载 %s", mp))
			} else {
				if curErr != "" {
					mMountInfo.SetTitle("挂载失败（打开 Web 控制台查看详情）")
				} else {
					mMountInfo.SetTitle("挂载状态: 未挂载")
				}
				mToggleMount.SetTitle("一键挂载磁盘")
				mOpenMount.Disable()
				systray.SetTooltip("Aran Client — 本地缓存 WebDAV 运行中")
			}
		}

		// Optional auto-mount if already logged in
		if opts.AutoMount && mgr.LocalServer() != nil {
			go func() {
				mode := "decrypted"
				if opts.AutoMountRaw {
					mode = "raw"
				}
				if _, err := mgr.MountLocal(opts.AutoMountPoint, "auto", mode, false); err != nil {
					log.Printf("[aran-client] 自动挂载失败: %v", err)
					setMountErr(err.Error())
				} else {
					setMountErr("")
				}
				refreshMenu()
			}()
		}

		if opts.AutoOpenUI && opts.UIURL != "" {
			OpenBrowser(opts.UIURL)
		}

		refreshMenu()

		go func() {
			ticker := time.NewTicker(4 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					systray.Quit()
					return
				case <-ticker.C:
					refreshMenu()
				case <-mOpenUI.ClickedCh:
					if opts.UIURL != "" {
						OpenBrowser(opts.UIURL)
					}
				case <-mToggleMount.ClickedCh:
					go func() {
						mounted, mp, err := mgr.ToggleMount(opts.AutoMountPoint, opts.AutoMountRaw)
						if err != nil {
							log.Printf("[aran-client] 挂载操作失败: %v", err)
							setMountErr(err.Error())
						} else if mounted {
							setMountErr("")
							log.Printf("[aran-client] 已挂载至 %s", mp)
						} else {
							setMountErr("")
							log.Printf("[aran-client] 已卸载磁盘")
						}
						refreshMenu()
					}()
				case <-mOpenMount.ClickedCh:
					if mounted, mp, _ := mgr.MountStatus(); mounted && mp != "" {
						OpenPath(mp)
					}
				case <-mSync.ClickedCh:
					if ls := mgr.LocalServer(); ls != nil {
						go func() {
							sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
							defer cancel()
							if _, err := ls.SyncNow(sctx); err != nil {
								log.Printf("[aran-client] 手动同步失败: %v", err)
							}
							refreshMenu()
						}()
					}
				case <-mPurge.ClickedCh:
					if ls := mgr.LocalServer(); ls != nil {
						ls.Cache().Purge("all")
						ls.InvalidateTreeCache()
						refreshMenu()
					}
				case <-mQuit.ClickedCh:
					systray.Quit()
					return
				}
			}
		}()
	}

	onExit := func() {
		mgr.Shutdown()
		if opts.OnQuit != nil {
			opts.OnQuit()
		}
	}

	systray.Run(onReady, onExit)
	return nil
}
