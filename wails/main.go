package main

import (
	"context"
	"embed"
	"io/fs"
	"log"
	goruntime "runtime"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	if relaunchElevated() {
		return
	}
	app := NewApp()
	dist, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		log.Fatal(err)
	}
	err = wails.Run(&options.App{
		Title:            "TunnelKu",
		Width:            1000,
		Height:           720,
		MinWidth:         860,
		MinHeight:        620,
		BackgroundColour: &options.RGBA{R: 0xf6, G: 0xf7, B: 0xf9, A: 255},
		AssetServer:      &assetserver.Options{Assets: dist},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		// Di macOS jendela boleh ditutup; VPN tetap jalan sampai aplikasi di-Quit.
		// Windows tidak punya Dock untuk membuka lagi jendela yang disembunyikan.
		HideWindowOnClose: goruntime.GOOS == "darwin",
		OnBeforeClose:     func(ctx context.Context) bool { return false },
		Bind:              []any{app},
		Windows: &windows.Options{
			// Kalau WebView2 belum ada (Windows 10 lama), tampilkan petunjuk unduhnya.
			WebviewIsTransparent: false,
		},
		Mac: &mac.Options{
			TitleBar: mac.TitleBarHiddenInset(),
			About:    &mac.AboutInfo{Title: "TunnelKu", Message: "VPN lewat VPS sendiri."},
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
