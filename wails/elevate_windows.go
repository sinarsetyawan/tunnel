package main

// Tanpa manifest "requireAdministrator", hak admin diminta saat aplikasi dibuka:
// proses biasa menjalankan ulang dirinya lewat dialog UAC ("runas") lalu keluar.

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// relaunchElevated: true = salinan dengan hak admin sudah dijalankan (atau
// pengguna menolak UAC) dan proses ini harus selesai.
func relaunchElevated() bool {
	if isElevated() {
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	cwd, _ := os.Getwd()
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	args, _ := windows.UTF16PtrFromString(strings.Join(os.Args[1:], " "))
	dir, _ := windows.UTF16PtrFromString(cwd)
	if err := windows.ShellExecute(0, verb, file, args, dir, windows.SW_NORMAL); err != nil {
		// UAC ditolak: tetap buka aplikasinya; halaman Pengaturan menjelaskan
		// bahwa VPN butuh hak administrator.
		return false
	}
	return true
}
