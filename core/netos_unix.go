//go:build !windows

package main

// Pengaturan jaringan macOS: route(8), ifconfig, networksetup, scutil.

import (
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/tun"
)

// Nama yang diminta saat membuat TUN; macOS memberi nomor sendiri (utunN).
const tunName = "utun"

// conflictingVPNs: belum diperiksa di macOS (lihat versi Windows).
func conflictingVPNs() []string { return nil }

// defaultRoute membaca gateway & interface default route saat ini, sebelum diubah -
// supaya trafik ke VPS sendiri bisa dikecualikan dari tunnel (hindari loop).
func defaultRoute() (gateway, iface string, err error) {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", strings.TrimSpace(string(out)), err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if g, ok := strings.CutPrefix(line, "gateway:"); ok {
			gateway = strings.TrimSpace(g)
		}
		if i, ok := strings.CutPrefix(line, "interface:"); ok {
			iface = strings.TrimSpace(i)
		}
	}
	if gateway == "" || iface == "" {
		return "", "", fmt.Errorf("tidak menemukan default route")
	}
	return gateway, iface, nil
}

// pinRoute memasang rute p lewat gateway asli gw (rute lama dihapus dulu).
func pinRoute(p netip.Prefix, gw string) error {
	unpinRoute(p)
	if p.IsSingleIP() {
		return run("route", "add", "-host", p.Addr().String(), gw)
	}
	return run("route", "add", "-net", p.String(), gw)
}

func unpinRoute(p netip.Prefix) {
	if p.IsSingleIP() {
		runQuiet("route", "delete", "-host", p.Addr().String())
	} else {
		runQuiet("route", "delete", "-net", p.String())
	}
}

// tunConfigure memberi alamat ke utun lalu mengarahkan seluruh IPv4 ke sana
// (0.0.0.0/1 + 128.0.0.0/1 lebih spesifik daripada default route asli).
func tunConfigure(dev tun.Device, name, tunIP string, mtu int) error {
	if err := run("ifconfig", name, "inet", tunIP, tunIP, "netmask", "255.255.255.255", "up"); err != nil {
		return fmt.Errorf("gagal mengatur IP interface %s: %v", name, err)
	}
	if err := run("route", "add", "-net", "0.0.0.0/1", "-interface", name); err != nil {
		return fmt.Errorf("gagal menambah rute 0.0.0.0/1: %v", err)
	}
	if err := run("route", "add", "-net", "128.0.0.0/1", "-interface", name); err != nil {
		return fmt.Errorf("gagal menambah rute 128.0.0.0/1: %v", err)
	}
	return nil
}

func tunUnroute(dev tun.Device, name string) {
	runQuiet("route", "delete", "-net", "0.0.0.0/1", "-interface", name)
	runQuiet("route", "delete", "-net", "128.0.0.0/1", "-interface", name)
}

// setSystemDNS: DNS macOS diatur per network service (mis. "Wi-Fi").
func setSystemDNS(dev tun.Device, service string, dns []string) error {
	if service == "" {
		return nil
	}
	return run("networksetup", append([]string{"-setdnsservers", service}, dns...)...)
}

func resetSystemDNS(service string) {
	if service != "" {
		runQuiet("networksetup", "-setdnsservers", service, "Empty")
	}
}

func stopPid(pid int) { runQuiet("kill", "-TERM", strconv.Itoa(pid)) }

func cleanupLeftovers(st CleanupState) {
	if st.Iface != "" {
		runQuiet("route", "delete", "-net", "0.0.0.0/1", "-interface", st.Iface)
		runQuiet("route", "delete", "-net", "128.0.0.0/1", "-interface", st.Iface)
	}
	resetSystemDNS(st.NetworkService)
}

// physicalDefaultRoutes membaca semua default route milik interface fisik,
// mengabaikan interface tunnel kita sendiri. Hasilnya berurutan sesuai tabel rute,
// jadi yang pertama adalah jalur yang dipakai kernel.
//
// Sengaja tidak memakai defaultRoute() yang menjalankan "route -n get default":
// saat tunnel aktif, rute 0.0.0.0/1 lebih spesifik daripada 0.0.0.0/0 sehingga
// route(8) menjawab dengan utun milik kita, bukan jalur asli yang mau diperiksa.
func physicalDefaultRoutes(excludeIface string) [][2]string {
	out, err := exec.Command("netstat", "-rnf", "inet").CombinedOutput()
	if err != nil {
		return nil
	}
	return parseDefaultRoutes(string(out), excludeIface)
}

// systemResolvers membaca resolver DNS yang sedang dipakai macOS. Harus dipanggil
// SEBELUM tunnel menimpa pengaturan DNS, karena setelah itu yang terbaca adalah
// resolver milik tunnel sendiri.
//
// Dipakai untuk menjawab domain yang dikecualikan: nama internal kantor umumnya
// hanya dikenal oleh resolver jaringan itu sendiri, bukan oleh resolver publik.
// resolversAfterMove: resolver jaringan yang baru dimasuki saat tunnel menyala.
// scutil --dns tidak bisa dipakai lagi (DNS sistem sudah ditimpa tunnel), jadi
// dibaca dari paket DHCP interface itu - isinya tidak ikut ditimpa.
func resolversAfterMove(iface string) []netip.Addr {
	out, err := exec.Command("ipconfig", "getpacket", iface).Output()
	if err != nil {
		return nil
	}
	return parseDHCPResolvers(string(out))
}

func systemResolvers() []netip.Addr {
	out, err := exec.Command("scutil", "--dns").CombinedOutput()
	if err != nil {
		return nil
	}
	return parseScutilResolvers(string(out))
}
