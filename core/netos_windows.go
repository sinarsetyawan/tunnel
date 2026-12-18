//go:build windows

package main

// Pengaturan jaringan Windows lewat IP Helper API (winipcfg), tanpa route.exe /
// netsh: tidak bergantung pada bahasa Windows dan tidak memunculkan jendela konsol.
//
// Interface TUN dibuat Wintun (wintun.dll harus ada di folder yang sama dengan
// helper). Adapter Wintun ikut hilang saat helper berhenti - termasuk kalau
// crash - beserta rute dan DNS yang menempel padanya.

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const tunName = "TunnelKu"

const afInet = winipcfg.AddressFamily(windows.AF_INET)

var (
	netMu   sync.Mutex
	tunLUID winipcfg.LUID // interface TUN kita; dikecualikan saat mencari jalur asli
	// Rute pengecualian yang kita pasang sendiri. Hanya ini yang boleh dihapus:
	// Windows punya rute bawaan (mis. 169.254.0.0/16) dengan prefix yang sama.
	pinned = map[netip.Prefix]pinnedRoute{}
)

type pinnedRoute struct {
	luid winipcfg.LUID
	gw   netip.Addr
}

type winDefaultRoute struct {
	gw     netip.Addr
	luid   winipcfg.LUID
	alias  string
	metric uint32
}

// defaultRoutes: default route IPv4 milik interface fisik, yang paling diutamakan
// Windows (metrik rute + metrik interface terkecil) di depan.
func defaultRoutes() []winDefaultRoute {
	rows, err := winipcfg.GetIPForwardTable2(afInet)
	if err != nil {
		return nil
	}
	netMu.Lock()
	own := tunLUID
	netMu.Unlock()
	var out []winDefaultRoute
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.Prefix().Bits() != 0 || r.InterfaceLUID == own {
			continue
		}
		gw := r.NextHop.Addr()
		if !gw.Is4() || gw.IsUnspecified() {
			continue
		}
		m := r.Metric
		if ifc, err := r.InterfaceLUID.IPInterface(afInet); err == nil {
			if !ifc.Connected {
				continue
			}
			m += ifc.Metric
		}
		alias := ""
		if ifr, err := r.InterfaceLUID.Interface(); err == nil {
			alias = ifr.Alias()
		}
		out = append(out, winDefaultRoute{gw, r.InterfaceLUID, alias, m})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].metric < out[j].metric })
	return out
}

// conflictingVPNs: interface lain (VPN seperti Cloudflare WARP, FortiClient) yang
// memasang rute internet lebih spesifik daripada 0.0.0.0/1 + 128.0.0.0/1 milik
// TunnelKu. Rute yang lebih spesifik selalu menang, jadi trafik ke alamat itu
// tidak masuk tunnel - dan kalau VPN itu juga menangkap koneksinya sendiri lewat
// TunnelKu, keduanya saling memutar trafik (log penuh kegagalan, SSH putus).
func conflictingVPNs() []string {
	rows, err := winipcfg.GetIPForwardTable2(afInet)
	if err != nil {
		return nil
	}
	netMu.Lock()
	own := tunLUID
	netMu.Unlock()
	physical := map[winipcfg.LUID]bool{}
	for _, r := range defaultRoutes() {
		physical[r.luid] = true
	}
	seen := map[string]bool{}
	var out []string
	for i := range rows {
		r := &rows[i]
		p := r.DestinationPrefix.Prefix()
		if p.Bits() < 1 || p.Bits() > 24 || r.InterfaceLUID == own || physical[r.InterfaceLUID] {
			continue
		}
		if !p.Addr().Is4() || isLocalDest(p.Addr()) || p.Addr().IsMulticast() || p.Addr().IsLoopback() {
			continue
		}
		if ifc, err := r.InterfaceLUID.IPInterface(afInet); err != nil || !ifc.Connected {
			continue
		}
		alias := "interface tidak dikenal"
		if ifr, err := r.InterfaceLUID.Interface(); err == nil {
			alias = ifr.Alias()
		}
		if !seen[alias] {
			seen[alias] = true
			out = append(out, alias)
		}
	}
	return out
}

func defaultRoute() (gateway, iface string, err error) {
	r := defaultRoutes()
	if len(r) == 0 {
		return "", "", errors.New("tidak menemukan default route")
	}
	return r[0].gw.String(), r[0].alias, nil
}

func physicalDefaultRoutes(excludeIface string) [][2]string {
	var out [][2]string
	for _, r := range defaultRoutes() {
		if r.alias != excludeIface {
			out = append(out, [2]string{r.gw.String(), r.alias})
		}
	}
	return out
}

// pinRoute memasang rute p lewat gateway asli gw, di interface pemilik gateway itu.
func pinRoute(p netip.Prefix, gw string) error {
	unpinRoute(p)
	g, err := netip.ParseAddr(gw)
	if err != nil {
		return fmt.Errorf("gateway tidak valid: %q", gw)
	}
	var luid winipcfg.LUID
	found := false
	for _, r := range defaultRoutes() {
		if r.gw == g {
			luid, found = r.luid, true
			break
		}
	}
	if !found {
		return fmt.Errorf("interface untuk gateway %s tidak ditemukan", gw)
	}
	err = luid.AddRoute(p, g, 0)
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return nil // rute yang sama sudah ada (bukan milik kita): biarkan
	}
	if err != nil {
		return err
	}
	netMu.Lock()
	pinned[p] = pinnedRoute{luid, g}
	netMu.Unlock()
	return nil
}

func unpinRoute(p netip.Prefix) {
	netMu.Lock()
	r, ok := pinned[p]
	delete(pinned, p)
	netMu.Unlock()
	if ok {
		_ = r.luid.DeleteRoute(p, r.gw)
	}
}

func luidOf(dev tun.Device) (winipcfg.LUID, error) {
	nt, ok := dev.(*tun.NativeTun)
	if !ok {
		return 0, errors.New("bukan perangkat Wintun")
	}
	return winipcfg.LUID(nt.LUID()), nil
}

// tunConfigure memberi alamat ke adapter Wintun, mengarahkan seluruh IPv4 ke sana
// (0.0.0.0/1 + 128.0.0.0/1), dan memberinya metrik terkecil supaya DNS-nya
// diutamakan Windows.
func tunConfigure(dev tun.Device, name, tunIP string, mtu int) error {
	luid, err := luidOf(dev)
	if err != nil {
		return err
	}
	netMu.Lock()
	tunLUID = luid
	netMu.Unlock()
	ip, err := netip.ParseAddr(tunIP)
	if err != nil {
		return fmt.Errorf("tunIp tidak valid: %q", tunIP)
	}
	if err := luid.SetIPAddressesForFamily(afInet, []netip.Prefix{netip.PrefixFrom(ip, 32)}); err != nil {
		return fmt.Errorf("gagal mengatur IP interface %s: %v", name, err)
	}
	onLink := netip.IPv4Unspecified()
	for _, p := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := luid.AddRoute(netip.MustParsePrefix(p), onLink, 0); err != nil {
			return fmt.Errorf("gagal menambah rute %s: %v", p, err)
		}
	}
	ifc, err := luid.IPInterface(afInet)
	if err != nil {
		return fmt.Errorf("gagal membaca interface %s: %v", name, err)
	}
	ifc.UseAutomaticMetric = false
	ifc.Metric = 0
	ifc.NLMTU = uint32(mtu)
	if err := ifc.Set(); err != nil {
		return fmt.Errorf("gagal mengatur metrik interface %s: %v", name, err)
	}
	return nil
}

func tunUnroute(dev tun.Device, name string) {
	if luid, err := luidOf(dev); err == nil {
		_ = luid.FlushRoutes(afInet)
	}
	netMu.Lock()
	tunLUID = 0
	netMu.Unlock()
}

// setSystemDNS: di Windows DNS dipasang di adapter TUN sendiri (bukan per
// "network service" seperti macOS), dan hilang bersama adapternya.
func setSystemDNS(dev tun.Device, service string, dns []string) error {
	luid, err := luidOf(dev)
	if err != nil {
		return err
	}
	var addrs []netip.Addr
	for _, s := range dns {
		if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
			addrs = append(addrs, a)
		}
	}
	return luid.SetDNS(afInet, addrs, nil)
}

func resetSystemDNS(service string) {}

func stopPid(pid int) {
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

// Adapter Wintun (beserta rute 0/1 dan DNS-nya) sudah hilang bersama proses
// helper; yang mungkin tertinggal hanya rute pengecualian di interface fisik,
// yang tidak berbahaya (tetap lewat jalur asli) dan hilang saat restart.
func cleanupLeftovers(st CleanupState) {}

// resolversAfterMove: DNS milik adapter fisik tidak ditimpa tunnel (DNS tunnel
// dipasang di adapter Wintun), jadi cukup dibaca ulang.
func resolversAfterMove(iface string) []netip.Addr { return systemResolvers() }

// systemResolvers: resolver DNS interface fisik, interface default route lebih dulu.
func systemResolvers() []netip.Addr {
	aas, err := winipcfg.GetAdaptersAddresses(afInet, winipcfg.GAAFlagDefault)
	if err != nil {
		return nil
	}
	order := map[winipcfg.LUID]int{}
	for i, r := range defaultRoutes() {
		if _, ok := order[r.luid]; !ok {
			order[r.luid] = i
		}
	}
	sort.SliceStable(aas, func(i, j int) bool {
		oi, iok := order[aas[i].LUID]
		oj, jok := order[aas[j].LUID]
		if iok != jok {
			return iok
		}
		return oi < oj
	})
	var res []netip.Addr
	seen := map[netip.Addr]bool{}
	for _, aa := range aas {
		if aa.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		for d := aa.FirstDNSServerAddress; d != nil; d = d.Next {
			a, ok := netip.AddrFromSlice(d.Address.IP())
			if !ok {
				continue
			}
			a = a.Unmap()
			if !a.Is4() || a.IsLoopback() || a.IsLinkLocalUnicast() || seen[a] {
				continue
			}
			seen[a] = true
			res = append(res, a)
		}
	}
	return res
}
