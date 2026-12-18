package main

// SSH lewat Cloudflare: SSH dibungkus WebSocket (wss://<host>/tunnelku-ws).
//
// Proxy Cloudflare (awan oranye) hanya meneruskan HTTP/HTTPS, tidak meneruskan SSH
// mentah. WebSocket diteruskan di semua paket Cloudflare, dan bagi firewall kantor
// terlihat seperti browsing biasa ke Cloudflare dengan sertifikat yang sah.
// Di VPS: Cloudflare -> sslh:443 -> Nginx (server_name <host>) -> websockify -> sshd.
//
// Mode ini dipilih otomatis kalau nama VPS mengarah ke IP Cloudflare, jadi pindah
// jalur cukup dengan menyalakan/mematikan awan oranye, tanpa kode akses baru.
// ssh tersambung ke relay lokal 127.0.0.1:<acak>; kunci host tetap dicatat atas
// nama "[host]:443" seperti mode SSH langsung.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const wsPath = "/tunnelku-ws"

// wsRootCAs: nil = CA sistem (termasuk CA kantor yang dipasang di keychain). Untuk tes.
var wsRootCAs *x509.CertPool

// Rentang IPv4 Cloudflare (https://www.cloudflare.com/ips-v4).
var cloudflareV4 = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// behindCloudflare: nama VPS di-proxy Cloudflare (awan oranye).
func behindCloudflare(ips []string) bool {
	for _, s := range ips {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		for _, p := range cloudflareV4 {
			if p.Contains(a) {
				return true
			}
		}
	}
	return false
}

// dialSSHOverWS membuka wss://host/tunnelku-ws lewat addr (IP:port yang sudah
// di-resolve, supaya rute pengecualian helper berlaku untuk koneksi ini) dan
// memastikan di baliknya sshd: sshd selalu mengirim banner "SSH-" lebih dulu.
func dialSSHOverWS(host, addr string, timeout time.Duration) (net.Conn, error) {
	nd := &net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}
	d := websocket.Dialer{
		NetDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return nd.DialContext(ctx, network, addr)
		},
		// Sertifikat diperiksa normal: yang menjawab adalah Cloudflare.
		TLSClientConfig:  &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: wsRootCAs},
		HandshakeTimeout: timeout,
		Subprotocols:     []string{"binary"}, // websockify: data biner apa adanya
		ReadBufferSize:   64 * 1024,
		WriteBufferSize:  64 * 1024,
	}
	ws, resp, err := d.Dial("wss://"+host+wsPath, http.Header{"User-Agent": []string{"TunnelKu"}})
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("server menjawab %s (VPS belum disetup ulang untuk Cloudflare?)", resp.Status)
		}
		return nil, err
	}
	c := &wsConn{ws: ws}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	banner := make([]byte, 4)
	if _, err := io.ReadFull(c, banner); err != nil {
		c.Close()
		return nil, fmt.Errorf("tidak ada balasan SSH di balik WebSocket: %v", err)
	}
	if !bytes.Equal(banner, []byte("SSH-")) {
		c.Close()
		return nil, errors.New("di balik WebSocket bukan SSH")
	}
	_ = c.SetReadDeadline(time.Time{})
	c.pre = banner
	return c, nil
}

// wsConn: koneksi WebSocket sebagai aliran byte biasa (net.Conn).
type wsConn struct {
	ws  *websocket.Conn
	pre []byte    // byte yang sudah terbaca saat memeriksa banner
	r   io.Reader // pesan yang sedang dibaca
}

func (c *wsConn) Read(b []byte) (int, error) {
	if len(c.pre) > 0 {
		n := copy(b, c.pre)
		c.pre = c.pre[n:]
		return n, nil
	}
	for {
		if c.r == nil {
			_, r, err := c.ws.NextReader()
			if err != nil {
				return 0, err
			}
			c.r = r
		}
		n, err := c.r.Read(b)
		if err == io.EOF {
			c.r = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (c *wsConn) Write(b []byte) (int, error) {
	if err := c.ws.WriteMessage(websocket.BinaryMessage, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *wsConn) Close() error                       { return c.ws.Close() }
func (c *wsConn) LocalAddr() net.Addr                { return c.ws.LocalAddr() }
func (c *wsConn) RemoteAddr() net.Addr               { return c.ws.RemoteAddr() }
func (c *wsConn) SetReadDeadline(t time.Time) error  { return c.ws.SetReadDeadline(t) }
func (c *wsConn) SetWriteDeadline(t time.Time) error { return c.ws.SetWriteDeadline(t) }
func (c *wsConn) SetDeadline(t time.Time) error {
	_ = c.ws.SetReadDeadline(t)
	return c.ws.SetWriteDeadline(t)
}

// relayOnce membuka listener 127.0.0.1:<acak> yang menerima tepat satu koneksi
// (dari ssh) lalu menyambungkannya ke up. stop menutup semuanya; aman dipanggil
// berkali-kali.
func relayOnce(up net.Conn) (port int, stop func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	var once sync.Once
	var mu sync.Mutex
	var down net.Conn
	stop = func() {
		once.Do(func() {
			ln.Close()
			up.Close()
			mu.Lock()
			if down != nil {
				down.Close()
			}
			mu.Unlock()
		})
	}
	go func() {
		c, err := ln.Accept()
		ln.Close()
		if err != nil {
			stop()
			return
		}
		mu.Lock()
		down = c
		mu.Unlock()
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
		<-done
		stop()
	}()
	return ln.Addr().(*net.TCPAddr).Port, stop, nil
}

// sshRelayArgs: ssh tersambung ke relay lokal, tapi kunci host tetap dicatat atas
// nama VPS di port 443 (sama dengan mode SSH langsung, jadi known_hosts tidak berubah).
func sshRelayArgs(host string) []string {
	alias := host
	if bypassPort != 22 {
		alias = fmt.Sprintf("[%s]:%d", host, bypassPort)
	}
	return []string{"-o", "HostName=127.0.0.1", "-o", "HostKeyAlias=" + alias, "-o", "CheckHostIP=no"}
}

// openCloudflareRelay: kalau host di-proxy Cloudflare, buka WebSocket + relay lokal.
// ok=false berarti host tidak di belakang Cloudflare: pakai SSH langsung.
func openCloudflareRelay(host string, ips []string) (port int, stop func(), ok bool, err error) {
	if !behindCloudflare(ips) {
		return 0, nil, false, nil
	}
	up, err := dialSSHOverWS(host, net.JoinHostPort(ips[0], fmt.Sprint(bypassPort)), 15*time.Second)
	if err != nil {
		return 0, nil, true, fmt.Errorf("Tidak bisa menyambung ke %s lewat Cloudflare (WebSocket %s): %v", host, wsPath, err)
	}
	port, stop, err = relayOnce(up)
	if err != nil {
		up.Close()
		return 0, nil, true, fmt.Errorf("Relay lokal gagal: %v", err)
	}
	return port, stop, true, nil
}
