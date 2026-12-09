package main

// Bagian bersama jalur SOCKS ke VPS.
// SSH ke VPS lewat TCP 443 (sslh) membuka SOCKS lokal ke microsocks di VPS.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	socksPort       = 1080 // SOCKS lokal di laptop
	remoteSocksPort = 1080 // microsocks di VPS (127.0.0.1 saja)
	bypassPort      = 443  // sslh di VPS
)

// Cek tunnel benar-benar hidup, bukan cuma proses ssh-nya: salam SOCKS5 lalu
// CONNECT ke example.com:80 lewat VPS.
func socksHealthy(timeout time.Duration) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", socksPort), timeout)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || buf[0] != 0x05 || buf[1] != 0x00 {
		return false
	}
	host := "example.com"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}, host...)
	req = append(req, 0x00, 0x50)
	if _, err := c.Write(req); err != nil {
		return false
	}
	if _, err := io.ReadFull(c, buf); err != nil {
		return false
	}
	return buf[0] == 0x05 && buf[1] == 0x00
}

// readJSONLines: baca stdout helper per baris; baris JSON ke onEvent, sisanya ke onText.
func readJSONLines(r io.Reader, onEvent func(map[string]any), onText func(string)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(line), &ev) == nil {
			onEvent(ev)
		} else if onText != nil {
			onText(line)
		}
	}
}

func readLines(r io.Reader, fn func(string)) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" {
			fn(s)
		}
	}
}
