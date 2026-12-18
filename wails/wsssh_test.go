package main

import (
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestBehindCloudflare(t *testing.T) {
	if !behindCloudflare([]string{"104.21.32.1"}) || !behindCloudflare([]string{"172.67.1.1"}) {
		t.Error("IP Cloudflare harus dikenali")
	}
	if behindCloudflare([]string{"46.247.108.218"}) || behindCloudflare(nil) {
		t.Error("IP VPS biasa bukan Cloudflare")
	}
}

// Server meniru Nginx + websockify: upgrade di /tunnelku-ws, kirim banner SSH, lalu gema.
func testWSServer(t *testing.T, banner string) (addr string) {
	t.Helper()
	up := websocket.Upgrader{Subprotocols: []string{"binary"}}
	mux := http.NewServeMux()
	mux.HandleFunc(wsPath, func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.WriteMessage(websocket.BinaryMessage, []byte(banner))
		for {
			_, m, err := c.ReadMessage()
			if err != nil {
				return
			}
			// dipecah dua pesan: pembaca harus menyambung aliran byte dengan benar
			_ = c.WriteMessage(websocket.BinaryMessage, m[:1])
			_ = c.WriteMessage(websocket.BinaryMessage, m[1:])
		}
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	old := wsRootCAs
	wsRootCAs = pool
	t.Cleanup(func() { wsRootCAs = old })
	return srv.Listener.Addr().String()
}

func TestSSHOverWSRelay(t *testing.T) {
	addr := testWSServer(t, "SSH-2.0-OpenSSH_9\r\n")
	up, err := dialSSHOverWS("example.com", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	port, stop, err := relayOnce(up)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	want := "SSH-2.0-OpenSSH_9\r\n"
	got := make([]byte, len(want))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != want {
		t.Fatalf("banner %q, err %v", got, err)
	}
	_, _ = io.WriteString(c, "halo")
	echo := make([]byte, 4)
	if _, err := io.ReadFull(c, echo); err != nil || string(echo) != "halo" {
		t.Fatalf("gema %q, err %v", echo, err)
	}
}

func TestSSHOverWSRejectsNonSSH(t *testing.T) {
	addr := testWSServer(t, "HTTP/1.1 400 Bad Request\r\n")
	if _, err := dialSSHOverWS("example.com", addr, time.Second); err == nil {
		t.Fatal("balasan bukan SSH harus ditolak")
	}
}
