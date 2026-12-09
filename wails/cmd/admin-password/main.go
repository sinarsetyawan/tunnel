// Atur password admin di config/admins.json (yang disimpan hanya hash scrypt).
//
//	cd wails && go run ./cmd/admin-password admin@kantor.co.id
//
// Format hash sama dengan password.go: scrypt$N$r$p$<salt base64>$<hash base64>.
// Sesudahnya build ulang aplikasi: admins.json ditanam ke dalam aplikasi saat build.
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

const minLength = 8

// Satu pembaca untuk semua prompt: pembaca baru per prompt bisa menelan baris berikutnya.
var stdin = bufio.NewReader(os.Stdin)

var reEmail = regexp.MustCompile(`(?i)^[^\s@]+@[^\s@]+\.[a-z]{2,}$`)

func main() {
	file := flag.String("file", filepath.Join("..", "config", "admins.json"), "lokasi admins.json")
	flag.Parse()
	email := strings.ToLower(strings.TrimSpace(flag.Arg(0)))
	if !reEmail.MatchString(email) {
		fail("Pakai: go run ./cmd/admin-password <email admin>")
	}

	pw := askHidden(fmt.Sprintf("Password baru untuk %s (min. %d karakter): ", email, minLength))
	again := askHidden("Ulangi password: ")
	if pw != again {
		fail("Password tidak sama.")
	}
	if utf8.RuneCountInString(pw) < minLength {
		fail(fmt.Sprintf("Password minimal %d karakter.", minLength))
	}
	hash, err := hashPassword(pw)
	if err != nil {
		fail(err.Error())
	}

	// Kolom lain di berkas (dan urutan admin) dipertahankan.
	data := map[string]any{}
	if b, err := os.ReadFile(*file); err == nil {
		if err := json.Unmarshal(b, &data); err != nil {
			fail(fmt.Sprintf("%s rusak: %v", *file, err))
		}
	}
	list, _ := data["admins"].([]any)
	found := false
	for i, e := range list {
		entry, ok := e.(map[string]any)
		if s, isStr := e.(string); isStr {
			entry, ok = map[string]any{"email": strings.ToLower(strings.TrimSpace(s))}, true
		}
		if !ok {
			continue
		}
		if strings.ToLower(fmt.Sprint(entry["email"])) == email {
			entry["passwordHash"] = hash
			found = true
		}
		list[i] = entry
	}
	if !found {
		list = append(list, map[string]any{"email": email, "passwordHash": hash})
	}
	data["admins"] = list
	out, _ := json.MarshalIndent(data, "", "  ")
	if err := os.MkdirAll(filepath.Dir(*file), 0o755); err != nil {
		fail(err.Error())
	}
	if err := os.WriteFile(*file, append(out, '\n'), 0o600); err != nil {
		fail(err.Error())
	}
	fmt.Printf("Password admin %s disimpan (hash) di %s.\n", email, *file)
	fmt.Println("Build ulang aplikasi (./build.sh) supaya password baru ikut di dalamnya.")
}

func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h, err := scrypt.Key([]byte(pw), salt, 16384, 8, 1, 32)
	if err != nil {
		return "", err
	}
	return strings.Join([]string{"scrypt", "16384", "8", "1",
		base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(h)}, "$"), nil
}

// askHidden membaca satu baris tanpa menampilkan ketikan (stty -echo).
func askHidden(prompt string) string {
	fmt.Print(prompt)
	stty := func(arg string) {
		c := exec.Command("stty", arg)
		c.Stdin = os.Stdin
		_ = c.Run()
	}
	stty("-echo")
	defer func() { stty("echo"); fmt.Println() }()
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		stty("echo")
		fail("\nJalankan dari Terminal (butuh input interaktif).")
	}
	return strings.TrimRight(line, "\r\n")
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}
