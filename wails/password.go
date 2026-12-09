package main

// Hash password scrypt (format sama dengan cmd/admin-password):
// scrypt$N$r$p$<salt base64>$<hash base64>

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

const pwMinLength = 8

func hashPassword(pw string) (string, error) {
	// JS menghitung panjang dalam unit UTF-16; untuk teks biasa sama dengan jumlah rune.
	if utf8.RuneCountInString(pw) < pwMinLength {
		return "", fmt.Errorf("Password minimal %d karakter.", pwMinLength)
	}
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

func verifyPassword(pw, stored string) bool {
	p := strings.Split(stored, "$")
	if len(p) != 6 || p[0] != "scrypt" {
		return false
	}
	N, e1 := strconv.Atoi(p[1])
	r, e2 := strconv.Atoi(p[2])
	par, e3 := strconv.Atoi(p[3])
	salt, e4 := base64.StdEncoding.DecodeString(p[4])
	want, e5 := base64.StdEncoding.DecodeString(p[5])
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || len(want) == 0 {
		return false
	}
	if N > 1<<20 || r > 32 || par > 16 { // batas wajar seperti maxmem 64 MB di JS
		return false
	}
	got, err := scrypt.Key([]byte(pw), salt, N, r, par, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}
