package main

// Utilitas jaringan & sistem lokal.

import (
	"os"
	"strings"
)

func expandHome(p string) string {
	if strings.HasPrefix(p, "~") {
		home, _ := os.UserHomeDir()
		return home + strings.TrimPrefix(p, "~")
	}
	return p
}

// shQuote: kutip tunggal yang aman untuk bash ('...' dengan ' -> '\”).
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
