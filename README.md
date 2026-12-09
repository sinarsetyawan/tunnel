# TunnelKu

Aplikasi desktop VPN (macOS dan Windows) yang melewatkan **seluruh trafik laptop lewat VPS milikmu sendiri**, di atas **TCP 443**, jadi tetap jalan di jaringan yang memblokir UDP atau port selain 443.

```
Laptop ──utun/Wintun──▶ tunnelku-core (TCP/IP userspace)
                            │ SOCKS 127.0.0.1:1080
                            ▼
                         ssh -L ──TCP 443──▶ VPS: sslh ──▶ sshd ──▶ microsocks ──▶ internet
```

- Aplikasi: Go + [Wails v2](https://wails.io), di folder `wails/` (.dmg sekitar 8 MB, exe Windows sekitar 19 MB).
- Helper jaringan `tunnelku-core` (Go, di `core/`): membuat interface virtual (`utun` di macOS, Wintun di Windows), mengarahkan seluruh IPv4 ke sana, lalu menyalurkan tiap koneksi lewat SOCKS. DNS diubah jadi DNS-over-TCP lewat VPS dan disimpan di cache.
- Di VPS hanya ada sslh + microsocks + user `tunnelku`. Panduan sisi VPS: **"Panduan Setup VPS untuk TunnelKu"**.

## Build

Butuh Go. Untuk macOS juga Xcode Command Line Tools; aplikasinya untuk macOS 13+.

```bash
core/build.sh                                         # helper -> bin/ (macOS, Windows, Linux)
cd wails
go run ./cmd/admin-password admin@kantor.co.id        # email + hash password admin -> config/admins.json (tidak ikut git)
go test ./...                                         # skrip VPS, hash password, alur akses
./build.sh                                            # macOS -> build/TunnelKu.app + .dmg
GOOS=windows ./build.sh                               # Windows -> build/windows/TunnelKu.exe + .zip
```

Opsi `build.sh`:
- `ARCH=amd64` untuk Mac Intel; `ARCH=arm64` untuk Windows ARM.
- `NO_DMG=1` melewati pembuatan dmg.
- `DEVTOOLS=1` menyalakan Inspector (klik kanan → Inspect Element) untuk mencari error di tampilan.

`config/admins.json` dan helper ditanam ke dalam aplikasi saat build. Mengubah password admin berarti build ulang.

## Hak admin

- **macOS:** sekali pasang lewat **Pengaturan → Izin sistem macOS**. Helper disalin ke `/Library/PrivilegedHelperTools` (milik root) ditambah satu aturan sudo khusus untuk helper itu, jadi nyala/mati tidak minta password lagi.
- **Windows:** TunnelKu meminta hak administrator lewat UAC setiap dibuka. Helper `tunnelku-core.exe` dan driver Wintun (`wintun.dll`, diunduh dari wintun.net dan dicek checksum-nya saat build) ditanam di exe, lalu dipasang ke `C:\Program Files\TunnelKu` saat VPN dinyalakan. Butuh Windows 10/11 dengan WebView2 dan OpenSSH Client (bawaan Windows 10 1809+).

## Akses per email

Setiap orang memakai VPN atas nama emailnya sendiri, dengan **sertifikat SSH** yang ditandatangani admin. Tidak ada backend: VPS hanya mempercayai CA admin.

| | Admin | Pengguna |
|---|---|---|
| Ditentukan oleh | Email ada di `config/admins.json` **dan** memegang kunci CA + akses root VPS | Email yang didaftarkan admin |
| Halaman | Akun, **Pengguna**, Pengaturan (VPS) | Akun |
| Login ke VPS sebagai | `tunnelku` (sertifikat); cadangan: root | `tunnelku` (sertifikat) |

**Password:** admin masuk dengan password yang hash-nya ada di `config/admins.json` (password aslinya tidak pernah disimpan). Fitur admin terkunci lagi setiap kali aplikasi dibuka ulang. Pengguna biasa menetapkan password sendiri saat pertama kali masuk di laptopnya; hash-nya disimpan di `~/.tunnelku/access/<email>/`. Lupa password pengguna: tombol **Lupa password** menghapus data email itu di laptop tersebut, lalu pengguna minta persetujuan ulang ke admin.

**Admin, sekali saja:**
1. macOS: **Pengaturan → Izin sistem macOS** → **Pasang (sekali saja)**.
2. **Akun**: masuk dengan email admin.
3. **Pengaturan**: isi alamat VPS, user SSH (root), port, dan SSH key, lalu klik **Setup VPS otomatis**. Kunci CA dibuat di `~/.tunnelku/ca/` (**cadangkan berkas ini**), dan VPS disiapkan: sslh + microsocks, user `tunnelku`, dan blok `Match User tunnelku` di akhir `sshd_config` (dicek `sshd -t`, dikembalikan otomatis kalau gagal).
4. **Akun → Setujui laptop ini**, lalu nyalakan dari **Beranda**.

**Menambah pengguna:**
1. Admin: **Pengguna → Daftarkan email**.
2. Pengguna: pasang TunnelKu, **Akun → Masuk** dengan email itu, lalu kirim **kode permintaan** (`TKMINTA1:…`) ke admin.
3. Admin: tempel di **Pengguna → Setujui permintaan**, pilih masa berlaku, lalu kirim balik **kode akses** (`TKAKSES1:…`).
4. Pengguna: tempel kode akses di **Akun**, lalu nyalakan dari **Beranda**.

**Mengelola:** **Perpanjang** membuat kode akses baru tanpa minta kode permintaan lagi. **Cabut** memasukkan sertifikatnya ke daftar cabut (KRL) dan langsung memutus sesi VPN yang berjalan; pengguna lain tersambung ulang otomatis. Kolom **Terakhir tersambung** diambil dari log sshd (`ID <email>`).

Yang tersimpan di VPS: `/etc/tunnelku/ca.pub`, `users.json` (daftar pengguna), dan `revoked.krl`. User `tunnelku` hanya bisa login dengan sertifikat, tanpa shell, dan hanya boleh membuka jalur ke `127.0.0.1:1080`.

**Pindah VPS** (mis. ke server yang lebih dekat supaya latensi rendah): jalankan Setup VPS di server baru dengan laptop admin yang sama (kunci CA tetap), salin `/etc/tunnelku/users.json` dan `revoked.krl` dari VPS lama, lalu arahkan nama domain VPS ke IP baru. Kode akses yang sudah dibagikan tetap berlaku.

## Struktur

```
core/                  helper Go tunnelku-core
  tun2socks.go         mode tunsocks: interface virtual + netstack + SOCKS, uji kesehatan jalur
  socks.go             klien SOCKS5 + kolam koneksi hangat (latensi rendah)
  dnscache.go          cache DNS untuk kueri lewat VPS
  splittunnel.go       domain yang dikecualikan (tetap lewat jalur asli)
  netos_unix.go        rute & DNS macOS (route, ifconfig, networksetup)
  netos_windows.go     rute & DNS Windows (winipcfg, Wintun)
  build.sh             build macOS/Windows/Linux ke ../bin
bin/                   hasil build helper (tidak ikut git)
config/                admins.json (tidak ikut git), admins.example.json: contohnya
wails/                 aplikasi desktop
  main.go, app.go      jendela Wails & metode yang dipanggil tampilan
  tunsocks.go          ssh -L ke :443 + helper, sambung ulang otomatis
  access.go, users.go  akses per email: kunci, CA, kode permintaan/akses, daftar pengguna & KRL di VPS
  vps.go               Setup VPS otomatis (assets/provision.sh.tmpl) & perintah admin lewat SSH
  privileged_*.go      hak admin per OS
  frontend/src/        tampilan (HTML/CSS/JS); api-wails.js menghubungkannya ke Go
  cmd/admin-password/  membuat hash password admin
  build.sh             build .app/.dmg macOS dan exe Windows
```

Protokol helper: baris pertama stdin = konfigurasi JSON; stdout = event JSON per baris (`log`, `ready`, `status`, `fatal`, `stopped`); stdin ditutup = helper membongkar routing lalu berhenti, jadi routing tidak tertinggal kalau aplikasi ditutup atau crash.

## Catatan

- Semua input divalidasi sebelum masuk ke skrip VPS, untuk mencegah injeksi perintah.
- Jaringan lokal (10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10) dan domain yang dikecualikan tetap lewat jalur asli.
- UDP selain DNS tidak dilewatkan (QUIC/HTTP3 otomatis mundur ke TCP).
- macOS: menutup jendela tidak memutus VPN; **Quit** memutusnya. Windows: menutup jendela langsung keluar dan memutus VPN.
- Latensi ditentukan jarak ke VPS: setiap koneksi baru tetap butuh minimal satu kali bolak-balik ke VPS. VPS di Jakarta/Singapura jauh lebih cepat daripada di Eropa.
