# PhishLab Backend Hardening v1.5.0

Versi engine: `1.5.0-protected-domain-reference`

Dokumen ini menjelaskan tiga penguatan utama pada backend.

## 1. URL Shortener / Redirect Resolution

PhishLab sekarang melakukan resolusi redirect **sebelum** analisis domain final.

Alur:

```text
input URL
  -> normalize_url()
  -> detect shortener root domain
  -> HTTP HEAD allow_redirects=False
  -> validasi Location
  -> normalize + SSRF validation pada setiap hop
  -> GET stream fallback bila HEAD tidak memberi redirect yang berguna
  -> final_url
  -> analisis domain final
```

Shortener yang dikenali antara lain `bit.ly`, `tinyurl.com`, `t.co`, `goo.gl`, `ow.ly`, `is.gd`, `cutt.ly`, `rebrand.ly`, `buff.ly`, `shorturl.at`, `tiny.cc`, dan `rb.gy`.

Backend tidak menganggap shortener sebagai phishing. Shortener hanya memaksa resolusi tujuan akhir secara ketat. Maksimum redirect dinaikkan menjadi 8 dan redirect loop diblokir.

Jika shortener mengarah ke hostname Punycode, koneksi ke hostname Punycode tidak diteruskan. Analyzer lokal akan menilai hostname final tersebut.

## 2. Subdomain vs Root Domain

Backend memakai `tldextract` untuk menghasilkan:

```text
hostname: paypal.com.evil.com
subdomain: paypal.com
domain: evil
suffix: com
root_domain: evil.com
```

Whitelist hanya diterapkan pada `root_domain`, bukan pada teks yang muncul di subdomain.

Rule `SUBDOMAIN_IMPERSONATION` mendeteksi dua pola:

- domain resmi lengkap berada di subdomain domain lain, contoh `paypal.com.evil.com` -> critical `+85`;
- nama merek berada di subdomain domain lain, contoh `paypal-login.evil.com` atau `accountfacebook.blogspot.com` -> warning `+55` dan minimum `MENCURIGAKAN`.

## 3. Visual Distance Score

Punycode tidak lagi otomatis diberi `+100` hanya karena mengandung `xn--`.

Pipeline:

```text
ASCII/Punycode hostname
 -> IDNA decode
 -> Unicode hostname
 -> visual skeleton/confusable normalization
 -> compare registrable domain label with protected domains
 -> Levenshtein similarity
 -> Jaro-Winkler similarity
 -> combined Visual Distance Score
```

Rumus:

```text
LevenshteinSimilarity = 1 - distance / max_length
VisualScore = 45% * LevenshteinSimilarity + 55% * JaroWinkler
```

`VisualScore` ditampilkan pada skala `0..100`.

Threshold saat ini:

- `VisualScore >= 96`, atau `Levenshtein <= 1` dan `VisualScore >= 90` -> critical, `BAHAYA`;
- `VisualScore >= 90`, atau `Levenshtein <= 2` dan `VisualScore >= 84` -> warning, minimum `MENCURIGAKAN`;
- di bawah threshold -> tidak dianggap visual impersonation.

Contoh:

```text
xn--80ak6aa92e.com
 -> аррӏе.com
 -> visual skeleton: apple.com
 -> closest protected domain: apple.com
 -> VisualScore: 100
 -> BAHAYA
```

Contoh typo:

```text
gooogle.com
 -> closest: google.com
 -> Levenshtein: 1
 -> Jaro-Winkler tinggi
 -> BAHAYA
```

## Protected domains

`PROTECTED_DOMAINS` menjadi daftar referensi domain yang dibandingkan pada Visual Distance dan tidak berfungsi sebagai whitelist classifier. Versi ini menambah beberapa domain populer seperti PayPal, WhatsApp, Amazon, Netflix, LinkedIn, Yahoo, Dropbox, Adobe, Office, dan Microsoft Online.

Untuk deployment penelitian, daftar tersebut sebaiknya dipindahkan ke file konfigurasi/database agar dapat dikelola tanpa mengubah source code.

## Regression Test

Jalankan:

```bash
python -m unittest -v tests/test_explainability.py
```

Test v1.4 mencakup:

- shortener HEAD -> Punycode final URL;
- GET fallback bila HEAD shortener tidak memberi redirect;
- shortener hidden homograph -> final status BAHAYA;
- `paypal.com.evil.com` -> root domain tetap `evil.com`;
- Punycode Apple homograph -> Visual Distance critical;
- `gooogle.com` -> Levenshtein + Jaro-Winkler critical;
- regression VirusTotal, batch CSV, protected-domain reference, WHOIS, dan status lama.


## Refactor SAFE_DOMAINS -> PROTECTED_DOMAINS

- Domain di luar daftar: impact `0`, bukan `+25`.
- Domain di dalam daftar: impact `0`, bukan `-30`.
- Tidak ada early return/bypass untuk domain terlindungi.
- Status `AMAN` dapat diberikan pada domain di luar daftar apabila tidak ada indikator risiko aktif.
- Daftar tetap dipakai untuk mendeteksi typosquatting, homograph, Visual Distance, dan subdomain impersonation.
