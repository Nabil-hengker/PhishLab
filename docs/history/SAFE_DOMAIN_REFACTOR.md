# PhishLab v1.5.0 — SAFE_DOMAINS menjadi PROTECTED_DOMAINS

Versi engine: `1.5.0-protected-domain-reference`

## Tujuan perubahan

Pada versi sebelumnya, domain yang tidak ada di `SAFE_DOMAINS` mendapat `+25` dan cenderung menjadi `PERINGATAN`. Pendekatan ini menyebabkan false warning karena daftar lokal tidak mungkin memuat seluruh domain sah di internet.

Pada v1.5.0:

- `SAFE_DOMAINS` diganti menjadi `PROTECTED_DOMAINS`.
- Domain yang **ada** di daftar: impact `0`.
- Domain yang **tidak ada** di daftar: impact `0`.
- Daftar tidak menentukan status `AMAN`/`PERINGATAN`.
- Daftar hanya dipakai sebagai referensi Visual Distance, Levenshtein/Jaro-Winkler, homograph, typosquatting, brand impersonation, dan subdomain impersonation.
- Domain protected tetap menjalani seluruh pemeriksaan; tidak ada security bypass.

## Decision engine baru

Prioritas status:

1. `BAHAYA` jika ada signal critical / minimum status BAHAYA.
2. `MENCURIGAKAN` jika ada minimum status MENCURIGAKAN.
3. `PERINGATAN` jika ada minimum status PERINGATAN.
4. `AMAN` bila tidak ada indikator aktif yang melewati ambang.

Dengan demikian, domain di luar `PROTECTED_DOMAINS` dapat menjadi `AMAN` jika VirusTotal bersih, domain tidak baru, tidak ada homograph/typosquatting/subdomain impersonation, dan tidak ada indikator lain.

## Contoh

`https://contohlama.xyz` (domain lama, VT bersih, tanpa indikator lain):
- Protected reference: info, impact 0
- WHOIS: pass, impact 0
- VT: pass, impact 0
- final: `AMAN`, risk 0

`https://gooogle.com`:
- tidak harus ada di PROTECTED_DOMAINS
- Visual Distance terhadap `google.com` sangat tinggi
- final: `BAHAYA`

`https://google.com` dengan VirusTotal 3 malicious:
- protected reference: pass, impact 0
- VT: critical +100
- final: `BAHAYA`

## Instalasi

1. Ganti `app.py` dengan versi v1.5.0.
2. Jika Docker, rebuild tanpa cache:

```bash
docker compose down --remove-orphans
docker compose build --no-cache
docker compose up -d --force-recreate
```

3. Verifikasi versi:

```bash
curl http://127.0.0.1:8000/health
```

Harus mengandung:

```json
{"status":"healthy","service":"phishlab","version":"1.5.0-protected-domain-reference"}
```

## Test

```bash
python -m unittest -v tests/test_explainability.py
```

Expected: 19 test `OK`.
