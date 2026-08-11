# PhishLab Batch Scanning CSV

Versi: `1.4.0-redirect-subdomain-visual`

## Tujuan

Fitur batch memungkinkan pengujian ratusan URL dari satu file CSV tanpa menaruh seluruh pekerjaan di satu request HTTP. Browser mengunggah CSV untuk validasi, lalu memanggil endpoint batch satu URL per request dengan concurrency terbatas. Pendekatan ini mencegah request 200+ URL berjalan terlalu lama dan mengurangi risiko timeout Gunicorn.

## Format CSV

Format paling sederhana:

```csv
url
https://example.com
https://google.com
https://github.com
```

Header berikut dikenali sebagai kolom URL: `url`, `link`, `target_url`, `target`, `website`, dan `uri`. Jika tidak ada header tersebut, PhishLab memakai kolom pertama. Delimiter koma, titik koma, tab, dan pipe dideteksi otomatis. Encoding harus UTF-8.

Contoh dengan metadata tambahan:

```csv
id,url,label
1,https://example.com,benign
2,https://contoh.test,unknown
```

## Batas

- Ukuran CSV: maksimal 1 MB.
- Jumlah URL default: maksimal 2.000 per file.
- Ubah batas jumlah URL melalui `MAX_BATCH_URLS` pada `.env`.
- Panjang dan validasi setiap URL tetap mengikuti proteksi scan tunggal.

## Alur UI

1. Buka PhishLab.
2. Pada **Batch Scanning CSV**, pilih file `.csv`.
3. Klik **UPLOAD + SCAN**.
4. CSV divalidasi oleh `/api/batch/parse`.
5. Browser menjalankan dua worker dengan jeda antarscan. Setiap URL diproses oleh `/api/batch/check`.
6. Progress, status, risk score, root domain, VirusTotal M/S, dan alasan utama muncul di tabel.
7. Klik **DETAIL** untuk melihat explainability lengkap sebuah URL.
8. Klik **EXPORT CSV** untuk mengunduh seluruh hasil yang sudah selesai.
9. Tombol **STOP** menghentikan pengambilan item baru; request yang sedang aktif dibiarkan selesai.

## Endpoint API

### Parse CSV

`POST /api/batch/parse` dengan `multipart/form-data`, field file bernama `file`.

Contoh response:

```json
{
  "count": 250,
  "max_urls": 2000,
  "engine_version": "1.4.0-redirect-subdomain-visual",
  "items": [
    {"row": 2, "url": "https://example.com"}
  ]
}
```

### Scan satu item batch

`POST /api/batch/check`

```json
{"url":"https://example.com"}
```

Response memiliki dua bagian: `summary` untuk tabel/export dan `detail` berisi hasil explainability penuh yang sama dengan scan tunggal.

## Kolom export hasil

`row,input_url,status,risk_score,risk_label,normalized_url,final_url,root_domain,redirect_count,vt_malicious,vt_suspicious,vt_harmless,vt_undetected,primary_reasons,error,engine_version`

## Catatan VirusTotal

Batch tetap berjalan jika VirusTotal sedang tidak tersedia atau rate-limited. Pada kondisi tersebut sinyal VirusTotal berstatus `unknown` dan tidak menambah skor hanya karena API gagal. Kapasitas pemanggilan VirusTotal bergantung pada API key/plan yang digunakan, jadi dataset besar dapat membutuhkan penyesuaian cadence sesuai quota akun Anda.

## Pengujian

```bash
python -m unittest -v tests/test_explainability.py
```

Test mencakup parser CSV ber-header, tanpa header, delimiter titik koma, compact result, dan seluruh regression test explainability sebelumnya.
