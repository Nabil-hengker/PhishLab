# Perbaikan Research Readiness v1.6.0

Perubahan dari v1.5.0:

1. `SAFE_DOMAINS` tetap telah direfaktor menjadi `PROTECTED_DOMAINS`; domain tidak dikenal tetap netral.
2. Semua threshold utama dipusatkan pada `EXPERIMENT_CONFIG`.
3. Ditambahkan `config_fingerprint` SHA-256 pendek untuk mendeteksi perubahan konfigurasi.
4. Ditambahkan `EXPERIMENT_ID` dari `.env`.
5. Ditambahkan endpoint `/api/config` untuk snapshot eksperimen.
6. Ditambahkan `processing_time_ms` dan `scan_timestamp_utc` pada setiap scan.
7. VirusTotal menyimpan state dan `last_analysis_date_utc` bila tersedia.
8. Batch parser mempertahankan metadata penelitian seperti `ground_truth`, `category`, `source`, `attack_type`, dan kolom CSV lainnya.
9. Export batch menyimpan metadata dataset, error type, timing, version, experiment id, dan config fingerprint.
10. Error scan diklasifikasikan (DNS_UNRESOLVED, SSRF_BLOCKED, REDIRECT_ERROR, INVALID_URL, INTERNAL_ERROR).
11. `visual_skeleton()` diperbaiki dari normalisasi Unicode yang sebelumnya tertulis dua kali.
12. User-Agent scanner disinkronkan dengan versi engine.
13. WHOIS multi-date dinormalisasi dengan memilih tanggal pembuatan paling awal dan UTC.
14. Docker research mode menggunakan 1 worker + 4 threads karena limiter `memory://` tidak dibagi antar-worker.
15. Ditambahkan `evaluate_results.py` untuk confusion matrix dan metrik penelitian.
16. Ditambahkan template dataset penelitian dan protokol eksperimen final.

## Yang sengaja tidak diubah
Threshold deteksi inti yang telah ditetapkan pada v1.5 tetap secara semantik sama; nilai hanya dipindahkan ke konfigurasi terpusat. Ini menghindari tuning baru hanya karena melihat dataset development lama.

## Keterbatasan yang tetap harus dilaporkan
- VirusTotal/WHOIS/DNS/redirect bersifat dinamis.
- DNS validation dan request HTTP tetap memiliki potensi TOCTOU/DNS rebinding pada level network resolver; prototipe telah memblokir IP nonpublik pada setiap redirect, tetapi pinning DNS/TLS penuh belum diterapkan.
- `VISUAL_CONFUSABLES` bukan implementasi penuh Unicode confusables standard.
- `PROTECTED_DOMAINS` adalah reference set brand, bukan daftar universal semua merek.
- WHOIS dapat tidak tersedia untuk sebagian TLD/domain.
