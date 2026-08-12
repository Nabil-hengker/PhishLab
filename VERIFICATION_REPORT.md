# Verification Report — PhishLab 2.1.0-homograph-core

Verification ini khusus untuk perubahan v2.1 pada paket kerja saat ini.

## Pemeriksaan yang dijalankan pada build ini

- Python syntax compile untuk seluruh source utama, scripts, experiments, dan tests.
- 13 test baru/terkait v2.1 (`tests/test_idna_engine.py` + `tests/test_dataset_generator.py`): **PASS** pada environment build.
- IDNA non-transitional smoke: `faß.de` mempertahankan U-label `faß.de`.
- Invalid IDNA smoke: label emoji ditolak sebagai invalid.
- Resolved-script smoke:
  - `pаypаl` (Latin + Cyrillic) -> resolved set kosong / mixed-script;
  - kombinasi Hiragana + Katakana -> `Jpan`, tidak false mixed;
  - contoh Han/CJK tetap mempunyai resolved set yang sesuai, tidak false mixed.
- Controlled generator smoke: 21 protected brands menghasilkan 108 baris sintetis/control pada `.test`.
- Dataset validator pada output generator: **0 error, 0 warning**.
- Homograph-Core zero-network synthetic consistency smoke: seluruh 108 baris generator menghasilkan kelas homograph/control yang konsisten dengan tujuan generator pada harness lokal. Ini **bukan** pengukuran accuracy eksternal.
- Source release diperiksa agar tidak menyertakan `.env`, `.git`, virtual environment, atau API key.

## Catatan environment

Build sandbox memiliki `idna 3.17` (Unicode data 17.0.0) dan `regex 2026.5.9`. Keduanya sama dengan dependency yang dipin pada rilis ini.

Full Flask regression suite lama tidak dijalankan ulang di build sandbox ini karena beberapa dependency aplikasi tidak tersedia dan sandbox tidak memiliki akses pip eksternal. Setelah instalasi `requirements.txt`, jalankan:

```bash
python -m unittest -v tests/test_explainability.py tests/test_homograph_engine.py tests/test_idna_engine.py tests/test_dataset_generator.py
```

Jangan menjalankan eksperimen final apabila suite tersebut gagal.

## Perubahan v2.1 yang disengaja

1. IDN diproses melalui `idna_engine.py`: UTS #46 non-transitional -> IDNA2008 validation -> A-label/U-label.
2. Mixed-script ditentukan menggunakan `Script_Extensions` + UTS #39 resolved script set, bukan sekadar jumlah nilai `Script`.
3. `POST /api/homograph` adalah mode khusus zero-network dan mengembalikan `phishing_verdict=null`; confusability bukan bukti langsung phishing.
4. `scripts/generate_homograph_dataset.py` hanya menghasilkan target sintetis pada reserved `.test` dan tidak melakukan DNS/HTTP/WHOIS/VT.

## Known limitations

- Full UTS #39 `bidiSkeleton` belum diimplementasikan.
- Script_Extensions bergantung pada versi `regex` yang dipin; versi dependency adalah bagian dari reproducibility metadata.
- Protected-brand coverage bergantung pada `data/protected_brands.csv`.
- Generator tidak dapat membentuk whole-script confusable valid untuk setiap brand; kasus yang tidak valid dilewati dan dilaporkan sebagai warning.
- Final empirical accuracy belum boleh diklaim sebelum dataset independen dan final test protocol dijalankan.
