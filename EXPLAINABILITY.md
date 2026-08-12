# Explainability — PhishLab 2.1

PhishLab menggunakan explanation trace berbasis signal. Setiap signal memiliki:

- `code`
- `title`
- `level`
- `score_impact`
- `evidence`
- `explanation`
- `source`
- optional `details`

## Signal homograph utama

### `UNICODE_SCRIPT_PROFILE`
Mencatat script Unicode yang ditemukan dan apakah label mixed-script. Signal ini informasional.

### `HOMOGRAPH_CONFUSABLE`
Aktif ketika label kandidat dan label brand referensi memiliki UTS #39 internal skeleton yang sama tetapi string aktual berbeda. `details.character_evidence` menunjukkan karakter, code point, script, dan prototype confusable.

### `BRAND_TLD_MISMATCH`
Label brand sama pada suffix/TLD berbeda. Signal ini hanya warning dan **tidak otomatis `BAHAYA`**.

### `VISUAL_DISTANCE_SCORE`
Baseline string/visual similarity menggunakan normalized Levenshtein + Jaro-Winkler. Bila UTS #39 exact confusable sudah aktif, signal ini tidak menambah skor untuk mencegah double counting.

### `PUNYCODE_DECODE`
Mencatat transformasi hostname ASCII `xn--` ke Unicode sebelum analisis.

## Evidence completeness

Top-level output memuat `analysis_state` dan `evidence_coverage`. Ini memisahkan "tidak ditemukan risiko" dari "evidence eksternal tidak tersedia".

## Skor

`risk_score` dan `homograph_score` adalah **skor heuristik**, bukan probabilitas statistik. Akurasi empiris hanya boleh diklaim setelah evaluasi pada final test set yang dibekukan.
