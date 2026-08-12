# Homograph Research Guide

## Tujuan

PhishLab 2.1 dirancang agar penelitian dapat memisahkan **homograph detection** dari **general phishing intelligence**. Kontribusi utama yang dapat diuji adalah apakah Unicode-aware confusable analysis meningkatkan deteksi dibanding string similarity biasa.

## Taksonomi serangan yang disarankan

- `H1_SINGLE_CHARACTER_CONFUSABLE`
- `H2_MULTI_CHARACTER_CONFUSABLE`
- `H3_MIXED_SCRIPT_HOMOGRAPH`
- `H4_WHOLE_SCRIPT_CONFUSABLE`
- `H5_PUNYCODE_HOMOGRAPH`
- `H6_ASCII_LOOKALIKE`
- `H7_BRAND_TLD_MISMATCH`
- `H8_SUBDOMAIN_IMPERSONATION`
- `BENIGN_IDN`
- `BENIGN_BRAND_LIKE`
- `LEGITIMATE`

Mixed-script tidak otomatis phishing. TLD mismatch juga tidak otomatis phishing.

## Variabel keluaran

Gunakan minimal:

- `status`
- `risk_score`
- `analysis_state`
- `homograph.detected`
- `homograph.homograph_score`
- `homograph.homograph_type`
- `homograph.matched_brand`
- `homograph.scripts`
- `homograph.character_evidence`
- `evidence_coverage.*`

## Baseline

Bandingkan minimal:

1. Levenshtein only;
2. Jaro-Winkler only;
3. combined visual similarity;
4. UTS #39 skeleton exact match;
5. Unicode-aware hybrid;
6. full PhishLab (Unicode + reputation/WHOIS/redirect).

Jangan tuning threshold pada final test set.

## Dataset split

Jika terdapat banyak variasi untuk satu brand, semua variasi brand tersebut sebaiknya tetap dalam split yang sama. Gunakan `scripts/validate_dataset.py` untuk mendeteksi duplikasi dan potensi brand leakage.

## Analisis hasil

Selain metrik global, laporkan detection rate per `attack_type`, lalu lakukan error analysis terhadap FP/FN. Khusus IDN, pastikan dataset memasukkan domain Unicode benign agar classifier tidak belajar pola "semua Unicode = phishing".

## Batas Unicode saat ini

Confusable skeleton menggunakan data resmi UTS #39 17.0.0. Profil mixed-script memakai `Scripts.txt` (Script property). Untuk penelitian yang secara khusus mengevaluasi *resolved script set* sesuai definisi lengkap UTS #39, tahap lanjutan adalah menambahkan `ScriptExtensions.txt` dan algoritme resolved-script-set. Batas ini harus dilaporkan agar klaim tidak melebihi implementasi.
