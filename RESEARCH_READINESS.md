# Research Readiness — PhishLab 2.1

## Status

**Research candidate untuk eksperimen homograph.** Belum boleh disebut validated detector sampai final dataset dan eksperimen selesai.

## Sudah tersedia

- UTS #39 internalSkeleton berbasis Unicode Security 17.0.0;
- IDNA2008 + UTS #46 non-transitional processing;
- Unicode Script + Script_Extensions analysis;
- UTS #39 resolved script set;
- mixed/whole/single-script confusable classification;
- Punycode decoding;
- character-level evidence;
- protected brand dataset eksternal CSV;
- TLD mismatch rule non-critical;
- evidence completeness state;
- VirusTotal/WHOIS/redirect signals;
- dedicated zero-network Homograph-Core endpoint;
- controlled `.test` homograph dataset generator;
- batch scanner + export;
- evaluator + per attack type metrics;
- regression tests;
- SSRF controls;
- config/data fingerprinting;
- Docker research configuration.

## Masih harus dilakukan oleh peneliti

- menyusun dataset final yang independen;
- menentukan sampling dan sumber data;
- menjalankan development tuning;
- membekukan final test set;
- menjalankan baseline/ablation;
- melakukan FP/FN error analysis;
- menulis pertimbangan etik;
- menentukan lisensi kode sebelum repository publik.

## Batas teknis yang harus ditulis di artikel

- UTS #39 `internalSkeleton`, bukan full bidiSkeleton;
- resolved-script analysis memakai Unicode `Script_Extensions` melalui dependency `regex` yang dipin; perubahan dependency/Unicode version harus diperlakukan sebagai versi eksperimen baru;
- protected brand coverage terbatas pada dataset referensi yang diberikan;
- WHOIS dan VirusTotal dapat unavailable/rate-limited;
- DNS/SSRF mitigation belum setara production-grade DNS pinning;
- skor rule-based bukan probabilitas;
- external reputation berubah dari waktu ke waktu.
