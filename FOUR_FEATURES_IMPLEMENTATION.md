# PhishLab 2.1 — Implementasi Empat Fitur Tahap Lanjut

## Ringkasan

Versi 2.1 menambahkan empat komponen sebelum eksperimen homograph final:

1. **IDNA2008/UTS #46 Engine** (`idna_engine.py`)
2. **ScriptExtensions + Resolved Script Set** (`homograph_engine.py`)
3. **Dedicated Homograph-Core mode** (`POST /api/homograph`)
4. **Controlled Homograph Dataset Generator** (`scripts/generate_homograph_dataset.py`)

## 1. IDNA2008/UTS #46 Engine

Pipeline label:

```text
input -> UTS #46 non-transitional mapping -> IDNA2008 checks -> A-label/U-label
```

- tidak melakukan DNS;
- `std3_rules=True`;
- transitional processing dimatikan;
- error IDNA disimpan sebagai evidence.

## 2. ScriptExtensions + Resolved Script Set

Implementasi memakai property `Script_Extensions` Unicode 17 melalui dependency `regex` yang dipin. Untuk setiap karakter:

```text
Script_Extensions
 -> augmented script set
 -> CJK augmentation (Hanb/Jpan/Kore)
 -> Common/Inherited = ALL
 -> intersection semua karakter
 -> resolved script set
```

Interpretasi:
- resolved set kosong = mixed-script;
- resolved set non-kosong = single-script menurut UTS #39;
- `ALL` berarti seluruh karakter bersifat netral Common/Inherited.

## 3. Homograph-Core

Gunakan untuk eksperimen algoritme homograph tanpa intelligence eksternal.

```bash
curl -s http://127.0.0.1:8000/api/homograph \
  -H 'Content-Type: application/json' \
  -d '{"target":"pаypаl.test"}'
```

Output utama:
- `classification`
- `homograph_detected`
- `homograph_score`
- `idna`
- `unicode_profile.resolved_script_set`
- `homograph.character_evidence`
- `matched_brand`
- `network_used=false`
- `phishing_verdict=null`

## 4. Generator Dataset

```bash
python scripts/generate_homograph_dataset.py \
  --output data/generated_homograph_development.csv
```

Generator berusaha membuat:
- H1 single-character confusable;
- H2 multi-character confusable;
- H3 mixed-script homograph;
- H4 whole-script confusable bila transformasi valid tersedia;
- H5 Punycode homograph;
- benign ASCII control.

Tidak semua brand memiliki transformasi valid untuk semua kategori. Generator mencetak warning dan tidak membuat contoh palsu.

## Safety

Semua target generator memakai `.test`. Generator tidak memanggil DNS, HTTP, WHOIS, VirusTotal, registrar, atau API eksternal.

## Tahap setelah fitur ini

1. jalankan semua test;
2. buat development dataset;
3. evaluasi distribusi kategori;
4. tuning threshold hanya pada development;
5. freeze config fingerprint;
6. buat test set independen menurut brand/family;
7. jalankan Homograph-Core dan Full PhishLab;
8. bandingkan performa dan analisis FP/FN.

## Verification

```bash
python -m unittest -v tests/test_idna_engine.py tests/test_dataset_generator.py
python scripts/generate_homograph_dataset.py --output /tmp/homograph.csv
python scripts/validate_dataset.py /tmp/homograph.csv
```

Untuk full regression setelah dependency terpasang:

```bash
python -m unittest -v tests/test_explainability.py tests/test_homograph_engine.py tests/test_idna_engine.py tests/test_dataset_generator.py
```
