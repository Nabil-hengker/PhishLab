# PhishLab 2.1 — Homograph Research Edition

PhishLab adalah prototipe penelitian untuk mendeteksi indikasi phishing URL dengan fokus utama pada **IDN/Unicode homograph attacks** dan **explainable rule-based analysis**. Versi ini tidak mengklaim bahwa skor risiko adalah probabilitas phishing.

## Fokus penelitian

PhishLab 2.1 menambahkan pipeline homograph khusus:

1. normalisasi URL dan validasi SSRF;
2. ekstraksi subdomain, registrable label, dan public suffix;
3. dekode Punycode/IDNA;
4. profil Unicode Script dan mixed-script detection;
5. **UTS #39 internalSkeleton** berbasis data Unicode Security 17.0.0 yang dibekukan di repository;
6. character-level confusable evidence;
7. klasifikasi single-script, mixed-script, whole-script, dan Punycode homograph;
8. baseline visual similarity (Levenshtein + Jaro-Winkler);
9. optional intelligence: redirect, VirusTotal, dan WHOIS;
10. explainable decision trace + evidence coverage.

> Catatan metodologis: implementasi Unicode memakai UTS #39 `internalSkeleton` untuk label yang di-casefold. Proyek **tidak mengklaim implementasi penuh `bidiSkeleton`**. Batas ini dicatat di metadata eksperimen.

## Struktur penting

```text
PhishLab/
├── app.py
├── idna_engine.py
├── homograph_engine.py
├── evaluate_results.py
├── data/
│   ├── protected_brands.csv
│   ├── dataset_template.csv
│   └── unicode/
│       ├── confusables-17.0.0.txt
│       ├── Scripts-17.0.0.txt
│       └── DerivedCoreProperties-17.0.0.txt
├── experiments/
├── scripts/
│   └── generate_homograph_dataset.py
├── tests/
├── templates/
├── EXPERIMENT_PROTOCOL.md
├── EXPLAINABILITY.md
├── HOMOGRAPH_RESEARCH_GUIDE.md
├── RESEARCH_READINESS.md
├── SECURITY_RELEASE_CHECKLIST.md
├── .env.example
├── Dockerfile
└── compose.yaml
```

## Instalasi lokal

Python target untuk eksperimen: **Python 3.11.x**.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Isi `VT_API_KEY` hanya jika ingin memakai VirusTotal. Jangan commit `.env`.

Jalankan:

```bash
python app.py
```

Buka `http://127.0.0.1:8000`.

## Docker

```bash
cp .env.example .env
docker compose up --build
```

Default compose hanya bind ke `127.0.0.1:8000`. Docker memakai **1 Gunicorn worker + 4 threads** karena rate limiter `memory://` bersifat process-local.

## Menjalankan test

```bash
python -m unittest -v tests/test_explainability.py tests/test_homograph_engine.py tests/test_idna_engine.py tests/test_dataset_generator.py
```

## Output penelitian baru

Respons scan sekarang memuat:

```json
{
  "status": "BAHAYA",
  "risk_score": 90,
  "analysis_state": "COMPLETE",
  "evidence_coverage": {
    "unicode_local": true,
    "domain_structure": true,
    "redirect": true,
    "virustotal": true,
    "whois": true
  },
  "homograph": {
    "detected": true,
    "homograph_score": 100,
    "homograph_type": "PUNYCODE_HOMOGRAPH",
    "matched_brand": "Apple"
  }
}
```

`analysis_state` dibedakan menjadi:

- `COMPLETE`: redirect, VirusTotal, dan WHOIS tersedia;
- `PARTIAL`: hanya sebagian evidence eksternal tersedia;
- `DEGRADED`: evidence eksternal utama tidak tersedia.

Status `AMAN` tidak boleh dibaca sebagai jaminan keamanan absolut, terutama bila `analysis_state != COMPLETE`.

## Dataset penelitian

Gunakan `data/dataset_template.csv`. Ground truth **harus independen dari VirusTotal** jika VirusTotal dipakai sebagai feature classifier.

Minimum metadata yang disarankan:

```text
id,url,ground_truth,brand,category,attack_type,unicode_scripts,punycode,source,dataset_split,notes
```

Lakukan development/test split berdasarkan **brand/family**, bukan random URL murni, untuk mengurangi leakage antar-varian serangan.

## Benchmark homograph offline

Untuk membandingkan kontribusi algoritme tanpa VirusTotal/WHOIS:

```bash
python experiments/benchmark_homograph.py dataset.csv --output results/homograph_benchmark.json
```

Dataset benchmark perlu kolom `url`, `ground_truth`, dan `brand`.

## Evaluasi

Setelah export CSV dari batch scanner:

```bash
python evaluate_results.py hasil_scan.csv --output-prefix results/final
```

Evaluator menghasilkan accuracy, precision, recall/sensitivity, specificity, F1, FPR, FNR, scan success rate, evidence coverage, complete-evidence sensitivity analysis, dan metrik per `attack_type`.

## Reproducibility

`/api/config` menampilkan:

- engine version;
- experiment ID;
- frozen experiment thresholds;
- protected brand records;
- Unicode Security version + data fingerprint;
- config fingerprint.

Simpan snapshot ini bersama setiap eksperimen final.

## Keamanan

PhishLab dapat melakukan request aktif ke URL target saat redirect resolution. Jalankan eksperimen URL berbahaya hanya pada lingkungan penelitian terisolasi dan sesuai persetujuan/etik penelitian. Jangan membuka hasil URL phishing secara manual.

Sebelum publikasi repository, ikuti `SECURITY_RELEASE_CHECKLIST.md`.

## Sumber Unicode

Data Unicode yang dibekukan berasal dari Unicode 17.0.0 / UTS #39 dan tetap tunduk pada ketentuan penggunaan Unicode. Lihat `THIRD_PARTY_NOTICES.md`.


## Fitur riset 2.1: empat pengembangan utama

### 1. IDNA2008 + UTS #46

`idna_engine.py` menggunakan library `idna` yang dipin dan menjalankan UTS #46 non-transitional sebelum validasi IDNA2008. Output menyimpan A-label, U-label, status validitas, jenis error, dan metadata versi data Unicode.

### 2. ScriptExtensions + Resolved Script Set

`homograph_engine.py` memakai Unicode `Script_Extensions` melalui dependency `regex==2026.5.9` yang dipin ke Unicode 17.0.0. Mixed-script tidak lagi ditentukan hanya dari jumlah nilai `Script`; sistem menghitung augmented script sets lalu intersection (resolved script set) sesuai UTS #39 section 5.1.

### 3. Dedicated Homograph-Core mode (ZERO NETWORK)

Endpoint: `POST /api/homograph` dengan JSON `{"target":"https://pаypаl.test"}`. Mode ini tidak menjalankan DNS, HTTP, redirect, WHOIS, atau VirusTotal. Output `phishing_verdict` sengaja `null`: confusability Unicode bukan bukti langsung bahwa suatu situs adalah phishing.

### 4. Controlled Homograph Dataset Generator

```bash
python scripts/generate_homograph_dataset.py --output data/generated_homograph_development.csv --split development
```

Generator menghasilkan contoh sintetis hanya pada TLD reserved `.test` dan tidak melakukan request jaringan. Gunakan `family_id` untuk membantu mencegah leakage antar split.
