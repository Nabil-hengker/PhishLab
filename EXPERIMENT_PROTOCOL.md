# Experiment Protocol — Homograph Phishing

## 1. Bekukan versi

Sebelum eksperimen final:

1. freeze source code;
2. simpan `engine_version`;
3. simpan `/api/config`;
4. simpan `config_fingerprint`;
5. simpan Unicode Security version/fingerprint;
6. simpan dependency snapshot;
7. simpan hash dataset.

Gunakan `scripts/snapshot_experiment.py`.

## 2. Dataset

Pisahkan minimal menjadi development dan final test. Hindari varian brand yang sama tersebar di kedua split.

Ground truth tidak boleh dibentuk hanya dari VirusTotal jika VirusTotal digunakan oleh PhishLab sebagai feature.

Dataset harus memiliki benign IDN dan brand-like benign samples untuk mengukur false positive.

## 3. Tuning

Threshold/bobot hanya boleh ditentukan menggunakan development set atau justifikasi literatur yang sudah ditetapkan sebelumnya. Setelah final test dibuka, jangan mengubah threshold untuk memperbaiki hasil.

## 4. Eksekusi

Untuk URL aktif berisiko:

- gunakan host/VM/container penelitian khusus;
- jangan gunakan akun personal;
- hindari interaksi manual dengan landing page;
- catat waktu eksperimen karena reputasi/WHOIS dapat berubah;
- patuhi persetujuan etik/institusi dan aturan sumber dataset.

## 5. Metrik wajib

- TP/TN/FP/FN
- Accuracy
- Precision
- Recall/Sensitivity
- Specificity
- F1
- FPR
- FNR
- Scan Success Rate
- Evidence Coverage
- Detection rate / metrics per attack type
- Processing time

Laporkan juga `complete_evidence_metrics` sebagai sensitivity analysis.

## 6. Error analysis

Review manual seluruh FP dan FN atau sampel yang representatif jika dataset sangat besar. Kelompokkan penyebab seperti:

- legitimate IDN;
- alternate TLD;
- protected-brand coverage;
- confusable mapping;
- threshold visual;
- unavailable external evidence;
- redirect resolution;
- domain age/reputation mismatch.

## 7. Reproducibility artifacts

Simpan:

```text
results/<experiment_id>/
├── config_snapshot.json
├── dependency_snapshot.txt
├── dataset_sha256.txt
├── raw_batch_results.csv
├── evaluation_summary.json
└── evaluation_rows.csv
```
