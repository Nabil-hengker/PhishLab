# PhishLab v1.6.0 — Final Experiment Protocol

## 1. Tujuan
Dokumen ini adalah protokol baku untuk menjalankan eksperimen final PhishLab. Setelah dataset final digunakan, jangan mengubah threshold/bobot berdasarkan hasil test tersebut. Jika konfigurasi berubah, anggap sebagai eksperimen/versi baru.

## 2. Identitas eksperimen
Sebelum scan, simpan output:

```bash
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8000/api/config > experiment_config.json
```

Catat:
- `engine_version`
- `experiment_id`
- `config_fingerprint`
- tanggal dan waktu eksperimen
- mesin/OS yang digunakan
- jenis/quota VirusTotal key yang digunakan

`config_fingerprint` berubah otomatis bila threshold/bobot pada `EXPERIMENT_CONFIG` berubah.

## 3. Dataset final
Gunakan dataset yang belum pernah dipakai untuk tuning algoritma. Rekomendasi minimal 1.000 URL (500 benign + 500 phishing) jika sumber data memungkinkan.

Format disarankan:

```csv
id,url,ground_truth,category,source,attack_type,dataset_split
1,https://example.com,benign,legitimate,source-name,legitimate,test
2,https://...,phishing,phishing,source-name,credential_phishing,test
```

Jangan mengedit `ground_truth` berdasarkan prediksi PhishLab.

## 4. Mapping evaluasi biner
Mapping default pada `evaluate_results.py`:
- `AMAN` -> benign
- `PERINGATAN` -> benign
- `MENCURIGAKAN` -> phishing
- `BAHAYA` -> phishing
- Error/unresolved -> tidak dimasukkan ke confusion matrix, tetapi dihitung pada Scan Success Rate.

Mapping ini harus ditetapkan sebelum melihat hasil final.

## 5. Pelaksanaan
1. Jalankan versi final.
2. Verifikasi `/health` menunjukkan `1.6.0-research-candidate` dan fingerprint yang diharapkan.
3. Simpan `/api/config`.
4. Upload CSV pada Batch Scanning.
5. Jangan menghentikan scan kecuali terjadi gangguan teknis yang didokumentasikan.
6. Export CSV hasil.
7. Simpan file hasil mentah tanpa perubahan.

## 6. Evaluasi

```bash
python evaluate_results.py phishlab_batch_results_....csv --output-prefix final_experiment
```

Output:
- `final_experiment_summary.json`
- `final_experiment_rows.csv`

Metrik:
- TP, TN, FP, FN
- Accuracy
- Precision
- Recall/Sensitivity
- Specificity
- F1-score
- False Positive Rate
- False Negative Rate
- Scan Success Rate
- Mean/median/min/max processing time

## 7. Analisis kesalahan
Analisis setidaknya:
- False Positive
- False Negative
- DNS_UNRESOLVED
- SSRF_BLOCKED
- REDIRECT_ERROR
- VirusTotal unavailable/rate-limited

Jangan mengubah rule setelah melihat FP/FN final. Perubahan sesudah final test harus menjadi eksperimen versi baru.

## 8. Catatan reproducibility
VirusTotal, DNS, redirect, dan WHOIS adalah sumber eksternal yang dapat berubah dari waktu ke waktu. Karena itu PhishLab v1.6.0 menyimpan:
- waktu scan UTC
- waktu analisis terakhir VirusTotal (jika tersedia)
- processing time
- engine version
- experiment id
- configuration fingerprint

Simpan artefak tersebut bersama artikel/data penelitian.
