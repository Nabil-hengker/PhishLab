# PhishLab Explainability (XAI)

## 1. Konsep

PhishLab saat ini adalah sistem **rule-based**, bukan model machine learning. Karena itu explainability yang digunakan adalah **rule-based explanation trace**, bukan SHAP/LIME.

Setiap hasil `/api/check` sekarang berisi:

- `status`: keputusan akhir (`AMAN`, `PERINGATAN`, `MENCURIGAKAN`, `BAHAYA`)
- `risk_score`: skor heuristik 0-100 (bukan probabilitas)
- `risk_label`: RENDAH / SEDANG / TINGGI / KRITIS
- `metadata`: normalized URL, final URL, hostname, root domain, jumlah redirect
- `explainability.signals`: bukti tiap rule
- `explainability.decision_path`: urutan keputusan
- `explainability.redirect_chain`: jejak redirect HTTP
- `explainability.recommendations`: tindakan yang disarankan

## 2. Struktur signal

Contoh:

```json
{
  "code": "TYPOSQUATTING",
  "title": "Kemiripan nama domain",
  "level": "critical",
  "score_impact": 85,
  "evidence": "Domain terdekat: google.com; Levenshtein distance=1.",
  "explanation": "Jarak edit 1–2 terhadap domain resmi dapat menunjukkan typo atau domain tiruan (typosquatting).",
  "source": "local"
}
```

Level signal:

- `critical`: indikator berbahaya yang dapat memaksa status BAHAYA
- `warning`: indikator risiko non-kritis
- `pass`: pemeriksaan lolos / tidak menemukan risiko
- `info`: informasi tambahan
- `unknown`: pemeriksaan tidak tersedia; tidak otomatis menaikkan risiko

## 3. Bobot heuristik

Bobot saat ini:

| Rule | Impact |
|---|---:|
| Punycode / homograph | +100 |
| VirusTotal: 1–2 suspicious, 0 malicious | +15 |
| VirusTotal: >=3 suspicious, 0 malicious | +45 |
| VirusTotal: 1–2 malicious (deteksi belum kuat) | +60 |
| VirusTotal: >=3 malicious, atau kombinasi >=5 dengan >=1 malicious | +100 |
| Struktur domain tidak dapat diverifikasi | +60 |
| Domain berada di PROTECTED_DOMAINS | 0 (referensi saja) |
| Domain tidak berada di PROTECTED_DOMAINS | 0 (netral) |
| Typosquatting distance 1-2 | +85 |
| Umur domain <= 30 hari | +50 |

Skor selalu di-clamp menjadi 0-100. Skor ini hanya untuk interpretasi, sedangkan keputusan akhir tetap menggunakan rule priority.

## 4. Prioritas keputusan

1. Jika terdapat signal `critical` -> `BAHAYA`.
2. Jika struktur domain tidak dapat diverifikasi -> `MENCURIGAKAN` (kecuali sudah critical).
3. `PROTECTED_DOMAINS` tidak menentukan status. Jika tidak ada indikator aktif yang melewati ambang -> `AMAN`.
4. Jika domain berumur <= 30 hari -> `MENCURIGAKAN`.
5. Selain itu -> `PERINGATAN`.

## 5. Menjalankan secara lokal

Linux/macOS:

```bash
cd PhishLab
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Windows PowerShell:

```powershell
cd PhishLab
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Akses:

```text
http://127.0.0.1:8000
```

## 6. Docker

```bash
docker compose up --build
```

## 7. Environment

Buat `.env` lokal (jangan commit secret):

```env
VT_API_KEY=ISI_API_KEY_ANDA
RATE_LIMIT_STORAGE_URI=memory://
```

Untuk deployment multi-worker sebaiknya ganti limiter storage menjadi Redis.

## 8. Catatan VirusTotal

Implementasi ini membaca laporan URL yang sudah tersedia pada endpoint URL report VirusTotal. Jika VirusTotal belum memiliki laporan untuk URL tersebut, explainability akan menampilkan `unknown/NO_REPORT`. Kondisi tersebut tidak dianggap sebagai bukti aman maupun bukti berbahaya.

### Penilaian VirusTotal bertingkat

PhishLab tidak lagi memakai aturan `malicious > 0 OR suspicious > 0 => +100`. Penilaian dibuat bertingkat untuk mengurangi false positive:

| Statistik terakhir | Impact | Minimum status | Interpretasi |
|---|---:|---|---|
| `malicious=0`, `suspicious=0` | 0 | tidak ada | Tidak ada deteksi pada statistik terakhir |
| `malicious=0`, `suspicious=1-2` | +15 | PERINGATAN | Sinyal lemah; tidak cukup untuk BAHAYA |
| `malicious=0`, `suspicious>=3` | +45 | MENCURIGAKAN | Beberapa vendor memberi label suspicious |
| `malicious=1-2` dan total deteksi < 5 | +60 | MENCURIGAKAN | Ada label malicious, tetapi dukungan belum cukup kuat untuk critical |
| `malicious>=3`, atau `malicious>=1` dan total malicious+suspicious >=5 | +100 | BAHAYA | Dukungan deteksi kuat dari beberapa engine |

Contoh yang sebelumnya bermasalah:

```text
malicious=0, suspicious=1, harmless=58, undetected=33
```

Sekarang menghasilkan `score impact: +15` dan **tidak dapat memaksa status BAHAYA**. Jika tidak ada indikator lain yang lebih berat, minimum statusnya adalah `PERINGATAN`.

Ambang ini adalah **heuristik internal PhishLab**, bukan skor atau kebijakan resmi VirusTotal.

## v1.4 - Redirect, Subdomain, dan Visual Distance

Signal baru:

- `URL_SHORTENER`: URL awal merupakan shortener dan harus di-resolve sebelum dinilai.
- `SHORTENER_RESOLVED`: shortener berhasil diikuti ke URL final.
- `SHORTENER_UNRESOLVED`: shortener tidak menghasilkan target yang dapat diverifikasi.
- `SUBDOMAIN_IMPERSONATION`: merek/domain terlindungi muncul pada subdomain domain lain.
- `VISUAL_DISTANCE_SCORE`: skor gabungan normalized Levenshtein similarity (45%) dan Jaro-Winkler similarity (55%).
- `PUNYCODE_DECODE`: memperlihatkan bentuk ASCII/Punycode dan hasil decode Unicode.

Punycode bukan lagi hard-rule `+100`. Risiko kritis ditentukan oleh kedekatan visual terhadap domain terlindungi.
