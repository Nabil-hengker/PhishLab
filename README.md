<div align="center">

# 🛡️ PhishLab Scanner
### "Defensive Intelligence for the Modern Web"

![Python](https://img.shields.io/badge/Python-3.x-blue.svg)
![Flask](https://img.shields.io/badge/Framework-Flask-green.svg)
![Security](https://img.shields.io/badge/Security-Defensive-red.svg)

**PhishLab** adalah alat analisis tautan real-time yang dirancang untuk mendeteksi ancaman phising dengan menggabungkan algoritma keamanan siber modern. Dibangun untuk memberikan lapisan perlindungan tambahan bagi pengguna awam terhadap manipulasi domain.

---

</div>

## 🔍 Mengapa PhishLab?

Serangan phising semakin canggih. Pengguna awam sering terjebak oleh *homograph attacks* dan *typosquatting*. PhishLab hadir untuk membedah URL secara mendalam sebelum Anda membukanya.

### 🛡️ Fitur Keamanan
* **Algoritma Levenshtein (Typosquatting):** Mendeteksi plesetan nama domain (contoh: `kIikbca` vs `klikbca`).
* **IDN Homograph Detection:** Menangkal karakter palsu (Rusia/Cyrillic) yang terlihat identik namun berbahaya.
* **Whois Intelligence:** Analisis umur domain secara real-time. (Domain baru seringkali = Phising).
* **VirusTotal API Integration:** Validasi URL dengan 70+ mesin antivirus global.
* **Subdomain Manipulation Check:** Membedah trik penipu yang menyisipkan nama merek di depan URL palsu.

---

## 🚀 Setup & Instalasi

Pastikan Anda berada di direktori proyek, kemudian ikuti langkah berikut:

### 1. Buat Virtual Environment
```bash
python3 -m venv venv
source venv/bin/activate  # Untuk Linux/Mac