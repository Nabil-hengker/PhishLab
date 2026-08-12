# Security & Public Release Checklist

Sebelum ZIP/repository dibagikan:

- [ ] rotate/revoke VirusTotal API key lama bila pernah masuk Git history;
- [ ] pastikan `.env` tidak ada;
- [ ] pastikan `.git/` tidak ikut ZIP publik;
- [ ] pastikan `venv/`, `myenv/`, `.venv/` tidak ikut;
- [ ] scan repository untuk string secret/token;
- [ ] gunakan `.env.example` tanpa secret;
- [ ] bind Docker lokal ke `127.0.0.1` kecuali deployment memang dirancang publik;
- [ ] simpan raw phishing URL hanya sesuai aturan dataset/etik;
- [ ] jangan menyertakan kredensial, cookies, atau data personal;
- [ ] cek lisensi dataset dan sumber pihak ketiga;
- [ ] tentukan lisensi kode sebelum public release.

Catatan: menghapus `.env` dari commit terbaru tidak menghapus secret dari Git history. Jika key pernah tersimpan di history, rotate key dan rewrite history sebelum repository dipublikasikan.
