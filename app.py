import os
import logging
import base64
import urllib.parse
from datetime import datetime
from flask import Flask, request, jsonify, render_template
from dotenv import load_dotenv
import Levenshtein
import requests
import whois
import tldextract

# --- KONFIGURASI ---
load_dotenv()
app = Flask(__name__)
VT_API_KEY = os.getenv("VT_API_KEY")

# Logging Setup
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# Daftar domain aman wajib
SAFE_DOMAINS = ["google.com", "facebook.com", "instagram.com", "klikbca.com", "bni.co.id", "tokopedia.com", "apple.com", "microsoft.com", "github.com", "twitter.com", "fikom.umi.ac.id"]

# --- FUNGSI SECURITY ---

def check_virustotal(url):
    """Mengecek reputasi URL melalui API VirusTotal (70+ engine)"""
    if not VT_API_KEY: return False, "API_KEY_NOT_SET"
    
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": VT_API_KEY}
        res = requests.get(api_url, headers=headers, timeout=10)
        
        if res.status_code == 200:
            stats = res.json()['data']['attributes']['last_analysis_stats']
            if stats.get('malicious', 0) > 0 or stats.get('suspicious', 0) > 0:
                return True, "Terdeteksi bahaya oleh sistem keamanan global."
        return False, "CLEAN"
    except Exception as e:
        logging.error(f"VT Error: {e}")
        return False, "ERROR"

def get_domain_age(domain):
    """Mengecek umur domain via WHOIS"""
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list): creation_date = creation_date[0]
        if creation_date:
            return (datetime.now() - creation_date).days
        return None
    except: return None

def analyze_url(url):
    """Logika utama pendeteksian phising"""
    # Resolusi URL (untuk link yang di-redirect)
    try:
        res = requests.head(url, allow_redirects=True, timeout=5)
        final_url = res.url
    except: final_url = url

    # 1. Homograph Detection (xn--)
    domain_only = urllib.parse.urlparse(final_url).netloc or final_url.split('/')[0]
    if 'xn--' in domain_only:
        return {"status": "BAHAYA", "message": "🚨 Terdeteksi Homograph Attack (karakter palsu)."}

    # 2. VirusTotal Scan
    is_malicious, vt_msg = check_virustotal(final_url)
    if is_malicious:
        return {"status": "BAHAYA", "message": f"🚨 {vt_msg}"}

    # 3. Analisis Struktural
    ext = tldextract.extract(final_url)
    root = f"{ext.domain}.{ext.suffix}".lower()
    
    if root in SAFE_DOMAINS:
        return {"status": "AMAN", "message": "✅ Situs resmi terverifikasi."}

    # 4. Typosquatting
    for safe in SAFE_DOMAINS:
        if 0 < Levenshtein.distance(root, safe) <= 2:
            return {"status": "BAHAYA", "message": f"🚨 Mencurigakan! Plesetan dari domain '{safe}'."}

    # 5. Domain Age
    age = get_domain_age(root)
    if age is not None and age <= 30:
        return {"status": "MENCURIGAKAN", "message": f"⚠️ Website baru berumur {age} hari. Waspada!"}

    return {"status": "PERINGATAN", "message": "⚠️ Tidak dikenal. Pastikan Anda mempercayai pengirim link ini."}

# --- ROUTES ---

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/api/check', methods=['POST'])
def check_link():
    data = request.get_json()
    url = data.get('url', '')
    if not url: return jsonify({"error": "URL diperlukan"}), 400
    
    result = analyze_url(url)
    logging.info(f"Audit: {url} -> {result['status']}")
    return jsonify(result)

if __name__ == '__main__':
    # Mode produksi: jalankan dengan Gunicorn, bukan app.run()
    app.run(host='0.0.0.0', port=8000)