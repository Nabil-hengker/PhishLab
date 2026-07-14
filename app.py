from flask import Flask, request, jsonify, render_template
import Levenshtein
import requests
import whois
import tldextract
import urllib.parse
import base64
from datetime import datetime

app = Flask(__name__)

# =====================================================================
# MASUKKAN API KEY VIRUSTOTAL ANDA DI SINI
# Dapatkan gratis di: https://www.virustotal.com/gui/user/username/apikey
VT_API_KEY = "92c74b0bee2616242e6f1b8e7b69cf8f8eb681d40c15659275d1cb14e8d3519f"
# =====================================================================

AUTOMATED_SAFE_DOMAINS = [
    "google.com", "facebook.com", "instagram.com", "youtube.com", "whatsapp.com",
    "klikbca.com", "bca.co.id", "bni.co.id", "bri.co.id", "bankmandiri.co.id",
    "tokopedia.com", "shopee.co.id", "gojek.com", "dana.id", "ovo.id", "apple.com"
]

def fetch_top_domains():
    """Update database domain lapis pertama"""
    global AUTOMATED_SAFE_DOMAINS
    try:
        url = "https://raw.githubusercontent.com/tb0hdan/domains/master/top1000"
        response = requests.get(url, timeout=5)
        if response.status_code == 200:
            fetched_domains = [line.strip().lower() for line in response.text.splitlines() if line.strip()]
            AUTOMATED_SAFE_DOMAINS.extend(fetched_domains)
            print(f"[*] Berhasil memuat total {len(AUTOMATED_SAFE_DOMAINS)} domain aman.")
    except Exception:
        print("[!] Gagal terhubung ke GitHub. Menggunakan list wajib lokal.")

def check_virustotal(url):
    """
    Mengecek URL menggunakan 70+ Antivirus global (Kaspersky, BitDefender, dll).
    Mengembalikan 'True' jika ada minimal 1 vendor yang mendeteksi ancaman.
    """
    if not VT_API_KEY:
        return False, "API_MISSING"

    # VirusTotal v3 API membutuhkan URL yang dienkripsi ke Base64 (tanpa tanda '=')
    url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": VT_API_KEY}

    try:
        res = requests.get(api_url, headers=headers, timeout=10)
        if res.status_code == 200:
            stats = res.json()['data']['attributes']['last_analysis_stats']
            malicious = stats.get('malicious', 0)
            suspicious = stats.get('suspicious', 0)
            
            # Jika ada 1 saja vendor yang bilang ini bahaya, kita blokir!
            if malicious > 0 or suspicious > 0:
                return True, f"Terdeteksi bahaya oleh {malicious + suspicious} vendor keamanan siber global."
        return False, "CLEAN"
    except Exception as e:
        return False, "ERROR"

def get_domain_age(domain):
    """Cek umur domain menggunakan WHOIS"""
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        if creation_date:
            return (datetime.now() - creation_date).days
        return None
    except:
        return None

def analyze_url(url):
    # 1. BONGKAR REDIRECT TINGKAT PERTAMA (Bit.ly dll)
    try:
        res = requests.head(url, allow_redirects=True, timeout=5)
        final_url = res.url
    except:
        final_url = url

    # 2. CEK SERANGAN HOMOGRAPH (Abjad Palsu Cyrillic/Greek)
    try:
        domain_only = urllib.parse.urlparse(final_url).netloc or final_url.split('/')[0]
        if domain_only.encode('idna').decode('utf-8').startswith('xn--') or 'xn--' in domain_only:
            return {
                "status": "BAHAYA", "color": "#f8d7da", "text_color": "#721c24",
                "message": "🚨 BAHAYA! (THREAT: HOMOGRAPH ATTACK). Link ini menggunakan huruf palsu yang dienkripsi."
            }
    except:
        pass

    # 3. SCAN MENGGUNAKAN 70+ ENGINE VIRUSTOTAL
    is_malicious, vt_msg = check_virustotal(final_url)
    if is_malicious:
        return {
            "status": "BAHAYA", "color": "#f8d7da", "text_color": "#721c24",
            "message": f"🚨 BAHAYA! (THREAT: KNOWN MALICIOUS). {vt_msg}"
        }

    # 4. EKSTRAK DOMAIN UTAMA (Pemisahan Subdomain)
    extracted = tldextract.extract(final_url)
    root_domain = f"{extracted.domain}.{extracted.suffix}".lower()
    subdomain = extracted.subdomain.lower()

    # 5. CEK APAKAH DOMAIN INI RESMI
    if root_domain in AUTOMATED_SAFE_DOMAINS:
        return {
            "status": "AMAN", "color": "#d4edda", "text_color": "#155724",
            "message": f"✅ AMAN! (THREAT: NONE). Situs '{root_domain}' terverifikasi bersih dan aman."
        }

    # 6. DETEKSI MANIPULASI SUBDOMAIN
    high_risk_brands = ["bca", "bri", "bni", "mandiri", "dana", "ovo", "gopay", "telkomsel", "facebook", "google", "instagram"]
    for brand in high_risk_brands:
        if brand in subdomain:
            return {
                "status": "BAHAYA", "color": "#f8d7da", "text_color": "#721c24",
                "message": f"🚨 BAHAYA! (THREAT: BRAND IMPERSONATION). Memakai nama '{brand}', tapi server aslinya adalah '{root_domain}'."
            }

    # 7. DETEKSI TYPOSQUATTING TINGKAT TINGGI
    for safe in AUTOMATED_SAFE_DOMAINS[:200]: # Hanya scan 200 teratas agar server tidak lag
        if 0 < Levenshtein.distance(root_domain, safe) <= 2:
            return {
                "status": "BAHAYA", "color": "#f8d7da", "text_color": "#721c24",
                "message": f"🚨 BAHAYA! (THREAT: TYPOSQUATTING). Link ini adalah plesetan penipuan dari situs '{safe}'."
            }

    # 8. ANALISIS INFRASTRUKTUR (UMUR DOMAIN)
    age = get_domain_age(root_domain)
    if age is not None and age <= 30:
        return {
            "status": "MENCURIGAKAN", "color": "#fff3cd", "text_color": "#856404",
            "message": f"⚠️ WASPADA! (THREAT: NEWLY REGISTERED DOMAIN). Website ini baru berumur {age} hari. 90% phising menggunakan domain berumur muda."
        }

    # 9. LOLOS SEMUA PERTAHANAN (KATEGORI: GREY AREA)
    return {
        "status": "PERINGATAN", "color": "#fff3cd", "text_color": "#856404",
        "message": f"⚠️ PERINGATAN! (THREAT: UNKNOWN). Situs '{root_domain}' tidak terdeteksi mesin keamanan, namun reputasinya tidak dikenal. Lanjutkan dengan hati-hati."
    }

@app.route('/')
def home():
    return render_template('index.html')

@app.route('/api/check', methods=['POST'])
def check_link():
    url = request.get_json().get('url', '')
    if not url:
        return jsonify({"error": "URL tidak boleh kosong!"}), 400
    return jsonify(analyze_url(url))

if __name__ == '__main__':
    fetch_top_domains()
    app.run(debug=True)