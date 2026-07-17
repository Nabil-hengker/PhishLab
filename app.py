import os
import logging
import base64
import urllib.parse
from datetime import datetime
from flask import Flask, request, jsonify, render_template
from dotenv import load_dotenv
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import Levenshtein
import requests
import whois
import tldextract
import ipaddress
import socket

# --- KONFIGURASI ---
load_dotenv()

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

VT_API_KEY = os.getenv("VT_API_KEY")
RATE_LIMIT_STORAGE_URI = os.getenv(
    "RATE_LIMIT_STORAGE_URI",
    "memory://"
)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[
        "200 per day",
        "50 per hour"
    ],
    storage_uri=RATE_LIMIT_STORAGE_URI,
)

# Logging Setup
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

# Daftar domain aman wajib
SAFE_DOMAINS = {
    "google.com",
    "facebook.com",
    "instagram.com",
    "klikbca.com",
    "bni.co.id",
    "tokopedia.com",
    "apple.com",
    "microsoft.com",
    "github.com",
    "twitter.com",
    "fikom.umi.ac.id",
}

ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}

MAX_URL_LENGTH = 2048
MAX_REDIRECTS = 5

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain"
}

REDIRECT_STATUS_CODES = {
    301,
    302,
    303,
    307,
    308
}

TLD_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=()
)

HTTP_SESSION = requests.Session()
HTTP_SESSION.trust_env = False
HTTP_SESSION.headers.update({
    "User-Agent": "PhishLab-Scanner/1.0"
})



# --- FUNGSI SECURITY ---

def is_public_ip(ip_text):
    try:
        ip_address = ipaddress.ip_address(ip_text)
        return ip_address.is_global
    except ValueError:
        return False

def is_homograph_hostname(hostname):
    """
    Mendeteksi hostname yang memiliki label IDNA/punycode.

    Contoh:
    аррӏе.com -> xn--80ak6aa92e.com
    """
    if not hostname:
        return False

    hostname = hostname.rstrip(".").lower()

    return any(
        label.startswith("xn--")
        for label in hostname.split(".")
    )

def ensure_public_host(hostname):
    normalized = hostname.rstrip(".").lower()

    if (
        normalized in BLOCKED_HOSTNAMES
        or normalized.endswith(".local")
    ):
        raise ValueError(
            "Alamat lokal tidak diizinkan."
        )

    try:
        direct_ip = ipaddress.ip_address(normalized)
    except ValueError:
        direct_ip = None

    if direct_ip is not None:
        if not direct_ip.is_global:
            raise ValueError(
                "Alamat IP internal atau nonpublik "
                "tidak diizinkan."
            )
        return

    try:
        address_info = socket.getaddrinfo(
            normalized,
            None,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as error:
        raise ValueError(
            "Hostname tidak dapat ditemukan."
        ) from error

    resolved_ips = {
        item[4][0]
        for item in address_info
    }

    if not resolved_ips:
        raise ValueError(
            "Hostname tidak memiliki alamat IP valid."
        )

    for ip_text in resolved_ips:
        if not is_public_ip(ip_text):
            raise ValueError(
                "Hostname mengarah ke jaringan "
                "internal atau nonpublik."
            )

def normalize_url(raw_url):
    if not isinstance(raw_url, str):
        raise ValueError(
            "URL harus berupa teks."
        )

    url = raw_url.strip()

    if not url:
        raise ValueError(
            "URL diperlukan."
        )

    if len(url) > MAX_URL_LENGTH:
        raise ValueError(
            "URL terlalu panjang."
        )

    if any(ord(character) < 32 for character in url):
        raise ValueError(
            "URL mengandung karakter tidak valid."
        )

    if "://" not in url:
        url = f"https://{url}"

    parsed = urllib.parse.urlsplit(url)

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError(
            "Hanya URL HTTP dan HTTPS "
            "yang diizinkan."
        )

    if not parsed.hostname:
        raise ValueError(
            "Hostname URL tidak valid."
        )

    if parsed.username or parsed.password:
        raise ValueError(
            "URL dengan username atau password "
            "tidak diizinkan."
        )

    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError(
            "Port URL tidak valid."
        ) from error

    if (
        port is not None
        and port not in ALLOWED_PORTS
    ):
        raise ValueError(
            "Hanya port 80 dan 443 "
            "yang diizinkan."
        )

    original_hostname = parsed.hostname.rstrip(".")

    try:
        ipaddress.ip_address(original_hostname)
        ascii_hostname = original_hostname
    except ValueError:
        try:
            ascii_hostname = (
                original_hostname
                .encode("idna")
                .decode("ascii")
            )
        except UnicodeError as error:
            raise ValueError(
                "Nama domain tidak valid."
            ) from error

    ensure_public_host(ascii_hostname)

    if ":" in ascii_hostname:
        hostname_for_netloc = f"[{ascii_hostname}]"
    else:
        hostname_for_netloc = ascii_hostname

    netloc = hostname_for_netloc

    if port is not None:
        netloc = f"{netloc}:{port}"

    return urllib.parse.urlunsplit((
        parsed.scheme.lower(),
        netloc,
        parsed.path or "/",
        parsed.query,
        "",
    ))



def resolve_safe_url(url):
    """
    Mengikuti redirect secara manual.

    Homograph diperiksa sebelum DNS lookup dan sebelum
    aplikasi mengirim request ke domain tujuan.
    """
    current_url = normalize_url(url)

    for _ in range(MAX_REDIRECTS + 1):
        response = None

        parsed_current_url = urllib.parse.urlsplit(current_url)
        current_hostname = (
            parsed_current_url.hostname or ""
        ).lower()

        # Jangan mengakses domain homograph.
        # Kembalikan URL agar analyze_url dapat menandainya sebagai bahaya.
        if is_homograph_hostname(current_hostname):
            return current_url

        # Pemeriksaan SSRF dilakukan hanya setelah
        # dipastikan bukan domain homograph.
        ensure_public_host(current_hostname)

        try:
            response = HTTP_SESSION.head(
                current_url,
                allow_redirects=False,
                timeout=(3, 5),
            )

            # Sebagian server tidak mendukung HEAD.
            if response.status_code == 405:
                response.close()

                response = HTTP_SESSION.get(
                    current_url,
                    allow_redirects=False,
                    timeout=(3, 5),
                    stream=True,
                )

            if response.status_code not in REDIRECT_STATUS_CODES:
                return current_url

            redirect_target = response.headers.get("Location")

            if not redirect_target:
                return current_url

            next_url = urllib.parse.urljoin(
                current_url,
                redirect_target,
            )

            current_url = normalize_url(next_url)

        finally:
            if response is not None:
                response.close()

    raise ValueError(
        "URL memiliki terlalu banyak redirect."
    )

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
    """Logika utama pendeteksian phishing."""

    normalized_url = normalize_url(url)

    initial_hostname = (
        urllib.parse
        .urlsplit(normalized_url)
        .hostname
        or ""
    ).lower()

    # 1. Pemeriksaan homograph sebelum koneksi jaringan.
    if is_homograph_hostname(initial_hostname):
        return {
            "status": "BAHAYA",
            "message": (
                "🚨 Terdeteksi Homograph Attack. "
                "Domain menggunakan karakter Unicode yang "
                "menyerupai domain resmi."
            ),
        }

    try:
        final_url = resolve_safe_url(normalized_url)

    except requests.RequestException as exc:
        logging.warning(
            "Resolusi URL gagal: %s",
            exc
        )
        final_url = normalized_url

    parsed_final_url = urllib.parse.urlsplit(final_url)

    hostname = (
        parsed_final_url.hostname or ""
    ).lower()

    # Pemeriksaan kembali setelah proses redirect.
    if is_homograph_hostname(hostname):
        return {
            "status": "BAHAYA",
            "message": (
                "🚨 Terdeteksi Homograph Attack. "
                "Domain menggunakan karakter Unicode yang "
                "menyerupai domain resmi."
            ),
        }

    # 2. VirusTotal
    is_malicious, vt_message = check_virustotal(final_url)

    if is_malicious:
        return {
            "status": "BAHAYA",
            "message": f"🚨 {vt_message}",
        }

    # 3. Analisis struktur domain
    extracted = TLD_EXTRACTOR(hostname)

    if not extracted.domain or not extracted.suffix:
        return {
            "status": "MENCURIGAKAN",
            "message": (
                "⚠️ Domain tidak memiliki struktur "
                "yang dapat diverifikasi."
            ),
        }

    root_domain = (
        f"{extracted.domain}.{extracted.suffix}"
    ).lower()

    if root_domain in SAFE_DOMAINS:
        return {
            "status": "AMAN",
            "message": "✅ Situs resmi terverifikasi.",
        }

    # 4. Typosquatting
    for safe_domain in SAFE_DOMAINS:
        distance = Levenshtein.distance(
            root_domain,
            safe_domain,
        )

        if 0 < distance <= 2:
            return {
                "status": "BAHAYA",
                "message": (
                    "🚨 Mencurigakan! "
                    f"Plesetan dari domain '{safe_domain}'."
                ),
            }

    # 5. Umur domain
    age = get_domain_age(root_domain)

    if age is not None and age <= 30:
        return {
            "status": "MENCURIGAKAN",
            "message": (
                f"⚠️ Website baru berumur {age} hari. "
                "Waspada!"
            ),
        }

    return {
        "status": "PERINGATAN",
        "message": (
            "⚠️ Tidak dikenal. Pastikan Anda "
            "mempercayai pengirim tautan ini."
        ),
    }
# --- ROUTES ---

@app.after_request
def add_security_headers(response):
    response.headers[
        "X-Content-Type-Options"
    ] = "nosniff"

    response.headers[
        "X-Frame-Options"
    ] = "DENY"

    response.headers[
        "Referrer-Policy"
    ] = "no-referrer"

    response.headers[
        "Permissions-Policy"
    ] = (
        "geolocation=(), "
        "microphone=(), "
        "camera=()"
    )

    return response

@app.route('/')
def home():
    return render_template('index.html')

@app.get("/health")
@limiter.exempt
def health_check():
    return jsonify({
        "status": "healthy",
        "service": "phishlab"
    }), 200

@app.post("/api/check")
@limiter.limit("10 per minute")
def check_link():
    data = request.get_json(
        silent=True
    ) or {}

    try:
        normalized_url = normalize_url(
            data.get("url", "")
        )

        result = analyze_url(
            normalized_url
        )

    except ValueError as error:
        return jsonify({
            "error": str(error)
        }), 400

    except Exception:
        logging.exception(
            "Kesalahan saat memeriksa URL"
        )

        return jsonify({
            "error": (
                "Terjadi kesalahan internal "
                "pada server."
            )
        }), 500

    hostname = (
        urllib.parse
        .urlsplit(normalized_url)
        .hostname
        or "unknown"
    )

    logging.info(
        "Audit domain=%s status=%s",
        hostname,
        result["status"]
    )

    return jsonify(result), 200

@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({
        "error": "Ukuran request terlalu besar."
    }), 413


@app.errorhandler(429)
def rate_limit_exceeded(_error):
    return jsonify({
        "error": (
            "Terlalu banyak permintaan. "
            "Coba lagi beberapa saat."
        )
    }), 429

if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(
            os.getenv("PORT", "8000")
        ),
        debug=False,
    )