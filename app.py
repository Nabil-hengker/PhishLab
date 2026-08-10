import base64
import ipaddress
import logging
import os
import socket
import urllib.parse
from datetime import datetime

import Levenshtein
import requests
import tldextract
import whois
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# ============================================================
# KONFIGURASI
# ============================================================
load_dotenv()

APP_VERSION = "1.2.1-vt-threshold-fix"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

VT_API_KEY = os.getenv("VT_API_KEY")
RATE_LIMIT_STORAGE_URI = os.getenv("RATE_LIMIT_STORAGE_URI", "memory://")

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri=RATE_LIMIT_STORAGE_URI,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)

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
BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain"}
REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}

TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

HTTP_SESSION = requests.Session()
HTTP_SESSION.trust_env = False
HTTP_SESSION.headers.update({"User-Agent": "PhishLab-Scanner/1.1-XAI"})


# ============================================================
# HELPER EXPLAINABILITY
# ============================================================
def make_signal(
    code,
    title,
    level,
    score_impact,
    evidence,
    explanation,
    source="local",
):
    """Membentuk satu bukti yang mudah dijelaskan ke pengguna."""
    return {
        "code": code,
        "title": title,
        "level": level,
        "score_impact": score_impact,
        "evidence": evidence,
        "explanation": explanation,
        "source": source,
    }


def add_signal(signals, *args, **kwargs):
    signal = make_signal(*args, **kwargs)
    signals.append(signal)
    return signal


def clamp_score(value):
    return max(0, min(100, int(value)))


def risk_label(score):
    if score >= 80:
        return "KRITIS"
    if score >= 55:
        return "TINGGI"
    if score >= 30:
        return "SEDANG"
    return "RENDAH"


def build_recommendations(status):
    recommendations = {
        "AMAN": [
            "Tetap pastikan URL berasal dari sumber yang Anda percaya.",
            "Periksa kembali halaman sebelum memasukkan data sensitif atau kredensial.",
        ],
        "PERINGATAN": [
            "Verifikasi alamat domain melalui kanal resmi organisasi terkait.",
            "Jangan memasukkan password, OTP, PIN, atau data kartu sebelum yakin situs tersebut sah.",
            "Jika tautan dikirim melalui pesan, konfirmasi kepada pengirim melalui kanal lain.",
        ],
        "MENCURIGAKAN": [
            "Hindari login atau memasukkan data sensitif pada situs ini.",
            "Buka layanan melalui aplikasi resmi atau ketik alamat resmi secara manual.",
            "Lakukan pemeriksaan tambahan sebelum melanjutkan akses.",
        ],
        "BAHAYA": [
            "Jangan melanjutkan akses dan jangan memasukkan data apa pun.",
            "Tutup halaman jika sudah terbuka dan jangan mengunduh file dari situs tersebut.",
            "Jika kredensial sudah dimasukkan, segera ubah password melalui situs resmi dan aktifkan MFA.",
            "Laporkan tautan kepada administrator keamanan atau pihak layanan terkait.",
        ],
    }
    return recommendations.get(status, recommendations["PERINGATAN"])


def status_message(status):
    messages = {
        "AMAN": "✅ Tidak ditemukan indikator kritis dan domain termasuk daftar resmi terverifikasi PhishLab.",
        "PERINGATAN": "⚠️ Domain tidak termasuk daftar resmi PhishLab. Tidak ada indikator kritis yang terdeteksi, tetapi legitimasi situs belum dapat dipastikan.",
        "MENCURIGAKAN": "⚠️ Ditemukan indikator yang meningkatkan risiko. Lakukan verifikasi tambahan sebelum berinteraksi dengan situs.",
        "BAHAYA": "🚨 Ditemukan indikator berisiko tinggi yang konsisten dengan pola phishing atau reputasi berbahaya.",
    }
    return messages[status]


def build_result(
    status,
    score,
    normalized_url,
    final_url,
    hostname,
    root_domain,
    redirect_chain,
    signals,
    decision_path,
):
    """
    Menjaga kompatibilitas API lama (status + message), sambil menambahkan
    payload explainability baru.

    risk_score adalah skor heuristik, BUKAN probabilitas statistik.
    """
    # Signal critical adalah hard rule. Agar tampilan skor tidak bertentangan
    # dengan status BAHAYA, skor minimum untuk hasil critical adalah 90.
    if any(signal.get("level") == "critical" for signal in signals):
        score = max(score, 90)

    score = clamp_score(score)
    return {
        "status": status,
        "message": status_message(status),
        "engine_version": APP_VERSION,
        "risk_score": score,
        "risk_label": risk_label(score),
        "metadata": {
            "normalized_url": normalized_url,
            "final_url": final_url,
            "hostname": hostname,
            "root_domain": root_domain,
            "redirect_count": len(redirect_chain),
        },
        "explainability": {
            "method": "rule-based explanation trace",
            "score_note": (
                "Risk score adalah skor heuristik untuk membantu interpretasi "
                "aturan, bukan probabilitas bahwa URL pasti phishing."
            ),
            "signals": signals,
            "decision_path": decision_path,
            "redirect_chain": redirect_chain,
            "recommendations": build_recommendations(status),
        },
    }


# ============================================================
# FUNGSI SECURITY / URL VALIDATION
# ============================================================
def is_public_ip(ip_text):
    try:
        ip_address = ipaddress.ip_address(ip_text)
        return ip_address.is_global
    except ValueError:
        return False


def is_homograph_hostname(hostname):
    """
    Mendeteksi hostname yang memiliki label IDNA/punycode.

    Catatan: implementasi ini konservatif. Setiap label xn-- ditandai sebagai
    risiko homograph agar perilaku versi lama tetap dipertahankan.
    """
    if not hostname:
        return False

    hostname = hostname.rstrip(".").lower()
    return any(label.startswith("xn--") for label in hostname.split("."))


def ensure_public_host(hostname):
    normalized = hostname.rstrip(".").lower()

    if normalized in BLOCKED_HOSTNAMES or normalized.endswith(".local"):
        raise ValueError("Alamat lokal tidak diizinkan.")

    try:
        direct_ip = ipaddress.ip_address(normalized)
    except ValueError:
        direct_ip = None

    if direct_ip is not None:
        if not direct_ip.is_global:
            raise ValueError("Alamat IP internal atau nonpublik tidak diizinkan.")
        return

    try:
        address_info = socket.getaddrinfo(
            normalized,
            None,
            type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP,
        )
    except socket.gaierror as error:
        raise ValueError("Hostname tidak dapat ditemukan.") from error

    resolved_ips = {item[4][0] for item in address_info}

    if not resolved_ips:
        raise ValueError("Hostname tidak memiliki alamat IP valid.")

    for ip_text in resolved_ips:
        if not is_public_ip(ip_text):
            raise ValueError("Hostname mengarah ke jaringan internal atau nonpublik.")


def normalize_url(raw_url):
    if not isinstance(raw_url, str):
        raise ValueError("URL harus berupa teks.")

    url = raw_url.strip()
    if not url:
        raise ValueError("URL diperlukan.")

    if len(url) > MAX_URL_LENGTH:
        raise ValueError("URL terlalu panjang.")

    if any(ord(character) < 32 for character in url):
        raise ValueError("URL mengandung karakter tidak valid.")

    if "://" not in url:
        url = f"https://{url}"

    parsed = urllib.parse.urlsplit(url)

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError("Hanya URL HTTP dan HTTPS yang diizinkan.")

    if not parsed.hostname:
        raise ValueError("Hostname URL tidak valid.")

    if parsed.username or parsed.password:
        raise ValueError("URL dengan username atau password tidak diizinkan.")

    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("Port URL tidak valid.") from error

    if port is not None and port not in ALLOWED_PORTS:
        raise ValueError("Hanya port 80 dan 443 yang diizinkan.")

    original_hostname = parsed.hostname.rstrip(".")

    try:
        ipaddress.ip_address(original_hostname)
        ascii_hostname = original_hostname
    except ValueError:
        try:
            ascii_hostname = original_hostname.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise ValueError("Nama domain tidak valid.") from error

    # Penting: hostname punycode dikembalikan ke analyzer TANPA melakukan
    # request jaringan. Analyzer kemudian dapat menjelaskan alasan blokir.
    if not is_homograph_hostname(ascii_hostname):
        ensure_public_host(ascii_hostname)

    if ":" in ascii_hostname:
        hostname_for_netloc = f"[{ascii_hostname}]"
    else:
        hostname_for_netloc = ascii_hostname

    netloc = hostname_for_netloc
    if port is not None:
        netloc = f"{netloc}:{port}"

    return urllib.parse.urlunsplit(
        (
            parsed.scheme.lower(),
            netloc,
            parsed.path or "/",
            parsed.query,
            "",  # fragment tidak dikirim ke server
        )
    )


def resolve_safe_url_with_trace(url):
    """Mengikuti redirect secara manual dan mengembalikan jejak redirect."""
    current_url = normalize_url(url)
    redirect_chain = []

    for _ in range(MAX_REDIRECTS + 1):
        response = None
        parsed_current_url = urllib.parse.urlsplit(current_url)
        current_hostname = (parsed_current_url.hostname or "").lower()

        # Jangan mengakses domain IDN/punycode yang sudah ditandai oleh rule.
        if is_homograph_hostname(current_hostname):
            return current_url, redirect_chain

        ensure_public_host(current_hostname)

        try:
            response = HTTP_SESSION.head(
                current_url,
                allow_redirects=False,
                timeout=(3, 5),
            )

            if response.status_code == 405:
                response.close()
                response = HTTP_SESSION.get(
                    current_url,
                    allow_redirects=False,
                    timeout=(3, 5),
                    stream=True,
                )

            if response.status_code not in REDIRECT_STATUS_CODES:
                return current_url, redirect_chain

            redirect_target = response.headers.get("Location")
            if not redirect_target:
                return current_url, redirect_chain

            next_url = urllib.parse.urljoin(current_url, redirect_target)
            normalized_next_url = normalize_url(next_url)

            redirect_chain.append(
                {
                    "status_code": response.status_code,
                    "from": current_url,
                    "to": normalized_next_url,
                }
            )
            current_url = normalized_next_url

        finally:
            if response is not None:
                response.close()

    raise ValueError("URL memiliki terlalu banyak redirect.")


# Backward-compatible wrapper jika fungsi lama dipakai dari tempat lain.
def resolve_safe_url(url):
    final_url, _ = resolve_safe_url_with_trace(url)
    return final_url


# ============================================================
# REPUTATION / DOMAIN INTELLIGENCE
# ============================================================
def check_virustotal(url):
    """Mengambil laporan URL yang sudah tersedia di VirusTotal."""
    if not VT_API_KEY:
        return {
            "available": False,
            "malicious": False,
            "state": "API_KEY_NOT_SET",
            "stats": {},
        }

    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": VT_API_KEY}
        response = requests.get(api_url, headers=headers, timeout=10)

        if response.status_code == 200:
            stats = (
                response.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious_count = int(stats.get("malicious", 0) or 0)
            suspicious_count = int(stats.get("suspicious", 0) or 0)
            return {
                "available": True,
                "malicious": malicious_count > 0,
                "suspicious": suspicious_count > 0,
                "state": "REPORT_FOUND",
                "stats": {
                    "malicious": malicious_count,
                    "suspicious": suspicious_count,
                    "harmless": int(stats.get("harmless", 0) or 0),
                    "undetected": int(stats.get("undetected", 0) or 0),
                },
            }

        if response.status_code == 404:
            return {
                "available": True,
                "malicious": False,
                "state": "NO_REPORT",
                "stats": {},
            }

        logging.warning("VirusTotal response status=%s", response.status_code)
        return {
            "available": False,
            "malicious": False,
            "state": f"HTTP_{response.status_code}",
            "stats": {},
        }

    except requests.RequestException as error:
        logging.error("VirusTotal connection error: %s", error)
        return {
            "available": False,
            "malicious": False,
            "state": "ERROR",
            "stats": {},
        }
    except (KeyError, TypeError, ValueError) as error:
        logging.error("VirusTotal response parse error: %s", error)
        return {
            "available": False,
            "malicious": False,
            "state": "ERROR",
            "stats": {},
        }




def evaluate_virustotal_stats(stats):
    """
    Mengubah statistik VirusTotal menjadi sinyal risiko yang proporsional.

    Penting:
    - Ini adalah heuristik internal PhishLab, bukan skor resmi VirusTotal.
    - Satu vendor "suspicious" tidak cukup untuk memaksa status BAHAYA.
    - Ambang dibuat bertingkat untuk mengurangi false positive.
    """
    malicious = max(0, int(stats.get("malicious", 0) or 0))
    suspicious = max(0, int(stats.get("suspicious", 0) or 0))
    detections = malicious + suspicious

    # Critical: beberapa vendor malicious, atau kombinasi deteksi yang kuat.
    if malicious >= 3 or (malicious >= 1 and detections >= 5):
        return {
            "tier": "critical",
            "level": "critical",
            "score_impact": 100,
            "minimum_status": "BAHAYA",
            "explanation": (
                "Terdapat dukungan deteksi yang kuat dari beberapa engine VirusTotal. "
                "PhishLab memperlakukan kondisi ini sebagai indikator kritis."
            ),
        }

    # Elevated: ada malicious, tetapi belum cukup kuat untuk critical.
    if malicious >= 1:
        return {
            "tier": "elevated",
            "level": "warning",
            "score_impact": 60,
            "minimum_status": "MENCURIGAKAN",
            "explanation": (
                "Ada 1–2 engine yang memberi label malicious. Ini merupakan sinyal penting, "
                "namun PhishLab tidak langsung menganggapnya sebagai bukti kritis tanpa "
                "dukungan deteksi tambahan."
            ),
        }

    # Elevated suspicious-only: beberapa vendor suspicious, tanpa malicious.
    if suspicious >= 3:
        return {
            "tier": "elevated",
            "level": "warning",
            "score_impact": 45,
            "minimum_status": "MENCURIGAKAN",
            "explanation": (
                "Beberapa engine memberi label suspicious meskipun belum ada label malicious. "
                "PhishLab menaikkan risiko ke tingkat mencurigakan, tetapi tidak memaksanya menjadi BAHAYA."
            ),
        }

    # Caution: satu atau dua suspicious adalah sinyal lemah dan rawan false positive.
    if suspicious >= 1:
        return {
            "tier": "caution",
            "level": "warning",
            "score_impact": 15,
            "minimum_status": "PERINGATAN",
            "explanation": (
                "Hanya 1–2 engine memberi label suspicious dan tidak ada engine yang memberi "
                "label malicious. Sinyal ini diperlakukan sebagai peringatan ringan karena "
                "satu vendor dapat menghasilkan false positive."
            ),
        }

    return {
        "tier": "clear",
        "level": "pass",
        "score_impact": 0,
        "minimum_status": None,
        "explanation": (
            "Laporan yang tersedia tidak menunjukkan label malicious atau suspicious "
            "pada statistik analisis terakhir."
        ),
    }


def get_domain_age(domain):
    """Mengembalikan umur domain dalam hari jika WHOIS menyediakan tanggal."""
    try:
        result = whois.whois(domain)
        creation_date = result.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0] if creation_date else None

        if not creation_date:
            return None

        now = datetime.now(tz=creation_date.tzinfo) if creation_date.tzinfo else datetime.now()
        return max(0, (now - creation_date).days)
    except Exception as error:
        logging.info("WHOIS unavailable for %s: %s", domain, error)
        return None


def get_root_domain(hostname):
    extracted = TLD_EXTRACTOR(hostname)
    if not extracted.domain or not extracted.suffix:
        return None
    return f"{extracted.domain}.{extracted.suffix}".lower()


def closest_safe_domain(root_domain):
    if not root_domain:
        return None, None

    distances = [
        (safe_domain, Levenshtein.distance(root_domain, safe_domain))
        for safe_domain in SAFE_DOMAINS
    ]
    return min(distances, key=lambda item: item[1])


# ============================================================
# ANALISIS + EXPLAINABILITY
# ============================================================
def analyze_url(url):
    """
    Logika utama pendeteksian phishing + explainability.

    Status tetap mempertahankan urutan keputusan inti versi sebelumnya:
    homograph -> VirusTotal bertingkat -> struktur domain -> whitelist ->
    typosquatting -> domain muda -> unknown domain.

    Perbedaannya: setiap pemeriksaan kini menghasilkan signal dan decision_path.
    """
    signals = []
    decision_path = []
    score = 0

    normalized_url = normalize_url(url)
    initial_hostname = (urllib.parse.urlsplit(normalized_url).hostname or "").lower()

    decision_path.append("URL berhasil dinormalisasi dan lolos validasi input dasar.")

    # 1) Homograph / Punycode. Early return sengaja dipertahankan agar tidak
    # menghubungi hostname yang sudah dianggap berbahaya.
    if is_homograph_hostname(initial_hostname):
        score += 100
        add_signal(
            signals,
            "HOMOGRAPH_PUNYCODE",
            "Punycode / potensi homograph",
            "critical",
            100,
            f"Hostname terdeteksi sebagai IDNA/Punycode: {initial_hostname}",
            (
                "PhishLab menemukan label domain berawalan 'xn--'. Pada konfigurasi "
                "saat ini, pola tersebut diperlakukan secara konservatif sebagai "
                "potensi homograph dan koneksi jaringan tidak dilanjutkan."
            ),
        )
        decision_path.append(
            "Pemeriksaan homograph aktif: hostname Punycode terdeteksi, sehingga akses jaringan dihentikan."
        )
        return build_result(
            status="BAHAYA",
            score=score,
            normalized_url=normalized_url,
            final_url=normalized_url,
            hostname=initial_hostname,
            root_domain=get_root_domain(initial_hostname),
            redirect_chain=[],
            signals=signals,
            decision_path=decision_path,
        )

    add_signal(
        signals,
        "HOMOGRAPH_PUNYCODE",
        "Punycode / potensi homograph",
        "pass",
        0,
        "Tidak ditemukan label hostname berawalan 'xn--'.",
        "Tidak ada indikator Punycode pada hostname yang dianalisis.",
    )
    decision_path.append("Pemeriksaan homograph: tidak ditemukan indikator Punycode.")

    # 2) Redirect resolution
    redirect_chain = []
    try:
        final_url, redirect_chain = resolve_safe_url_with_trace(normalized_url)
        if redirect_chain:
            add_signal(
                signals,
                "REDIRECT_CHAIN",
                "Jejak redirect",
                "info",
                0,
                f"URL mengikuti {len(redirect_chain)} redirect sebelum mencapai tujuan akhir.",
                "Redirect dicatat agar pengguna dapat melihat perubahan tujuan URL secara transparan.",
            )
            decision_path.append(
                f"Resolusi redirect: ditemukan {len(redirect_chain)} redirect yang tervalidasi."
            )
        else:
            add_signal(
                signals,
                "REDIRECT_CHAIN",
                "Jejak redirect",
                "pass",
                0,
                "Tidak ditemukan redirect HTTP pada pemeriksaan awal.",
                "URL tujuan tidak berubah selama proses resolusi redirect.",
            )
            decision_path.append("Resolusi redirect: URL tidak berpindah ke tujuan lain.")
    except requests.RequestException as error:
        logging.warning("Resolusi URL gagal: %s", error)
        final_url = normalized_url
        add_signal(
            signals,
            "REDIRECT_CHECK",
            "Pemeriksaan redirect",
            "unknown",
            0,
            "Server tujuan tidak dapat diperiksa secara penuh.",
            "Kegagalan koneksi tidak dianggap sebagai bukti phishing, sehingga analisis lokal tetap dilanjutkan.",
        )
        decision_path.append("Resolusi redirect tidak tersedia; analisis dilanjutkan menggunakan URL awal.")

    parsed_final_url = urllib.parse.urlsplit(final_url)
    hostname = (parsed_final_url.hostname or "").lower()

    # Redirect bisa membawa ke hostname Punycode.
    if is_homograph_hostname(hostname):
        score += 100
        add_signal(
            signals,
            "REDIRECT_TO_HOMOGRAPH",
            "Redirect menuju Punycode / homograph",
            "critical",
            100,
            f"Tujuan akhir redirect memiliki hostname Punycode: {hostname}",
            "URL berubah menuju hostname yang memenuhi aturan risiko homograph PhishLab.",
        )
        decision_path.append("Tujuan redirect terdeteksi Punycode; keputusan akhir = BAHAYA.")
        return build_result(
            "BAHAYA",
            score,
            normalized_url,
            final_url,
            hostname,
            get_root_domain(hostname),
            redirect_chain,
            signals,
            decision_path,
        )

    # 3) VirusTotal
    # Sinyal reputasi dinilai bertingkat agar satu vendor suspicious tidak
    # langsung memaksa status BAHAYA.
    vt_minimum_status = None
    vt_result = check_virustotal(final_url)
    if vt_result["available"] and vt_result["state"] == "REPORT_FOUND":
        stats = vt_result["stats"]
        evidence = (
            f"malicious={stats.get('malicious', 0)}, "
            f"suspicious={stats.get('suspicious', 0)}, "
            f"harmless={stats.get('harmless', 0)}, "
            f"undetected={stats.get('undetected', 0)}"
        )

        vt_assessment = evaluate_virustotal_stats(stats)
        vt_minimum_status = vt_assessment["minimum_status"]
        score += vt_assessment["score_impact"]

        add_signal(
            signals,
            "VIRUSTOTAL_REPUTATION",
            "Reputasi VirusTotal",
            vt_assessment["level"],
            vt_assessment["score_impact"],
            evidence,
            vt_assessment["explanation"],
            source="VirusTotal",
        )

        if vt_assessment["tier"] == "critical":
            decision_path.append(
                "VirusTotal: dukungan deteksi kuat; aturan kritis aktif dan minimum status = BAHAYA."
            )
        elif vt_assessment["tier"] == "elevated":
            decision_path.append(
                "VirusTotal: deteksi meningkat tetapi belum kritis; minimum status = MENCURIGAKAN."
            )
        elif vt_assessment["tier"] == "caution":
            decision_path.append(
                "VirusTotal: hanya 1–2 suspicious tanpa malicious; +15 dan minimum status = PERINGATAN."
            )
        else:
            decision_path.append(
                "VirusTotal: tidak ditemukan malicious/suspicious pada laporan yang tersedia."
            )
    elif vt_result["state"] == "NO_REPORT":
        add_signal(
            signals,
            "VIRUSTOTAL_REPUTATION",
            "Reputasi VirusTotal",
            "unknown",
            0,
            "Belum ada laporan URL yang dapat digunakan.",
            "Ketiadaan laporan bukan bukti bahwa URL aman atau berbahaya.",
            source="VirusTotal",
        )
        decision_path.append("VirusTotal: laporan URL belum tersedia.")
    else:
        add_signal(
            signals,
            "VIRUSTOTAL_REPUTATION",
            "Reputasi VirusTotal",
            "unknown",
            0,
            f"Pemeriksaan tidak tersedia ({vt_result['state']}).",
            "PhishLab tidak menambah skor hanya karena layanan reputasi tidak tersedia.",
            source="VirusTotal",
        )
        decision_path.append("VirusTotal tidak tersedia; keputusan tidak didasarkan pada kegagalan API.")

    # 4) Struktur root domain
    root_domain = get_root_domain(hostname)
    if not root_domain:
        score += 60
        add_signal(
            signals,
            "DOMAIN_STRUCTURE",
            "Struktur domain",
            "warning",
            60,
            f"Root domain tidak dapat ditentukan dari hostname: {hostname}",
            "Domain tanpa struktur registrable yang dapat diverifikasi diberi status mencurigakan.",
        )
        decision_path.append("Root domain tidak dapat diverifikasi; keputusan dasar = MENCURIGAKAN.")

        # VirusTotal critical tetap memiliki prioritas tertinggi.
        has_critical = any(signal["level"] == "critical" for signal in signals)
        status = "BAHAYA" if has_critical else "MENCURIGAKAN"
        return build_result(
            status,
            score,
            normalized_url,
            final_url,
            hostname,
            None,
            redirect_chain,
            signals,
            decision_path,
        )

    add_signal(
        signals,
        "DOMAIN_STRUCTURE",
        "Struktur domain",
        "pass",
        0,
        f"Root domain teridentifikasi: {root_domain}",
        "Public suffix dan domain registrable dapat ditentukan dengan tldextract.",
    )
    decision_path.append(f"Root domain berhasil ditentukan: {root_domain}.")

    # 5) Whitelist resmi
    is_verified_safe = root_domain in SAFE_DOMAINS
    if is_verified_safe:
        # Whitelist tidak boleh "menghapus" sinyal reputasi URL aktif dari
        # VirusTotal. Jika VT memberi caution/elevated, domain resmi hanya
        # menjadi konteks pendukung dan tidak mengurangi skor.
        safe_domain_impact = 0 if vt_minimum_status else -30
        score += safe_domain_impact
        add_signal(
            signals,
            "SAFE_DOMAIN",
            "Daftar domain resmi",
            "pass",
            safe_domain_impact,
            f"{root_domain} terdapat pada SAFE_DOMAINS.",
            (
                "Root domain cocok persis dengan domain resmi, tetapi indikator reputasi URL "
                "yang aktif tetap dipertahankan."
                if vt_minimum_status
                else "Root domain cocok persis dengan domain yang sebelumnya ditetapkan sebagai domain resmi."
            ),
        )
        decision_path.append(
            "Root domain cocok persis dengan SAFE_DOMAINS"
            + ("; sinyal VirusTotal aktif tidak dikurangi oleh whitelist." if vt_minimum_status else ".")
        )
    else:
        score += 25
        add_signal(
            signals,
            "SAFE_DOMAIN",
            "Daftar domain resmi",
            "warning",
            25,
            f"{root_domain} tidak terdapat pada SAFE_DOMAINS.",
            "Tidak berada di whitelist tidak otomatis berarti phishing; indikator ini hanya menunjukkan domain belum terverifikasi oleh daftar lokal PhishLab.",
        )
        decision_path.append("Root domain tidak terdapat pada SAFE_DOMAINS.")

    # 6) Typosquatting. Untuk domain resmi, distance=0 sehingga tidak menjadi risiko.
    closest_domain, distance = closest_safe_domain(root_domain)
    typo_detected = distance is not None and 0 < distance <= 2

    if typo_detected:
        score += 85
        add_signal(
            signals,
            "TYPOSQUATTING",
            "Kemiripan nama domain",
            "critical",
            85,
            f"Domain terdekat: {closest_domain}; Levenshtein distance={distance}.",
            "Jarak edit 1–2 terhadap domain resmi dapat menunjukkan typo atau domain tiruan (typosquatting).",
        )
        decision_path.append(
            f"Typosquatting: jarak terhadap {closest_domain} adalah {distance}; aturan bahaya aktif."
        )
    else:
        add_signal(
            signals,
            "TYPOSQUATTING",
            "Kemiripan nama domain",
            "pass" if is_verified_safe else "info",
            0,
            (
                "Cocok persis dengan domain resmi."
                if distance == 0
                else f"Domain resmi terdekat: {closest_domain}; Levenshtein distance={distance}."
            ),
            "Tidak ditemukan pola typosquatting dengan ambang jarak edit 1–2.",
        )
        decision_path.append("Typosquatting: tidak ada kecocokan dengan ambang jarak edit 1–2.")

    # 7) Umur domain
    age = get_domain_age(root_domain)
    young_domain = age is not None and age <= 30

    if young_domain:
        score += 50
        add_signal(
            signals,
            "DOMAIN_AGE",
            "Umur domain",
            "warning",
            50,
            f"WHOIS memperkirakan umur domain sekitar {age} hari.",
            "PhishLab menandai domain berumur 30 hari atau kurang sebagai indikator risiko tambahan.",
            source="WHOIS",
        )
        decision_path.append(f"WHOIS: domain berumur {age} hari (<= 30 hari).")
    elif age is not None:
        add_signal(
            signals,
            "DOMAIN_AGE",
            "Umur domain",
            "pass",
            0,
            f"WHOIS memperkirakan umur domain sekitar {age} hari.",
            "Umur domain berada di atas ambang domain baru PhishLab (30 hari).",
            source="WHOIS",
        )
        decision_path.append(f"WHOIS: domain berumur {age} hari (> 30 hari).")
    else:
        add_signal(
            signals,
            "DOMAIN_AGE",
            "Umur domain",
            "unknown",
            0,
            "Tanggal pembuatan domain tidak tersedia dari WHOIS.",
            "Ketiadaan data WHOIS tidak dianggap sebagai bukti bahaya.",
            source="WHOIS",
        )
        decision_path.append("WHOIS: umur domain tidak dapat ditentukan.")

    # 8) Final rule selection. Critical signal selalu menang.
    has_critical = any(signal["level"] == "critical" for signal in signals)

    if has_critical:
        status = "BAHAYA"
        decision_path.append("Final: ada indikator critical, sehingga status = BAHAYA.")
    elif vt_minimum_status == "MENCURIGAKAN":
        status = "MENCURIGAKAN"
        decision_path.append(
            "Final: reputasi VirusTotal memiliki sinyal meningkat, sehingga minimum status = MENCURIGAKAN."
        )
    elif young_domain:
        status = "MENCURIGAKAN"
        decision_path.append("Final: domain berumur <= 30 hari, status = MENCURIGAKAN.")
    elif vt_minimum_status == "PERINGATAN":
        status = "PERINGATAN"
        decision_path.append(
            "Final: VirusTotal hanya memberi sinyal suspicious ringan; status = PERINGATAN, bukan BAHAYA."
        )
    elif is_verified_safe:
        status = "AMAN"
        decision_path.append("Final: domain resmi terverifikasi dan tidak ada indikator risiko aktif, status = AMAN.")
    else:
        status = "PERINGATAN"
        decision_path.append("Final: domain tidak dikenal tanpa indikator critical, status = PERINGATAN.")

    return build_result(
        status,
        score,
        normalized_url,
        final_url,
        hostname,
        root_domain,
        redirect_chain,
        signals,
        decision_path,
    )


# ============================================================
# ROUTES
# ============================================================
@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["X-PhishLab-Version"] = APP_VERSION
    return response


@app.route("/")
def home():
    return render_template("index.html")


@app.get("/health")
@limiter.exempt
def health_check():
    return jsonify({"status": "healthy", "service": "phishlab", "version": APP_VERSION}), 200


@app.post("/api/check")
@limiter.limit("10 per minute")
def check_link():
    data = request.get_json(silent=True) or {}

    try:
        normalized_url = normalize_url(data.get("url", ""))
        result = analyze_url(normalized_url)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except Exception:
        logging.exception("Kesalahan saat memeriksa URL")
        return jsonify({"error": "Terjadi kesalahan internal pada server."}), 500

    hostname = urllib.parse.urlsplit(normalized_url).hostname or "unknown"
    logging.info(
        "Audit domain=%s status=%s risk_score=%s",
        hostname,
        result["status"],
        result["risk_score"],
    )

    return jsonify(result), 200


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify({"error": "Ukuran request terlalu besar."}), 413


@app.errorhandler(429)
def rate_limit_exceeded(_error):
    return jsonify({"error": "Terlalu banyak permintaan. Coba lagi beberapa saat."}), 429


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8000")),
        debug=False,
    )