"""관제 서버 HTTPS 인증서 (settings.tls = true 일 때 사용)

- 처음 실행 시 자체 서명 인증서를 만든다: <데이터 폴더>/server_tls.crt, server_tls.key
  (데이터 폴더는 Administrators/SYSTEM 전용 권한)
- 사내 CA 인증서로 바꾸려면 같은 이름의 PEM 파일로 교체 후 서버를 다시 시작한다.
- 에이전트(1.2.0 이상)는 처음 연결한 인증서의 SHA-256 지문을 고정하고, 이후 다른 인증서나 HTTP 연결은 거부한다.
  설치 시 agent_config.json 의 "tls_fingerprint" 에 지문을 미리 넣으면 첫 연결부터 고정된다.
"""
import datetime
import hashlib
import ipaddress
import os
import socket

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .database import BASE_DIR

CERT_FILE = os.path.join(BASE_DIR, "server_tls.crt")
KEY_FILE = os.path.join(BASE_DIR, "server_tls.key")
VALID_DAYS = 3650


def _local_names() -> tuple[list[str], list[str]]:
    names, ips = {"localhost"}, {"127.0.0.1"}
    try:
        host = socket.gethostname()
        names.add(host)
        for info in socket.getaddrinfo(host, None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return sorted(names), sorted(ips)


def ensure_certificate() -> tuple[str, str]:
    """인증서가 없으면 만든다. (cert 경로, key 경로)"""
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        return CERT_FILE, KEY_FILE
    os.makedirs(BASE_DIR, exist_ok=True)
    key = ec.generate_private_key(ec.SECP256R1())
    names, ips = _local_names()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"AURORA Endpoint Control ({names[-1]})")])
    now = datetime.datetime.now(datetime.timezone.utc)
    san = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=VALID_DAYS))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    with open(KEY_FILE, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(CERT_FILE, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return CERT_FILE, KEY_FILE


def fingerprint() -> str:
    """인증서 SHA-256 지문 (에이전트 고정값과 같은 형식: 소문자 hex)"""
    try:
        with open(CERT_FILE, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    except (OSError, ValueError):
        return ""
