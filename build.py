#!/usr/bin/env python3
"""Zostavi a podpise zoznam korenovych certifikatov pre ESP-IDF (esp_crt_bundle_set).

dist/bundle.bin    zoznam vo formate gen_crt_bundle.py z ESP-IDF
dist/manifest.bin  hlavicka 56 B + podpis ECDSA P-256 (DER) cez SHA-256 hlavicky:
    0  4s   b"OWCB"
    4  u32  verzia formatu (1)
    8  u64  cas vydania, sekundy od 1970 UTC
    16 u32  velkost bundle.bin
    20 u32  pocet certifikatov
    24 32s  SHA-256 bundle.bin
Cisla su little-endian. Zariadenie nesmie prijat manifest so starsim casom vydania.
"""
import hashlib
import os
import re
import struct
import sys
import time
import urllib.request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

CURL = "https://curl.se/ca/cacert.pem"
MOZILLA = "https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Websites"
MIN_CERTS, MAX_CERTS = 80, 190  # Hodinky zvladnu najviac 200 (MBEDTLS_CERTIFICATE_BUNDLE_MAX_CERTS)
MAX_SIZE = 120 * 1024
DIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dist")


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "ca-bundle-builder"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def certificates(pem):
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
    result = {}
    for block in blocks:
        try:
            cert = x509.load_pem_x509_certificate(block.replace(b"\r", b""))
        except ValueError as error:
            print(f"Preskoceny certifikat: {error}")
            continue
        result[cert.fingerprint(hashes.SHA256())] = cert
    return result


def make_bundle(certs):
    entries = []
    for cert in certs:
        name = cert.subject.public_bytes()
        key = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        entries.append((name, key))
    entries.sort()  # Zariadenie hlada mena binarnym vyhladavanim
    return struct.pack(">H", len(entries)) + b"".join(
        struct.pack(">HH", len(name), len(key)) + name + key for name, key in entries)


def make_manifest(bundle, count, published, key):
    header = struct.pack("<4sIQII32s", b"OWCB", 1, published, len(bundle), count, hashlib.sha256(bundle).digest())
    return header + key.sign(header, ec.ECDSA(hashes.SHA256()))


def write(name, data):
    os.makedirs(DIST, exist_ok=True)
    with open(os.path.join(DIST, name), "wb") as file:
        file.write(data)


def build(curl_pem, mozilla_pem, key, published):
    curl, mozilla = certificates(curl_pem), certificates(mozilla_pem)
    # Koren musi byt v oboch zdrojoch, jeden napadnuty server teda nic neprida
    common = [cert for fingerprint, cert in curl.items() if fingerprint in mozilla]
    print(f"curl.se: {len(curl)}, Mozilla: {len(mozilla)}, spolocne: {len(common)}")
    if not MIN_CERTS <= len(common) <= MAX_CERTS or len(common) < 0.8 * len(curl):
        sys.exit("Zdroje sa prilis lisia alebo je pocet certifikatov podozrivy, nic sa nevydava.")
    bundle = make_bundle(common)
    if len(bundle) > MAX_SIZE:
        sys.exit("Zoznam je pre hodinky prilis velky.")
    write("bundle.bin", bundle)
    write("manifest.bin", make_manifest(bundle, len(common), published, key))
    print(f"bundle.bin: {len(bundle)} B")


def main():
    key = serialization.load_pem_private_key(os.environ["SIGNING_KEY"].encode(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        sys.exit("SIGNING_KEY musi byt kluc ECDSA P-256.")
    curl_pem = download(CURL)
    expected = download(CURL + ".sha256").split()[0].decode()
    if hashlib.sha256(curl_pem).hexdigest() != expected:
        sys.exit("SHA-256 suboru z curl.se nesedi.")
    build(curl_pem, download(MOZILLA), key, int(time.time()))


if __name__ == "__main__":
    main()
