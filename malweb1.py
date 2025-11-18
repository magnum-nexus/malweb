#!/usr/bin/env python3
"""
MalWeb Auto-Report Scanner
Versi yang otomatis menyimpan hasil scan ke file tanpa perlu parameter --output.
Output akan disimpan dengan format:
    reports/<domain>-<timestamp>.json

Dependencies:
    pip install requests beautifulsoup4 tldextract colorama
"""

import os
import re
import json
import time
import hashlib
import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
import tldextract

# === Suspicious patterns ===
SUS_KEYWORDS = [
    'eval(', 'unescape(', 'fromCharCode', 'document.write(', 'atob(',
    'window.location', 'setTimeout(', 'setInterval('
]

HEX_RE = re.compile(r"0x[0-9a-fA-F]{4,}")
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")


def fetch(url):
    return requests.get(url, headers={'User-Agent': 'MalWebAuto/1.0'}, timeout=15)


def scan_js(text):
    findings = []
    if not text:
        return findings
    if BASE64_RE.search(text):
        findings.append('Long Base64 detected')
    if HEX_RE.search(text):
        findings.append('Hex string detected')
    for k in SUS_KEYWORDS:
        if k in text:
            findings.append(f'Suspicious keyword: {k}')
    return findings


def analyze(url):
    try:
        r = fetch(url)
    except Exception as e:
        return {'error': str(e), 'url': url}

    soup = BeautifulSoup(r.text, 'html.parser')
    scripts = []

    for s in soup.find_all('script'):
        text = s.string or ''
        rep = {'inline_findings': scan_js(text)}
        if s.get('src'):
            src = urljoin(url, s.get('src'))
            try:
                rr = fetch(src)
                rep['external_src'] = src
                rep['external_hash'] = hashlib.sha256(rr.text.encode()).hexdigest()
                rep['external_findings'] = scan_js(rr.text)
            except:
                rep['external_error'] = True
        scripts.append(rep)

    return {
        'url': url,
        'final_url': r.url,
        'status': r.status_code,
        'scripts': scripts,
        'timestamp': time.time()
    }


def save_report(url, data):
    if not os.path.exists('reports'):
        os.makedirs('reports')
    domain = tldextract.extract(url).registered_domain.replace('.', '_')
    ts = int(time.time())
    fname = f"reports/{domain}_{ts}.json"
    with open(fname, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    return fname


def main():
    target = input('Masukkan URL yang ingin di-scan: ').strip()
    print(f'Scanning {target} ...')
    data = analyze(target)
    path = save_report(target, data)
    print(f'Report tersimpan di: {path}')


from docx import Document
from openpyxl import Workbook

def save_docx(url, data):
    doc = Document()
    doc.add_heading('MalWeb Scan Report', level=1)
    doc.add_paragraph(f"URL: {url}")
    doc.add_paragraph(f"Status: {data.get('status')}")
    doc.add_paragraph(f"Final URL: {data.get('final_url')}")

    doc.add_heading('Script Findings', level=2)
    for s in data.get('scripts', []):
        doc.add_paragraph(str(s))

    if not os.path.exists('reports'):
        os.makedirs('reports')
    name = f"reports/{tldextract.extract(url).registered_domain.replace('.', '_')}_{int(time.time())}.docx"
    doc.save(name)
    return name


def save_xlsx(url, data):
    wb = Workbook()
    ws = wb.active
    ws.append(["Field", "Value"])
    ws.append(["URL", url])
    ws.append(["Status", data.get('status')])
    ws.append(["Final URL", data.get('final_url')])
    ws.append([])
    ws.append(["Scripts Findings", "Data"])

    for s in data.get('scripts', []):
        ws.append(["Script", str(s)])

    if not os.path.exists('reports'):
        os.makedirs('reports')
    name = f"reports/{tldextract.extract(url).registered_domain.replace('.', '_')}_{int(time.time())}.xlsx"
    wb.save(name)
    return name

if __name__ == '__main__':
    main()
    main()
