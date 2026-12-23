#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
VulnScan Pro - Professional Web Vulnerability Scanner
Author: Mahmoud
Single-file, stdlib-first, CLI + interactive.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import contextlib
import datetime as dt
import html
import io
import json
import os
import queue
import re
import socket
import ssl
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass, field, asdict
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple

VERSION = "1.0.0"
USER_AGENT = "VulnScanPro/1.0 (+authorized-security-testing)"
DEFAULT_TIMEOUT = 12
MAX_BODY = 2_000_000  # 2MB read cap per response for parsing (we still record size)
CRAWL_LIMIT = 120
THREADS = 10

# -------------------- Colors --------------------
def supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

COLOR = supports_color()
def c(text: str, code: str) -> str:
    if not COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"

RED = "31;1"
GREEN = "32;1"
YELLOW = "33;1"
BLUE = "34;1"
CYAN = "36;1"
MAGENTA = "35;1"
BOLD = "1"
DIM = "2"

def banner():
    art = r"""
 __     __    _       ____                     ____            
 \ \   / /_ _| |_ __ / ___|  ___ __ _ _ __    |  _ \ _ __ ___  
  \ \ / / | | | | '_ \\___ \ / __/ _` | '_ \   | |_) | '__/ _ \ 
   \ V /| |_| | | | | |___) | (_| (_| | | | |  |  __/| | | (_) |
    \_/  \__,_|_|_| |_|____/ \___\__,_|_| |_|  |_|   |_|  \___/ 
"""
    print(c(art, CYAN))
    print(c(f"  VulnScan Pro v{VERSION} | 5-Phase Web Vulnerability Scanner | by Mahmoud", BOLD))
    print(c("  " + "-" * 72, DIM))

# -------------------- Data models --------------------
@dataclass
class Evidence:
    url: str
    method: str = "GET"
    payload: str = ""
    status: int = 0
    detail: str = ""
    snippet: str = ""
    request_headers: Dict[str, str] = field(default_factory=dict)
    response_headers: Dict[str, str] = field(default_factory=dict)

@dataclass
class Finding:
    id: str
    title: str
    severity: str
    cvss: str
    category: str
    asset: str
    endpoint: str
    description: str
    impact: str
    evidence: List[Evidence] = field(default_factory=list)
    remediation: str = ""
    retest: str = ""
    confidence: str = "medium"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d

@dataclass
class TargetInfo:
    input_url: str
    final_url: str = ""
    scheme: str = ""
    host: str = ""
    port: int = 0
    ip: str = ""
    status: int = 0
    title: str = ""
    server: str = ""
    powered_by: str = ""
    technologies: List[str] = field(default_factory=list)
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: List[str] = field(default_factory=list)
    robots: str = ""
    sitemap: str = ""
    forms_count: int = 0
    links_count: int = 0
    params_count: int = 0
    response_time_ms: float = 0.0

# -------------------- Utilities --------------------
def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")

def safe_mkdir(path: str) -> None:
    os.makedirs(path, exist_ok=True)

def normalize_url(url: str) -> str:
    url = url.strip()
    if not url:
        raise ValueError("URL فارغ")
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', url):
        url = "http://" + url
    p = urllib.parse.urlparse(url)
    if not p.netloc:
        raise ValueError("URL غير صالح")
    scheme = p.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("المخطط غير مدعوم (http/https فقط)")
    path = p.path or "/"
    norm = urllib.parse.urlunparse((scheme, p.netloc, path, p.params, p.query, ""))
    return norm

def same_origin(u1: str, u2: str) -> bool:
    p1, p2 = urllib.parse.urlparse(u1), urllib.parse.urlparse(u2)
    return (p1.scheme, p1.hostname, p1.port or (443 if p1.scheme=='https' else 80)) == \
           (p2.scheme, p2.hostname, p2.port or (443 if p2.scheme=='https' else 80))

def urljoin(base: str, link: str) -> str:
    return urllib.parse.urljoin(base, link)

def strip_fragment(url: str) -> str:
    p = urllib.parse.urlparse(url)
    return urllib.parse.urlunparse((p.scheme, p.netloc, p.path or '/', p.params, p.query, ''))

def get_origin(url: str) -> str:
    p = urllib.parse.urlparse(url)
    port = p.port
    netloc = p.hostname or ""
    if port and not ((p.scheme == 'http' and port == 80) or (p.scheme == 'https' and port == 443)):
        netloc = f"{netloc}:{port}"
    return f"{p.scheme}://{netloc}"

def uniq(seq: List[str]) -> List[str]:
    seen = set()
    out = []
    for x in seq:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out

def shorten(s: str, n: int = 300) -> str:
    s = re.sub(r'\s+', ' ', s or '').strip()
    return s[:n] + ('...' if len(s) > n else '')

def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    out = {}
    for k, v in headers.items():
        lk = k.lower()
        if lk in ('authorization', 'cookie', 'set-cookie', 'x-api-key'):
            out[k] = '<redacted>'
        else:
            out[k] = v
    return out

class RateLimiter:
    def __init__(self, max_per_sec: float = 20.0):
        self.min_interval = 1.0 / max_per_sec if max_per_sec > 0 else 0
        self.lock = threading.Lock()
        self.last = 0.0
    def wait(self):
        if self.min_interval <= 0:
            return
        with self.lock:
            now = time.time()
            delta = now - self.last
            if delta < self.min_interval:
                time.sleep(self.min_interval - delta)
            self.last = time.time()

# -------------------- HTTP client --------------------
class HTTPClient:
    def __init__(self, timeout: int = DEFAULT_TIMEOUT, verify_ssl: bool = True,
                 proxy: Optional[str] = None, max_per_sec: float = 30.0,
                 extra_headers: Optional[Dict[str,str]] = None):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.proxy = proxy
        self.ratelimit = RateLimiter(max_per_sec)
        self.extra_headers = extra_headers or {}
        self.opener = self._build_opener()
        self.log_file = None
        self.log_lock = threading.Lock()

    def _build_opener(self):
        handlers = []
        if self.proxy:
            handlers.append(urllib.request.ProxyHandler({'http': self.proxy, 'https': self.proxy}))
        ctx = ssl.create_default_context()
        if not self.verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
        handlers.append(urllib.request.HTTPHandler())
        return urllib.request.build_opener(*handlers)

    def set_log_file(self, path: str):
        safe_mkdir(os.path.dirname(path))
        self.log_file = path

    def _log(self, entry: Dict[str, Any]):
        if not self.log_file:
            return
        line = json.dumps(entry, ensure_ascii=False)
        with self.log_lock:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                f.write(line + '\n')

    def request(self, url: str, method: str = 'GET', data: Optional[bytes] = None,
                headers: Optional[Dict[str, str]] = None, allow_redirects: bool = True,
                timeout: Optional[int] = None) -> Dict[str, Any]:
        self.ratelimit.wait()
        hdrs = {'User-Agent': USER_AGENT, 'Accept': '*/*', 'Accept-Language': 'en-US,en;q=0.9,ar;q=0.8'}
        hdrs.update(self.extra_headers)
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method.upper())
        start = time.time()
        result = {
            'url': url, 'final_url': url, 'method': method.upper(), 'status': 0,
            'headers': {}, 'body': b'', 'text': '', 'error': None, 'time_ms': 0.0,
            'request_headers': redact_headers(hdrs)
        }
        opener = self.opener
        if not allow_redirects:
            # build a no-redirect opener
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, req2, fp, code, msg, headers2, newurl):
                    return None
            ctx = ssl.create_default_context()
            if not self.verify_ssl:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            handlers = [NoRedirect(), urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPHandler()]
            if self.proxy:
                handlers.insert(0, urllib.request.ProxyHandler({'http': self.proxy, 'https': self.proxy}))
            opener = urllib.request.build_opener(*handlers)
        try:
            resp = opener.open(req, timeout=timeout or self.timeout)
            body = resp.read(MAX_BODY + 1)
            truncated = len(body) > MAX_BODY
            if truncated:
                body = body[:MAX_BODY]
            result['status'] = getattr(resp, 'status', 200) or 200
            result['headers'] = {k: v for k, v in resp.headers.items()}
            result['final_url'] = resp.geturl()
            result['body'] = body
            result['text'] = decode_body(body, result['headers'])
            result['truncated'] = truncated
            resp.close()
        except urllib.error.HTTPError as e:
            body = b''
            try:
                body = e.read(MAX_BODY)
            except Exception:
                body = b''
            result['status'] = e.code
            result['headers'] = {k: v for k, v in (e.headers.items() if e.headers else [])}
            result['final_url'] = e.geturl() if hasattr(e, 'geturl') else url
            result['body'] = body
            result['text'] = decode_body(body, result['headers'])
            result['error'] = str(e)
        except Exception as e:
            result['error'] = str(e)
        result['time_ms'] = round((time.time() - start) * 1000, 2)
        self._log({
            'ts': now_iso(), 'method': result['method'], 'url': url,
            'final_url': result['final_url'], 'status': result['status'],
            'time_ms': result['time_ms'], 'error': result['error'],
            'req_headers': result['request_headers']
        })
        return result

    def get(self, url: str, **kw) -> Dict[str, Any]:
        return self.request(url, 'GET', **kw)

    def post(self, url: str, data: bytes, **kw) -> Dict[str, Any]:
        return self.request(url, 'POST', data=data, **kw)

def decode_body(body: bytes, headers: Dict[str, str]) -> str:
    charset = 'utf-8'
    ct = headers.get('Content-Type', '') or headers.get('content-type', '')
    m = re.search(r'charset=([^\s;]+)', ct, re.I)
    if m:
        charset = m.group(1).strip('"\'')
    for enc in [charset, 'utf-8', 'latin-1']:
        try:
            return body.decode(enc, errors='replace')
        except Exception:
            continue
    return body.decode('utf-8', errors='replace')

# -------------------- HTML parsing --------------------
class LinkFormParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.links: List[str] = []
        self.forms: List[Dict[str, Any]] = []
        self.scripts: List[str] = []
        self.comments: List[str] = []
        self.title = ""
        self._in_title = False
        self._title_buf: List[str] = []
        self._current_form: Optional[Dict[str, Any]] = None
        self._in_textarea = False
        self._textarea_name = None
        self._textarea_buf: List[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        t = tag.lower()
        if t == 'a' and a.get('href'):
            self.links.append(urljoin(self.base_url, a['href']))
        elif t == 'link' and a.get('href'):
            self.links.append(urljoin(self.base_url, a['href']))
        elif t == 'script':
            src = a.get('src')
            if src:
                self.scripts.append(urljoin(self.base_url, src))
        elif t == 'img' and a.get('src'):
            self.links.append(urljoin(self.base_url, a['src']))
        elif t == 'form':
            self._current_form = {
                'action': urljoin(self.base_url, a.get('action', self.base_url)),
                'method': (a.get('method', 'get') or 'get').upper(),
                'inputs': [],
                'enctype': a.get('enctype', '')
            }
        elif t in ('input', 'select') and self._current_form is not None:
            name = a.get('name')
            if name:
                self._current_form['inputs'].append({
                    'name': name,
                    'type': (a.get('type', 'text') or 'text').lower(),
                    'value': a.get('value', '')
                })
        elif t == 'textarea' and self._current_form is not None:
            self._in_textarea = True
            self._textarea_name = a.get('name')
            self._textarea_buf = []
        elif t == 'title':
            self._in_title = True
            self._title_buf = []
        # meta refresh
        if t == 'meta' and a.get('http-equiv', '').lower() == 'refresh':
            content = a.get('content', '')
            m = re.search(r'url\s*=\s*["\']?([^"\'>\s]+)', content, re.I)
            if m:
                self.links.append(urljoin(self.base_url, m.group(1)))

    def handle_endtag(self, tag):
        t = tag.lower()
        if t == 'form' and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None
        elif t == 'textarea' and self._in_textarea:
            if self._current_form is not None and self._textarea_name:
                self._current_form['inputs'].append({
                    'name': self._textarea_name, 'type': 'textarea', 'value': ''.join(self._textarea_buf)
                })
            self._in_textarea = False
            self._textarea_name = None
        elif t == 'title' and self._in_title:
            self._in_title = False
            self.title = html.unescape(''.join(self._title_buf)).strip()

    def handle_data(self, data):
        if self._in_title:
            self._title_buf.append(data)
        if self._in_textarea:
            self._textarea_buf.append(data)

    def handle_comment(self, data):
        d = data.strip()
        if d:
            self.comments.append(d[:500])

def extract_links_forms_js(base_url: str, body: str) -> Dict[str, Any]:
    parser = LinkFormParser(base_url)
    with contextlib.suppress(Exception):
        parser.feed(body)
    # regex fallback for URLs in JS/HTML
    url_re = re.compile(r'''(?:"|')((?:https?://|/)[^"'<>\s]{2,300})(?:"|')''', re.I)
    for m in url_re.finditer(body):
        link = m.group(1)
        if link.startswith('/'):
            parser.links.append(urljoin(base_url, link))
        elif link.startswith('http'):
            parser.links.append(link)
    # endpoints in JS
    ep_re = re.compile(r'''(?:"|')(\/(?:api|v\d+|graphql|admin|user|auth|login|upload|download|config)[^"'\s<>]{0,200})(?:"|')''', re.I)
    js_endpoints = [urljoin(base_url, m.group(1)) for m in ep_re.finditer(body)]
    parser.links.extend(js_endpoints)
    # clean
    links = []
    for l in parser.links:
        l = strip_fragment(l)
        if l.startswith('http'):
            links.append(l)
    return {
        'links': uniq(links),
        'forms': parser.forms,
        'scripts': uniq(parser.scripts),
        'comments': parser.comments[:50],
        'title': parser.title
    }

# -------------------- Scanner core --------------------
class VulnScanner:
    def __init__(self, target: str, threads: int = THREADS, timeout: int = DEFAULT_TIMEOUT,
                 verify_ssl: bool = True, proxy: Optional[str] = None, outdir: str = "scan_results",
                 crawl_limit: int = CRAWL_LIMIT, max_rps: float = 30.0, cookies: str = "",
                 headers: Optional[List[str]] = None, depth: int = 2):
        self.input_target = target
        self.threads = max(1, threads)
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.proxy = proxy
        self.outdir = outdir
        self.crawl_limit = crawl_limit
        self.max_rps = max_rps
        self.depth = depth
        self.extra_headers: Dict[str,str] = {}
        if cookies:
            self.extra_headers['Cookie'] = cookies
        for h in (headers or []):
            if ':' in h:
                k,v = h.split(':',1)
                self.extra_headers[k.strip()] = v.strip()
        self.client = HTTPClient(timeout=timeout, verify_ssl=verify_ssl, proxy=proxy,
                                 max_per_sec=max_rps, extra_headers=self.extra_headers)
        self.target = TargetInfo(input_url=target)
        self.findings: List[Finding] = []
        self.finding_lock = threading.Lock()
        self.visited: Set[str] = set()
        self.pages: Dict[str, Dict[str, Any]] = {}
        self.discovered_urls: List[str] = []
        self.params: Set[str] = set()
        self.forms: List[Dict[str, Any]] = []
        self.js_files: List[str] = []
        self.comments: List[str] = []
        self.endpoints: List[str] = []
        self.tech: List[str] = []
        self.open_ports: List[int] = []
        self.waf_detected: List[str] = []
        self.errors: List[str] = []
        self._fid = 0
        self._fid_lock = threading.Lock()
        self.phase_stats: Dict[str, Any] = {}

    def next_id(self) -> str:
        with self._fid_lock:
            self._fid += 1
            return f"FINDING-{self._fid:03d}"

    def add_finding(self, f: Finding):
        with self.finding_lock:
            # dedupe by title+endpoint+category
            key = (f.title, f.endpoint, f.category)
            for ex in self.findings:
                if (ex.title, ex.endpoint, ex.category) == key:
                    # merge evidence
                    ex.evidence.extend(f.evidence[:3])
                    return
            self.findings.append(f)

    def log_phase(self, name: str, msg: str, level: str = "info"):
        colors = {"info": BLUE, "ok": GREEN, "warn": YELLOW, "bad": RED, "phase": MAGENTA}
        prefix = {"info": "[*]", "ok": "[+]", "warn": "[!]", "bad": "[-]", "phase": "[#]"}
        col = colors.get(level, BLUE)
        print(f"{c(prefix.get(level,'[*]'), col)} {msg}")

    def banner_phase(self, n: int, total: int, name: str, desc: str):
        line = "=" * 72
        print(c(f"\n{line}", CYAN))
        print(c(f"  المرحلة {n}/{total}: {name}", BOLD))
        print(c(f"  {desc}", DIM))
        print(c(line, CYAN))

    # -------------------- Phase 1: Recon --------------------
    def phase1_recon(self) -> None:
        self.banner_phase(1, 5, "الاستطلاع (Reconnaissance)", "جمع معلومات أولية عن الهدف والبنية")
        t0 = time.time()
        url = normalize_url(self.input_target)
        self.target.input_url = url
        parsed = urllib.parse.urlparse(url)
        self.target.scheme = parsed.scheme
        self.target.host = parsed.hostname or ''
        self.target.port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        origin = get_origin(url)
        self.log_phase("recon", f"الهدف: {url}")
        self.log_phase("recon", f"Host: {self.target.host} | Port: {self.target.port} | Scheme: {self.target.scheme}")

        # DNS resolve
        try:
            ip = socket.gethostbyname(self.target.host)
            self.target.ip = ip
            self.log_phase("recon", f"IP: {ip}", "ok")
        except Exception as e:
            self.log_phase("recon", f"فشل حل DNS: {e}", "bad")
            self.errors.append(f"DNS: {e}")

        # Fetch main page
        r = self.client.get(url)
        self.target.status = r['status']
        self.target.final_url = r['final_url']
        self.target.response_time_ms = r['time_ms']
        self.target.headers = {k.lower(): v for k, v in r.get('headers', {}).items()}
        self.target.server = self.target.headers.get('server', '')
        self.target.powered_by = self.target.headers.get('x-powered-by', '')
        self.target.cookies = [v for k, v in r.get('headers', {}).items() if k.lower() == 'set-cookie']
        if r['error'] and r['status'] == 0:
            self.log_phase("recon", f"فشل الاتصال: {r['error']}", "bad")
        else:
            self.log_phase("recon", f"HTTP {r['status']} | الوقت: {r['time_ms']}ms | URL النهائي: {r['final_url']}", "ok")

        body = r.get('text', '')
        parsed_html = extract_links_forms_js(r['final_url'] or url, body)
        self.target.title = parsed_html.get('title', '')
        self.forms.extend(parsed_html.get('forms', []))
        self.js_files.extend(parsed_html.get('scripts', []))
        self.comments.extend(parsed_html.get('comments', []))
        self.discovered_urls.extend(parsed_html.get('links', []))
        self.pages[r['final_url'] or url] = r

        # Tech fingerprinting
        self.tech = self._fingerprint_tech(r, body)
        self.target.technologies = self.tech
        if self.tech:
            self.log_phase("recon", f"التقنيات: {', '.join(self.tech[:12])}", "ok")
        if self.target.server:
            self.log_phase("recon", f"Server: {self.target.server}", "info")
        if self.target.powered_by:
            self.log_phase("recon", f"X-Powered-By: {self.target.powered_by}", "info")
        if self.target.title:
            self.log_phase("recon", f"Title: {self.target.title}", "info")
        if self.target.cookies:
            self.log_phase("recon", f"Cookies: {len(self.target.cookies)}", "info")

        # robots / sitemap / security.txt
        for path, label in [('/robots.txt','robots'), ('/sitemap.xml','sitemap'), ('/.well-known/security.txt','security.txt'), ('/crossdomain.xml','crossdomain')]:
            res = self.client.get(origin + path)
            if res['status'] == 200 and res.get('text'):
                if label == 'robots':
                    self.target.robots = res['text'][:5000]
                    for line in res['text'].splitlines():
                        line = line.strip()
                        m = re.match(r'(?i)^(?:allow|disallow|sitemap)\s*:\s*(\S+)', line)
                        if m:
                            v = m.group(1)
                            if v.startswith('http'):
                                self.discovered_urls.append(v)
                            elif v.startswith('/'):
                                self.discovered_urls.append(origin + v)
                    self.log_phase("recon", f"robots.txt موجود ({len(res['text'])} bytes)", "ok")
                elif label == 'sitemap':
                    self.target.sitemap = res['text'][:5000]
                    locs = re.findall(r'<loc>([^<]+)</loc>', res['text'], re.I)
                    for loc in locs[:200]:
                        self.discovered_urls.append(loc.strip())
                    self.log_phase("recon", f"sitemap.xml موجود ({len(locs)} URLs)", "ok")
                else:
                    self.log_phase("recon", f"{path} موجود", "ok")
                    self.add_finding(Finding(
                        id=self.next_id(),
                        title=f"ملف حساس مكشوف: {path}",
                        severity="Low",
                        cvss="3.1 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                        category="Information Disclosure",
                        asset=self.target.host,
                        endpoint=origin + path,
                        description=f"الملف {path} متاح للعامة وقد يكشف معلومات.",
                        impact="كشف معلومات قد تساعد المهاجم في فهم البنية.",
                        evidence=[Evidence(url=origin+path, status=res['status'], detail=f"{len(res['text'])} bytes", snippet=shorten(res['text'],200))],
                        remediation="قيّد الوصول أو احذف الملف إن لم يكن مطلوباً.",
                        retest=f"GET {path} يجب أن يرجع 404/403."
                    ))

        # Basic port scan (common ports)
        self.log_phase("recon", "فحص بورتات شائعة...", "info")
        self.open_ports = self._scan_ports(self.target.host, [21,22,23,25,53,80,110,143,443,445,465,587,993,995,1433,1521,2049,3000,3306,3389,5432,5672,5900,6379,8000,8080,8443,8888,9200,11211,27017])
        if self.open_ports:
            self.log_phase("recon", f"بورتات مفتوحة: {self.open_ports}", "ok")

        # WAF detect
        self.waf_detected = self._detect_waf(r)
        if self.waf_detected:
            self.log_phase("recon", f"WAF/CDN محتمل: {', '.join(self.waf_detected)}", "warn")

        # Extract params from URL
        self._collect_params_from_url(url)
        for l in self.discovered_urls:
            self._collect_params_from_url(l)

        # Common security headers quick view
        self._log_header_posture(r)

        self.phase_stats['recon'] = {
            'duration_s': round(time.time()-t0,2),
            'ip': self.target.ip,
            'status': self.target.status,
            'tech_count': len(self.tech),
            'links_found': len(self.discovered_urls),
            'forms_found': len(self.forms),
            'open_ports': self.open_ports,
        }
        self.log_phase("recon", f"انتهى الاستطلاع في {self.phase_stats['recon']['duration_s']}s", "ok")

    def _scan_ports(self, host: str, ports: List[int]) -> List[int]:
        openp = []
        def check(port):
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(1.5)
                r = s.connect_ex((host, port))
                s.close()
                return port if r == 0 else None
            except Exception:
                return None
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(50, len(ports))) as ex:
            for res in ex.map(check, ports):
                if res:
                    openp.append(res)
        return sorted(openp)

    def _fingerprint_tech(self, resp: Dict[str, Any], body: str) -> List[str]:
        tech = []
        headers = {k.lower(): v for k,v in resp.get('headers',{}).items()}
        server = headers.get('server','')
        powered = headers.get('x-powered-by','')
        cookies = ' '.join([v for k,v in resp.get('headers',{}).items() if k.lower()=='set-cookie'])
        body_l = body.lower()

        def add(x):
            if x and x not in tech:
                tech.append(x)

        if server: add(f"Server:{server}")
        if powered: add(f"X-Powered-By:{powered}")
        if 'php' in powered.lower() or 'phpsessid' in cookies.lower() or '.php' in body_l: add('PHP')
        if 'asp.net' in powered.lower() or 'asp.net' in cookies.lower() or 'x-aspnet-version' in headers: add('ASP.NET')
        if 'laravel' in cookies.lower() or 'laravel' in body_l: add('Laravel')
        if 'django' in body_l or 'csrftoken' in cookies.lower(): add('Django')
        if 'wp-content' in body_l or 'wordpress' in body_l: add('WordPress')
        if 'drupal' in body_l: add('Drupal')
        if 'joomla' in body_l: add('Joomla')
        if 'react' in body_l or '_next' in body_l or '__next_data__' in body_l: add('React/Next.js')
        if 'vue' in body_l or 'nuxt' in body_l: add('Vue/Nuxt')
        if 'angular' in body_l or 'ng-version' in body_l: add('Angular')
        if 'jquery' in body_l: add('jQuery')
        if 'bootstrap' in body_l: add('Bootstrap')
        if 'cloudflare' in server.lower() or 'cf-ray' in headers: add('Cloudflare')
        if 'nginx' in server.lower(): add('Nginx')
        if 'apache' in server.lower(): add('Apache')
        if 'iis' in server.lower(): add('IIS')
        if 'openresty' in server.lower(): add('OpenResty')
        if 'litespeed' in server.lower(): add('LiteSpeed')
        if 'express' in powered.lower(): add('Express')
        if 'x-amz' in str(headers) or 'amzn' in str(headers): add('AWS')
        if 'x-vercel' in headers: add('Vercel')
        if 'netlify' in headers.get('x-nf-request-id','').lower() or 'netlify' in server.lower(): add('Netlify')
        if 'shopify' in body_l or 'x-shopid' in headers: add('Shopify')
        if 'graphql' in body_l or '/graphql' in body_l: add('GraphQL-hint')
        # meta generator
        m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', body, re.I)
        if m: add(f"Generator:{m.group(1)[:60]}")
        return tech

    def _detect_waf(self, resp: Dict[str, Any]) -> List[str]:
        headers = {k.lower(): v.lower() for k,v in resp.get('headers',{}).items()}
        server = headers.get('server','')
        cookies = ' '.join([v for k,v in resp.get('headers',{}).items() if k.lower()=='set-cookie']).lower()
        wafs = []
        sigs = {
            'Cloudflare': ['cf-ray','cloudflare','__cfduid','cf-cache-status'],
            'Akamai': ['akamai','x-akamai','akamaighost'],
            'AWS WAF/ALB': ['awselb','x-amzn','x-amz-cf'],
            'Imperva/Incapsula': ['incap_ses','visid_incap','x-iinfo'],
            'Sucuri': ['x-sucuri','sucuri'],
            'F5 BIG-IP': ['bigip','x-wa-info','f5'],
            'ModSecurity': ['mod_security','modsecurity'],
            'Barracuda': ['barra_counter_session'],
            'DDoS-Guard': ['__ddg','ddos-guard'],
            'Varnish': ['x-varnish','varnish'],
        }
        blob = ' '.join([server, cookies, ' '.join(headers.keys()), ' '.join(headers.values())])
        for name, tokens in sigs.items():
            if any(t in blob for t in tokens):
                wafs.append(name)
        return wafs

    def _collect_params_from_url(self, url: str):
        try:
            p = urllib.parse.urlparse(url)
            qs = urllib.parse.parse_qs(p.query, keep_blank_values=True)
            for k in qs.keys():
                self.params.add(k)
        except Exception:
            pass

    def _log_header_posture(self, resp: Dict[str, Any]):
        headers = {k.lower() for k in resp.get('headers',{}).keys()}
        important = [
            'content-security-policy', 'strict-transport-security', 'x-frame-options',
            'x-content-type-options', 'referrer-policy', 'permissions-policy',
            'x-xss-protection'
        ]
        missing = [h for h in important if h not in headers]
        present = [h for h in important if h in headers]
        if present:
            self.log_phase("recon", f"Security headers موجودة: {len(present)}/{len(important)}", "info")
        if missing:
            self.log_phase("recon", f"Security headers ناقصة: {len(missing)}", "warn")

    # -------------------- Phase 2: Discovery --------------------
    def phase2_discovery(self) -> None:
        self.banner_phase(2, 5, "الاكتشاف (Discovery)", "زحف الروابط، استخراج الفورم/البارامترات، واكتشاف المسارات الحساسة")
        t0 = time.time()
        base = self.target.final_url or normalize_url(self.input_target)
        origin = get_origin(base)
        self.discovered_urls = [u for u in uniq(self.discovered_urls) if same_origin(u, origin)]
        if base not in self.discovered_urls:
            self.discovered_urls.insert(0, base)

        # Crawl BFS
        self.log_phase("discovery", f"بدء الزحف (حد أقصى {self.crawl_limit} صفحة، عمق {self.depth})...", "info")
        q = deque()
        q.append((base, 0))
        seen = set()
        while q and len(self.visited) < self.crawl_limit:
            url, d = q.popleft()
            url = strip_fragment(url)
            if url in seen:
                continue
            if not same_origin(url, origin):
                continue
            # skip static junk
            if re.search(r'\.(?:png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|mp4|mp3|pdf|zip|gz|tar|css)(?:\?|$)', url, re.I):
                continue
            seen.add(url)
            resp = self.client.get(url)
            if resp['status'] == 0 and resp.get('error'):
                continue
            self.visited.add(url)
            self.pages[url] = resp
            body = resp.get('text', '')
            parsed = extract_links_forms_js(resp.get('final_url') or url, body)
            # collect
            for f in parsed['forms']:
                self.forms.append(f)
                for inp in f.get('inputs', []):
                    name = inp.get('name')
                    if name:
                        self.params.add(name)
            for s in parsed['scripts']:
                if same_origin(s, origin):
                    self.js_files.append(s)
            for cmt in parsed['comments']:
                self.comments.append(cmt)
            for link in parsed['links']:
                link = strip_fragment(link)
                if same_origin(link, origin):
                    self.discovered_urls.append(link)
                    if d < self.depth and link not in seen:
                        q.append((link, d+1))
            # params from URL
            self._collect_params_from_url(url)
            if len(self.visited) % 10 == 0:
                self.log_phase("discovery", f"تمت زيارة {len(self.visited)} صفحة...", "info")

        self.discovered_urls = uniq([u for u in self.discovered_urls if same_origin(u, origin)])
        self.js_files = uniq(self.js_files)[:100]
        self.comments = uniq(self.comments)[:100]
        self.log_phase("discovery", f"صفحات مزحوفة: {len(self.visited)} | روابط مكتشفة: {len(self.discovered_urls)} | فورم: {len(self.forms)} | JS: {len(self.js_files)} | Params: {len(self.params)}", "ok")

        # Discover endpoints from JS files
        self.log_phase("discovery", "تحليل ملفات JS لاستخراج endpoints...", "info")
        js_endpoints = []
        for js in self.js_files[:30]:
            r = self.client.get(js)
            if r['status'] == 200 and r.get('text'):
                eps = self._extract_endpoints_from_js(r['text'], origin)
                js_endpoints.extend(eps)
        self.endpoints = uniq(js_endpoints)[:300]
        if self.endpoints:
            self.log_phase("discovery", f"Endpoints من JS: {len(self.endpoints)}", "ok")
            for e in self.endpoints[:15]:
                self.log_phase("discovery", f"  - {e}", "info")

        # Common sensitive paths
        self.log_phase("discovery", "فحص المسارات الحساسة/الشائعة...", "info")
        wordlist = self._common_paths()
        found_paths = []
        def check_path(path):
            url = origin + path
            r = self.client.get(url, allow_redirects=False)
            return (path, url, r)
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = [ex.submit(check_path, p) for p in wordlist]
            for fut in concurrent.futures.as_completed(futures):
                try:
                    path, url, r = fut.result()
                except Exception:
                    continue
                status = r.get('status', 0)
                if status in (200, 201, 204, 206, 301, 302, 307, 308, 401, 403):
                    length = len(r.get('body', b''))
                    found_paths.append({'path': path, 'url': url, 'status': status, 'length': length})
                    level = "ok" if status == 200 else "warn"
                    self.log_phase("discovery", f"[{status}] {path} ({length}B)", level)
                    # flag interesting ones
                    if status == 200 and self._is_sensitive_path(path):
                        self.add_finding(Finding(
                            id=self.next_id(),
                            title=f"مسار حساس مكشوف: {path}",
                            severity=self._sensitive_severity(path),
                            cvss="5.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                            category="Sensitive Path Exposure",
                            asset=self.target.host,
                            endpoint=url,
                            description=f"تم العثور على مسار حساس يمكن الوصول إليه: {path}",
                            impact="قد يكشف إعدادات، ملفات نسخ احتياطي، أو واجهات إدارية.",
                            evidence=[Evidence(url=url, status=status, detail=f"length={length}", snippet=shorten(r.get('text',''),200))],
                            remediation="امنع الوصول لهذا المسار أو احذفه من بيئة الإنتاج.",
                            retest=f"GET {path} يجب أن يرجع 403/404."
                        ))
                    # add to discovered
                    if status in (200, 301, 302, 307, 308):
                        self.discovered_urls.append(url)

        self.phase_stats['discovery'] = {
            'duration_s': round(time.time()-t0,2),
            'visited': len(self.visited),
            'discovered_urls': len(self.discovered_urls),
            'forms': len(self.forms),
            'js': len(self.js_files),
            'params': list(sorted(self.params))[:200],
            'endpoints_js': len(self.endpoints),
            'sensitive_paths_found': [p for p in found_paths if p['status'] == 200],
        }
        # add params from forms
        for f in self.forms:
            for inp in f.get('inputs',[]):
                if inp.get('name'):
                    self.params.add(inp['name'])
        self.target.forms_count = len(self.forms)
        self.target.links_count = len(self.discovered_urls)
        self.target.params_count = len(self.params)
        self.log_phase("discovery", f"انتهى الاكتشاف في {self.phase_stats['discovery']['duration_s']}s", "ok")

    def _common_paths(self) -> List[str]:
        return [
            "/admin","/admin/","/administrator","/login","/login/","/wp-admin","/wp-login.php",
            "/phpmyadmin/","/phpinfo.php","/info.php","/server-status","/.git/HEAD","/.env",
            "/.env.bak","/.env.old","/config.php","/config.json","/config.yml","/config.yaml",
            "/backup.zip","/backup.tar.gz","/db.sql","/dump.sql","/database.sql",
            "/.DS_Store","/web.config","/WEB-INF/web.xml","/actuator","/actuator/health",
            "/actuator/env","/api","/api/","/api/v1","/api/v2","/graphql","/graphiql",
            "/swagger.json","/swagger-ui.html","/openapi.json","/v3/api-docs",
            "/.svn/entries","/.hg/","/debug","/trace","/metrics","/health","/status",
            "/console","/portal","/dashboard","/test","/dev","/staging","/old",
            "/backup","/backups","/tmp","/temp","/uploads","/upload","/files",
            "/.idea/workspace.xml","/.vscode/settings.json","/composer.json","/package.json",
            "/Dockerfile","/docker-compose.yml","/readme.html","/README.md","/CHANGELOG.md",
            "/xmlrpc.php","/wp-json/","/wp-content/debug.log","/cgi-bin/","/manager/html",
            "/solr/","/jenkins/","/.aws/credentials","/server-info","/elmah.axd",
            "/?phpinfo=1","/adminer.php","/index.php~","/index.bak","/config.bak"
        ]

    def _is_sensitive_path(self, path: str) -> bool:
        sensitive = [
            '.env','.git','backup','dump.sql','db.sql','phpinfo','config.',
            'web.config','actuator','swagger','openapi','graphql','adminer',
            '.aws','credentials','debug.log','wp-config','.svn','.hg','docker-compose',
            'Dockerfile','server-status','server-info','elmah','.DS_Store'
        ]
        p = path.lower()
        return any(s.lower() in p for s in sensitive)

    def _sensitive_severity(self, path: str) -> str:
        p = path.lower()
        if any(x in p for x in ['.env','credentials','.aws','db.sql','dump.sql','backup.sql','.git/config','web.config','id_rsa','private']):
            return "High"
        if any(x in p for x in ['phpinfo','actuator/env','swagger','openapi','config.','debug']):
            return "Medium"
        return "Low"

    def _extract_endpoints_from_js(self, js: str, origin: str) -> List[str]:
        eps = []
        patterns = [
            r'''(?:"|')(\/(?:api|v1|v2|v3|graphql|rest|auth|user|admin|account|upload|login|logout|register|token|oauth|payment|search)[a-zA-Z0-9_/?=&.%\-]{0,200})(?:"|')''',
            r'''(?:fetch|axios\.[a-z]+|XMLHttpRequest|\.get\(|\.post\(|\.put\(|\.delete\()\s*\(\s*(?:"|')([^"']{1,200})(?:"|')''',
            r'''url\s*:\s*(?:"|')([^"']{1,200})(?:"|')''',
        ]
        for pat in patterns:
            for m in re.finditer(pat, js, re.I):
                val = m.group(1).strip()
                if not val or val.startswith(('data:','javascript:','mailto:')):
                    continue
                if val.startswith('http://') or val.startswith('https://'):
                    if same_origin(val, origin):
                        eps.append(val)
                elif val.startswith('/'):
                    eps.append(origin + val)
        return uniq(eps)

    # -------------------- Phase 3: Scanning --------------------
    def phase3_scan(self) -> None:
        self.banner_phase(3, 5, "الفحص (Scanning)", "فحص رؤوس الأمان، الإعدادات الخاطئة، SSL، الكوكيز، وطرق HTTP")
        t0 = time.time()
        base = self.target.final_url or normalize_url(self.input_target)
        origin = get_origin(base)
        main = self.pages.get(base) or self.client.get(base)
        headers = {k.lower(): v for k, v in main.get('headers', {}).items()}

        # Security headers
        self._scan_security_headers(origin, headers)
        # Cookie flags
        self._scan_cookies(origin, main)
        # HTTP methods
        self._scan_http_methods(origin)
        # CORS
        self._scan_cors(origin)
        # SSL/TLS
        if self.target.scheme == 'https':
            self._scan_tls(self.target.host, self.target.port)
        else:
            self.add_finding(Finding(
                id=self.next_id(), title="الموقع يعمل بدون HTTPS",
                severity="Medium", cvss="5.9 (AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N)",
                category="Transport Security", asset=self.target.host, endpoint=base,
                description="الهدف يستخدم HTTP بدون تشفير.",
                impact="يمكن اعتراض البيانات/الجلسات عبر MITM.",
                evidence=[Evidence(url=base, status=main.get('status',0), detail="scheme=http")],
                remediation="فرض HTTPS مع HSTS وإعادة توجيه HTTP->HTTPS.",
                retest="تأكد أن http يعيد توجيه إلى https وأن HSTS مفعل."
            ))

        # Clickjacking quick test (header already covered but explicit)
        # Info disclosure headers
        self._scan_info_disclosure(origin, main)
        # Directory listing check on discovered dirs
        self._scan_directory_listing(origin)
        # OPTIONS/TRACE
        self._scan_trace(origin)
        # Mixed content
        self._scan_mixed_content(base, main.get('text',''))
        # CSRF token presence on forms
        self._scan_csrf_forms(origin)
        # Open redirect basic
        self._scan_open_redirect(origin)
        # Reflected params quick reflection check (non-exploitative marker)
        self._scan_reflections(base)

        self.phase_stats['scan'] = {'duration_s': round(time.time()-t0,2), 'findings_so_far': len(self.findings)}
        self.log_phase("scan", f"انتهى الفحص في {self.phase_stats['scan']['duration_s']}s | إجمالي الملاحظات: {len(self.findings)}", "ok")

    def _scan_security_headers(self, origin: str, headers: Dict[str, str]):
        self.log_phase("scan", "فحص Security Headers...", "info")
        checks = [
            ("strict-transport-security", "غياب HSTS", "Medium", "6.5 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N)",
             "الهيدر Strict-Transport-Security غير موجود.", "يسهل هجمات downgrade/MITM.",
             "أضف: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"),
            ("content-security-policy", "غياب Content-Security-Policy", "Medium", "6.1 (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)",
             "الهيدر Content-Security-Policy غير موجود.", "يزيد سطح XSS وحقن المحتوى.",
             "ضع سياسة CSP صارمة مناسبة للتطبيق."),
            ("x-frame-options", "غياب X-Frame-Options", "Medium", "4.3 (AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N)",
             "الهيدر X-Frame-Options غير موجود.", "يسهل Clickjacking.",
             "أضف X-Frame-Options: DENY أو SAMEORIGIN (أو frame-ancestors في CSP)."),
            ("x-content-type-options", "غياب X-Content-Type-Options", "Low", "3.7 (AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N)",
             "الهيدر X-Content-Type-Options غير موجود.", "قد يسمح بـ MIME sniffing.",
             "أضف: X-Content-Type-Options: nosniff"),
            ("referrer-policy", "غياب Referrer-Policy", "Low", "3.1 (AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N)",
             "الهيدر Referrer-Policy غير موجود.", "قد يتسرب مسار/بارامترات في Referer.",
             "أضف: Referrer-Policy: strict-origin-when-cross-origin"),
            ("permissions-policy", "غياب Permissions-Policy", "Low", "3.1 (AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N)",
             "الهيدر Permissions-Policy غير موجود.", "ميزات المتصفح (كاميرا/ميكروفون/موقع) غير مقيّدة صراحة.",
             "أضف Permissions-Policy لتقييد الميزات غير المستخدمة."),
        ]
        for key, title, sev, cvss, desc, impact, fix in checks:
            if key not in headers:
                self.add_finding(Finding(
                    id=self.next_id(), title=title, severity=sev, cvss=cvss,
                    category="Security Headers", asset=self.target.host, endpoint=origin + "/",
                    description=desc, impact=impact,
                    evidence=[Evidence(url=origin+"/", status=self.target.status, detail=f"missing header: {key}")],
                    remediation=fix, retest=f"تحقق من وجود الهيدر {key} في الاستجابة."
                ))
            else:
                val = headers.get(key,'')
                # weak checks
                if key == 'x-frame-options' and val.upper() not in ('DENY','SAMEORIGIN'):
                    self.add_finding(Finding(
                        id=self.next_id(), title="قيمة X-Frame-Options ضعيفة", severity="Low",
                        cvss="3.1 (AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N)", category="Security Headers",
                        asset=self.target.host, endpoint=origin+"/",
                        description=f"القيمة الحالية: {val}", impact="قد لا تمنع clickjacking بشكل كافٍ.",
                        evidence=[Evidence(url=origin+"/", detail=f"X-Frame-Options: {val}")],
                        remediation="استخدم DENY أو SAMEORIGIN.", retest="أعد الفحص وتأكد من القيمة."))
                if key == 'strict-transport-security' and 'max-age' in val.lower():
                    m = re.search(r'max-age=(\d+)', val, re.I)
                    if m and int(m.group(1)) < 15552000:
                        self.add_finding(Finding(
                            id=self.next_id(), title="HSTS max-age قصير", severity="Low",
                            cvss="3.1 (AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N)", category="Security Headers",
                            asset=self.target.host, endpoint=origin+"/",
                            description=f"max-age={m.group(1)} أقل من 15552000.", impact="نافذة حماية HSTS أقصر.",
                            evidence=[Evidence(url=origin+"/", detail=f"HSTS: {val}")],
                            remediation="ارفع max-age إلى 31536000 مع includeSubDomains.",
                            retest="تحقق من الهيدر بعد التعديل."))
        # Server version disclosure
        server = headers.get('server','')
        if server and re.search(r'\d', server):
            self.add_finding(Finding(
                id=self.next_id(), title="كشف إصدار الخادم في Server header", severity="Low",
                cvss="3.7 (AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N)", category="Information Disclosure",
                asset=self.target.host, endpoint=origin+"/",
                description=f"Server header يكشف إصدار/تفاصيل: {server}",
                impact="يساعد المهاجم على استهداف نسخ محددة.",
                evidence=[Evidence(url=origin+"/", detail=f"Server: {server}")],
                remediation="أخفِ رقم الإصدار من هيدر Server.",
                retest="تحقق أن Server لا يحتوي رقم إصدار."))
        xpb = headers.get('x-powered-by','')
        if xpb:
            self.add_finding(Finding(
                id=self.next_id(), title="كشف X-Powered-By", severity="Low",
                cvss="3.7 (AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N)", category="Information Disclosure",
                asset=self.target.host, endpoint=origin+"/",
                description=f"X-Powered-By: {xpb}",
                impact="يكشف تقنية الخلفية.",
                evidence=[Evidence(url=origin+"/", detail=f"X-Powered-By: {xpb}")],
                remediation="احذف هيدر X-Powered-By.",
                retest="تحقق من غياب الهيدر."))

    def _scan_cookies(self, origin: str, resp: Dict[str, Any]):
        self.log_phase("scan", "فحص إعدادات الكوكيز...", "info")
        raw_headers = resp.get('headers', {})
        set_cookies = []
        # urllib folds duplicate headers sometimes; handle both cases
        for k, v in raw_headers.items():
            if k.lower() == 'set-cookie':
                # may be combined; split heuristically on comma followed by token=
                parts = re.split(r',(?=[^ ;]+=)', v)
                set_cookies.extend([p.strip() for p in parts if p.strip()])
        if not set_cookies and self.target.cookies:
            set_cookies = self.target.cookies
        for sc in set_cookies:
            name = sc.split('=',1)[0].strip()
            low = sc.lower()
            issues = []
            if 'secure' not in low and self.target.scheme == 'https':
                issues.append('Secure مفقود')
            if 'httponly' not in low:
                issues.append('HttpOnly مفقود')
            if 'samesite' not in low:
                issues.append('SameSite مفقود')
            elif 'samesite=none' in low and 'secure' not in low:
                issues.append('SameSite=None بدون Secure')
            if issues:
                self.add_finding(Finding(
                    id=self.next_id(), title=f"إعدادات كوكي غير آمنة: {name}",
                    severity="Medium" if ('Secure مفقود' in issues or 'HttpOnly مفقود' in issues) else "Low",
                    cvss="5.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                    category="Cookie Security", asset=self.target.host, endpoint=origin+"/",
                    description=f"الكوكي {name} ينقصه: {', '.join(issues)}",
                    impact="قد يسمح بسرقة الجلسة أو CSRF حسب السياق.",
                    evidence=[Evidence(url=origin+"/", detail=f"Set-Cookie: {shorten(sc,200)} | issues={issues}")],
                    remediation="اضبط Secure; HttpOnly; SameSite=Lax/Strict حسب الحاجة.",
                    retest="راجع Set-Cookie بعد التعديل."
                ))

    def _scan_http_methods(self, origin: str):
        self.log_phase("scan", "فحص طرق HTTP...", "info")
        r = self.client.request(origin + '/', method='OPTIONS')
        allow = ''
        for k,v in r.get('headers',{}).items():
            if k.lower() == 'allow':
                allow = v
        if allow:
            risky = [m.strip() for m in allow.split(',') if m.strip().upper() in ('PUT','DELETE','TRACE','CONNECT')]
            if risky:
                self.add_finding(Finding(
                    id=self.next_id(), title=f"طرق HTTP خطرة مفعلة: {', '.join(risky)}",
                    severity="Medium", cvss="5.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N)",
                    category="HTTP Methods", asset=self.target.host, endpoint=origin+"/",
                    description=f"Allow: {allow}",
                    impact="قد تسمح برفع/حذف ملفات أو تسريب معلومات.",
                    evidence=[Evidence(url=origin+"/", method="OPTIONS", status=r.get('status',0), detail=f"Allow: {allow}")],
                    remediation="عطّل الطرق غير المطلوبة على الخادم.",
                    retest="OPTIONS يجب ألا يعرض PUT/DELETE/TRACE."
                ))
            self.log_phase("scan", f"Allow: {allow}", "info")

    def _scan_cors(self, origin: str):
        self.log_phase("scan", "فحص CORS...", "info")
        evil = "https://evil.example.com"
        r = self.client.get(origin + "/", headers={'Origin': evil})
        headers = {k.lower(): v for k,v in r.get('headers',{}).items()}
        acao = headers.get('access-control-allow-origin','')
        acac = headers.get('access-control-allow-credentials','')
        if acao == '*':
            sev = "Medium" if acac.lower() == 'true' else "Low"
            self.add_finding(Finding(
                id=self.next_id(), title="CORS: Access-Control-Allow-Origin: *",
                severity=sev, cvss="5.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                category="CORS Misconfiguration", asset=self.target.host, endpoint=origin+"/",
                description=f"ACAO=* | ACAC={acac}",
                impact="أي أصل يمكنه قراءة الاستجابة (إذا لم تكن credentials).",
                evidence=[Evidence(url=origin+"/", detail=f"ACAO={acao}, ACAC={acac}", request_headers={'Origin':evil})],
                remediation="قيّد ACAO لأصول موثوقة محددة.",
                retest="أرسل Origin عشوائي وتأكد أنه لا ينعكس."))
        elif acao == evil:
            sev = "High" if acac.lower() == 'true' else "Medium"
            self.add_finding(Finding(
                id=self.next_id(), title="CORS: انعكاس Origin عشوائي",
                severity=sev, cvss="8.1 (AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N)" if sev=="High" else "6.5 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N)",
                category="CORS Misconfiguration", asset=self.target.host, endpoint=origin+"/",
                description=f"الخادم يعكس Origin المهاجم. ACAC={acac}",
                impact="مع credentials يمكن قراءة بيانات مستخدمين عبر موقع مهاجم.",
                evidence=[Evidence(url=origin+"/", detail=f"ACAO={acao}, ACAC={acac}", request_headers={'Origin':evil})],
                remediation="استخدم whitelist صارمة للأصول ولا تعكس Origin بشكل أعمى.",
                retest="أرسل Origin غير موثوق وتأكد من عدم انعكاسه."))
        # null origin
        r2 = self.client.get(origin + "/", headers={'Origin': 'null'})
        h2 = {k.lower(): v for k,v in r2.get('headers',{}).items()}
        if h2.get('access-control-allow-origin','') == 'null':
            self.add_finding(Finding(
                id=self.next_id(), title="CORS: يقبل Origin: null",
                severity="High", cvss="7.4 (AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N)",
                category="CORS Misconfiguration", asset=self.target.host, endpoint=origin+"/",
                description="الخادم يقبل Origin: null (قابل للاستغلال عبر sandboxed iframe).",
                impact="يمكن لمهاجم استغلاله عبر iframe sandbox.",
                evidence=[Evidence(url=origin+"/", detail=f"ACAO=null, ACAC={h2.get('access-control-allow-credentials','')}", request_headers={'Origin':'null'})],
                remediation="لا تسمح بـ Origin null.",
                retest="أرسل Origin: null وتأكد من الرفض."))

    def _scan_tls(self, host: str, port: int):
        self.log_phase("scan", "فحص TLS/SSL...", "info")
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    ver = ssock.version()
                    cipher = ssock.cipher()
                    subject = dict(x[0] for x in cert.get('subject', []))
                    issuer = dict(x[0] for x in cert.get('issuer', []))
                    not_after = cert.get('notAfter', '')
                    not_before = cert.get('notBefore', '')
                    self.log_phase("scan", f"TLS: {ver} | Cipher: {cipher[0] if cipher else ''}", "ok")
                    self.log_phase("scan", f"Cert CN: {subject.get('commonName','')} | Issuer: {issuer.get('organizationName', issuer.get('commonName',''))}", "info")
                    # expiry
                    try:
                        exp = dt.datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                        days = (exp - dt.datetime.utcnow()).days
                        if days < 0:
                            self.add_finding(Finding(
                                id=self.next_id(), title="شهادة TLS منتهية",
                                severity="High", cvss="7.4 (AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N)",
                                category="TLS", asset=host, endpoint=f"{host}:{port}",
                                description=f"الشهادة انتهت منذ {abs(days)} يوم ({not_after}).",
                                impact="تعطيل الثقة وتمكين MITM.",
                                evidence=[Evidence(url=f"https://{host}:{port}", detail=f"notAfter={not_after}")],
                                remediation="جدد شهادة TLS.", retest="تحقق من تاريخ الانتهاء."))
                        elif days < 15:
                            self.add_finding(Finding(
                                id=self.next_id(), title="شهادة TLS قريبة من الانتهاء",
                                severity="Medium", cvss="5.3 (AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H)",
                                category="TLS", asset=host, endpoint=f"{host}:{port}",
                                description=f"الشهادة تنتهي خلال {days} يوم ({not_after}).",
                                impact="انقطاع محتمل للخدمة.",
                                evidence=[Evidence(url=f"https://{host}:{port}", detail=f"notAfter={not_after}, days_left={days}")],
                                remediation="جدد الشهادة قبل الانتهاء.", retest="تحقق من التاريخ الجديد."))
                    except Exception:
                        pass
                    if ver and ver in ('TLSv1', 'TLSv1.1', 'SSLv2', 'SSLv3'):
                        self.add_finding(Finding(
                            id=self.next_id(), title=f"بروتوكول TLS قديم مدعوم: {ver}",
                            severity="Medium", cvss="5.9 (AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N)",
                            category="TLS", asset=host, endpoint=f"{host}:{port}",
                            description=f"الاتصال تفاوض على {ver}.",
                            impact="بروتوكولات قديمة ضعيفة.",
                            evidence=[Evidence(url=f"https://{host}:{port}", detail=f"version={ver}")],
                            remediation="عطّل TLSv1.0/1.1 واعتمد TLSv1.2+.", retest="افحص البروتوكولات المدعومة."))
        except Exception as e:
            self.log_phase("scan", f"فشل فحص TLS: {e}", "warn")

    def _scan_info_disclosure(self, origin: str, resp: Dict[str, Any]):
        self.log_phase("scan", "فحص تسريب المعلومات...", "info")
        body = resp.get('text','')
        # HTML comments with interesting keywords
        interesting = []
        for cmt in self.comments:
            if re.search(r'(?i)(password|secret|api[_-]?key|token|admin|todo|fixme|bug|hack|sql|credential|private)', cmt):
                interesting.append(cmt)
        if interesting:
            self.add_finding(Finding(
                id=self.next_id(), title="تعليقات HTML تحتوي معلومات حساسة محتملة",
                severity="Low", cvss="3.7 (AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                category="Information Disclosure", asset=self.target.host, endpoint=origin+"/",
                description=f"تم العثور على {len(interesting)} تعليق يحتوي كلمات حساسة.",
                impact="قد يكشف منطق داخلي أو أسرار.",
                evidence=[Evidence(url=origin+"/", detail="HTML comments", snippet=shorten(' | '.join(interesting[:5]),500))],
                remediation="احذف التعليقات الحساسة من كود الإنتاج.",
                retest="راجع مصدر الصفحة."))
        # error patterns
        error_patterns = [
            (r'(?:Fatal error|Uncaught exception|Traceback \(most recent call last\)|SQL syntax.*MySQL|Warning: mysql_|pg_query\(|ORA-\d{5}|Microsoft OLE DB|ODBC SQL Server Driver)', "رسائل خطأ/Stack trace مكشوفة", "Medium"),
            (r'(?:AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----|ghp_[A-Za-z0-9]{36}|xox[baprs]-)', "أسرار/مفاتيح محتملة في الصفحة", "High"),
        ]
        for pat, title, sev in error_patterns:
            m = re.search(pat, body, re.I)
            if m:
                self.add_finding(Finding(
                    id=self.next_id(), title=title, severity=sev,
                    cvss="8.6 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)" if sev=="High" else "5.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                    category="Information Disclosure", asset=self.target.host, endpoint=origin+"/",
                    description="تم العثور على نمط حساس في محتوى الصفحة.",
                    impact="تسريب معلومات حساسة أو أسرار.",
                    evidence=[Evidence(url=origin+"/", detail="pattern match", snippet=shorten(m.group(0),200))],
                    remediation="أزل الأسرار من الواجهة وعطّل رسائل الخطأ التفصيلية في الإنتاج.",
                    retest="ابحث عن النمط نفسه بعد الإصلاح."))

    def _scan_directory_listing(self, origin: str):
        self.log_phase("scan", "فحص Directory Listing...", "info")
        candidates = [origin + "/"] + [u.rstrip('/') + '/' for u in self.discovered_urls[:40] if u.endswith(('/', '')) or '.' not in u.split('/')[-1]]
        seen = set()
        for url in candidates:
            if url in seen:
                continue
            seen.add(url)
            r = self.client.get(url)
            body = (r.get('text') or '')
            if re.search(r'<title>Index of /', body, re.I) or 'Directory listing for' in body:
                self.add_finding(Finding(
                    id=self.next_id(), title="Directory Listing مفعّل",
                    severity="Medium", cvss="5.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                    category="Misconfiguration", asset=self.target.host, endpoint=url,
                    description="الخادم يعرض محتويات المجلد.",
                    impact="كشف ملفات قد تكون حساسة.",
                    evidence=[Evidence(url=url, status=r.get('status',0), snippet=shorten(body,200))],
                    remediation="عطّل autoindex في الخادم.",
                    retest="افتح الرابط وتأكد من 403/404."))
                break

    def _scan_trace(self, origin: str):
        r = self.client.request(origin + '/', method='TRACE')
        if r.get('status') == 200 and 'TRACE' in (r.get('text','')[:200].upper() + ' TRACE'):
            self.add_finding(Finding(
                id=self.next_id(), title="طريقة TRACE مفعّلة (Cross-Site Tracing)",
                severity="Low", cvss="3.7 (AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N)",
                category="HTTP Methods", asset=self.target.host, endpoint=origin+"/",
                description="TRACE يرجع الطلب نفسه.",
                impact="قد يساعد في سرقة كوكيز في سياقات قديمة.",
                evidence=[Evidence(url=origin+"/", method="TRACE", status=200, snippet=shorten(r.get('text',''),200))],
                remediation="عطّل TRACE.", retest="TRACE يجب أن يرجع 405."))

    def _scan_mixed_content(self, base: str, body: str):
        if self.target.scheme != 'https':
            return
        mixed = re.findall(r'''(?:src|href|action)\s*=\s*["'](http://[^"']+)["']''', body, re.I)
        if mixed:
            self.add_finding(Finding(
                id=self.next_id(), title="Mixed Content (موارد HTTP داخل صفحة HTTPS)",
                severity="Low", cvss="3.1 (AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N)",
                category="Transport Security", asset=self.target.host, endpoint=base,
                description=f"تم العثور على {len(uniq(mixed))} مورد HTTP.",
                impact="ضعف التشفير وقد يُحجب في المتصفح.",
                evidence=[Evidence(url=base, detail="mixed resources", snippet=shorten(' | '.join(uniq(mixed)[:5]),400))],
                remediation="حمّل كل الموارد عبر HTTPS.", retest="ابحث عن http:// في src/href."))

    def _scan_csrf_forms(self, origin: str):
        self.log_phase("scan", "فحص حماية CSRF في الفورم...", "info")
        token_re = re.compile(r'(?i)(csrf|token|_token|authenticity|nonce)')
        for f in self.forms[:60]:
            if f.get('method') != 'POST':
                continue
            names = [i.get('name','') for i in f.get('inputs',[])]
            if not any(token_re.search(n or '') for n in names):
                # also check sameSite cookies indirectly
                self.add_finding(Finding(
                    id=self.next_id(), title="فورم POST بدون حقل CSRF token",
                    severity="Medium", cvss="4.3 (AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N)",
                    category="CSRF", asset=self.target.host, endpoint=f.get('action', origin),
                    description=f"الفورم لا يحتوي حقل token واضح. الحقول: {names[:8]}",
                    impact="احتمال CSRF إذا لم توجد حماية SameSite/Origin.",
                    evidence=[Evidence(url=f.get('action', origin), method="POST", detail=f"inputs={names[:10]}")],
                    remediation="أضف CSRF token + تحقق من Origin/Referer + SameSite.",
                    retest="أرسل طلب بدون token وتأكد من الرفض."))

    def _scan_open_redirect(self, origin: str):
        self.log_phase("scan", "فحص Open Redirect...", "info")
        param_candidates = [p for p in self.params if re.search(r'(?i)(redirect|url|next|return|goto|dest|target|continue|callback|to|link)', p)]
        if not param_candidates:
            param_candidates = ['redirect', 'url', 'next']
        evil = "https://evil.example.com/"
        tested = 0
        for u in (self.discovered_urls[:25] or [origin + '/']):
            if tested >= 15:
                break
            for p in param_candidates[:3]:
                tested += 1
                sep = '&' if '?' in u else '?'
                test_url = f"{u}{sep}{urllib.parse.quote(p)}={urllib.parse.quote(evil, safe='')}"
                r = self.client.get(test_url, allow_redirects=False)
                loc = ''
                for k,v in r.get('headers',{}).items():
                    if k.lower() == 'location':
                        loc = v
                if evil.rstrip('/') in (loc or '') or (loc or '').startswith('https://evil.example.com'):
                    self.add_finding(Finding(
                        id=self.next_id(), title=f"Open Redirect عبر param: {p}",
                        severity="Medium", cvss="6.1 (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)",
                        category="Open Redirect", asset=self.target.host, endpoint=test_url,
                        description=f"الخادم يعيد التوجيه إلى نطاق خارجي عبر {p}.",
                        impact="يُستخدم في التصيّد وتضليل المستخدمين.",
                        evidence=[Evidence(url=test_url, status=r.get('status',0), detail=f"Location: {loc}")],
                        remediation="اسمح فقط بمسارات نسبية أو whitelist للنطاقات.",
                        retest="جرّب نفس البارامتر بنطاق خارجي وتأكد من عدم التوجيه."))

    def _scan_reflections(self, base: str):
        self.log_phase("scan", "فحص انعكاس البارامترات (مؤشر XSS)...", "info")
        marker = "vsp" + str(int(time.time()))[-6:] + "zq"
        targets = []
        for u in self.discovered_urls[:30]:
            q = urllib.parse.urlparse(u)
            if q.query:
                targets.append(u)
        count = 0
        for u in targets:
            if count >= 20:
                break
            q = urllib.parse.urlparse(u)
            params = urllib.parse.parse_qs(q.query, keep_blank_values=True)
            for name in list(params.keys())[:2]:
                count += 1
                new_params = dict(params)
                new_params[name] = [marker]
                new_q = urllib.parse.urlencode(new_params, doseq=True)
                test_url = urllib.parse.urlunparse((q.scheme, q.netloc, q.path, q.params, new_q, ''))
                r = self.client.get(test_url)
                body = r.get('text','')
                ctype = ''
                for k,v in r.get('headers',{}).items():
                    if k.lower()=='content-type': ctype=v
                if marker in body and 'html' in ctype.lower():
                    # check unencoded reflection
                    if marker in body and re.search(re.escape(marker)+r'[^<]{0,20}[<"\']', body):
                        self.add_finding(Finding(
                            id=self.next_id(), title=f"انعكاس بارامتر محتمل XSS: {name}",
                            severity="Medium", cvss="6.1 (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)",
                            category="Reflected Input (XSS candidate)", asset=self.target.host, endpoint=test_url,
                            description=f"القيمة {marker} انعكست في صفحة HTML للبارامتر {name}.",
                            impact="قد تتحول إلى XSS إذا لم تُرمّز بشكل صحيح.",
                            evidence=[Evidence(url=test_url, status=r.get('status',0), payload=marker, snippet=self._snippet_around(body, marker))],
                            remediation="رمّز المخرجات حسب السياق وأضف CSP.",
                            retest="أرسل <b>vsp</b> وتأكد أنه مُرمّز/غير منعكس كـ HTML."))

    def _snippet_around(self, body: str, needle: str, radius: int = 80) -> str:
        i = body.find(needle)
        if i < 0:
            return ''
        return shorten(body[max(0,i-radius):i+len(needle)+radius], 300)

    def _scan_param_sqli(self):
        self.log_phase("scan", "فحص مؤشرات SQL Injection (error-based)...", "info")
        error_sigs = [
            r"you have an error in your sql syntax",
            r"warning:\s*mysql",
            r"unclosed quotation mark after the character string",
            r"quoted string not properly terminated",
            r"pg_query\(\)",
            r"postgresql.*error",
            r"ora-\d{5}",
            r"microsoft ole db provider for sql server",
            r"odbc sql server driver",
            r"sqlite3\.operationalerror",
            r"sqlstate\[",
            r"jdbc.*sqlexception",
            r"mysql_fetch",
            r"syntax error at or near",
        ]
        payloads = ["'", "\"", "'\"", "')", "';", "1'"]
        candidates = []
        for u in self.discovered_urls[:40]:
            q = urllib.parse.urlparse(u)
            if q.query:
                candidates.append(u)
        tested = 0
        for u in candidates:
            if tested >= 25:
                break
            q = urllib.parse.urlparse(u)
            params = urllib.parse.parse_qs(q.query, keep_blank_values=True)
            if not params:
                continue
            name = list(params.keys())[0]
            orig = params[name][0] if params[name] else '1'
            for pl in payloads[:3]:
                tested += 1
                new_params = dict(params)
                new_params[name] = [orig + pl]
                test_url = urllib.parse.urlunparse((q.scheme, q.netloc, q.path, q.params, urllib.parse.urlencode(new_params, doseq=True), ''))
                r = self.client.get(test_url)
                body = (r.get('text') or '').lower()
                for sig in error_sigs:
                    if re.search(sig, body):
                        self.add_finding(Finding(
                            id=self.next_id(), title=f"SQL Injection محتمل (error-based): {name}",
                            severity="High", cvss="8.6 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L)",
                            category="Injection (SQLi)", asset=self.target.host, endpoint=test_url,
                            description=f"أدى payload إلى رسالة خطأ SQL للبارامتر {name}.",
                            impact="قراءة/تعديل قاعدة البيانات، تجاوز مصادقة.",
                            evidence=[Evidence(url=test_url, status=r.get('status',0), payload=orig+pl, snippet=self._snippet_around((r.get('text') or ''), re.search(sig, body).group(0) if re.search(sig, body) else '', 100))],
                            remediation="استخدم prepared statements/parameterized queries، وامنع ظهور أخطاء SQL.",
                            retest="أرسل ' وتأكد من عدم ظهور خطأ SQL."))
                        break

    # -------------------- Phase 4: Vulnerability Detection --------------------
    def phase4_vuln(self) -> None:
        self.banner_phase(4, 5, "كشف الثغرات (Vulnerability Detection)", "اختبار مؤشرات الحقن، XSS، LFI، Path Traversal، وأكثر")
        t0 = time.time()
        self._scan_param_sqli()
        self._scan_lfi()
        self._scan_xss_marker()
        self._scan_ssti()
        self._scan_command_injection_time()
        self._scan_host_header()
        self.phase_stats['vuln'] = {'duration_s': round(time.time()-t0,2), 'findings_so_far': len(self.findings)}
        self.log_phase("vuln", f"انتهى كشف الثغرات في {self.phase_stats['vuln']['duration_s']}s | إجمالي الملاحظات: {len(self.findings)}", "ok")

    def _param_urls(self, limit: int = 40) -> List[str]:
        out = []
        for u in self.discovered_urls:
            q = urllib.parse.urlparse(u)
            if q.query:
                out.append(u)
        return out[:limit]

    def _mutate_param(self, url: str, value: str, param_name: Optional[str] = None) -> Tuple[str, str]:
        q = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(q.query, keep_blank_values=True)
        if not params:
            return url, ''
        name = param_name or list(params.keys())[0]
        new_params = dict(params)
        new_params[name] = [value]
        new_q = urllib.parse.urlencode(new_params, doseq=True)
        return urllib.parse.urlunparse((q.scheme, q.netloc, q.path, q.params, new_q, '')), name

    def _scan_lfi(self):
        self.log_phase("scan", "فحص Path Traversal / LFI...", "info")
        payloads = [
            "../../../../etc/passwd",
            "....//....//....//etc/passwd",
            "..%2f..%2f..%2f..%2fetc/passwd",
            "/etc/passwd",
            "php://filter/convert.base64-encode/resource=index.php",
        ]
        marker_re = re.compile(r'root:[x*]?:0:0:')
        tested = 0
        for u in self._param_urls(30):
            if tested >= 20:
                break
            for pl in payloads[:3]:
                tested += 1
                test_url, name = self._mutate_param(u, pl)
                r = self.client.get(test_url)
                body = r.get('text','')
                if marker_re.search(body):
                    self.add_finding(Finding(
                        id=self.next_id(), title=f"Path Traversal / LFI محتمل: {name}",
                        severity="High", cvss="7.5 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)",
                        category="Injection (LFI/Traversal)", asset=self.target.host, endpoint=test_url,
                        description="تم قراءة /etc/passwd عبر البارامتر.",
                        impact="قراءة ملفات الخادم وأسرارها.",
                        evidence=[Evidence(url=test_url, status=r.get('status',0), payload=pl, snippet=shorten(body[max(0,body.find('root:')-20):body.find('root:')+120],200))],
                        remediation="طبّع المسارات، استخدم whitelist، وامنع ../ ومخططات php://.",
                        retest="أرسل نفس payload وتأكد من عدم ظهور محتوى /etc/passwd."))
                    break

    def _scan_xss_marker(self):
        self.log_phase("scan", "فحص XSS (انعكاس HTML غير مرمّز)...", "info")
        marker = "vx" + str(int(time.time()))[-6:]
        payload = f'<b id="{marker}">VX</b>'
        tested = 0
        for u in self._param_urls(30):
            if tested >= 20:
                break
            tested += 1
            test_url, name = self._mutate_param(u, payload)
            r = self.client.get(test_url)
            body = r.get('text','')
            ctype = ''
            for k,v in r.get('headers',{}).items():
                if k.lower()=='content-type': ctype=v
            if 'html' not in ctype.lower():
                continue
            if payload in body:
                self.add_finding(Finding(
                    id=self.next_id(), title=f"Reflected XSS مؤكد: {name}",
                    severity="High", cvss="6.1 (AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)",
                    category="Injection (XSS)", asset=self.target.host, endpoint=test_url,
                    description="الـ payload انعكس كما هو داخل HTML بدون ترميز.",
                    impact="تنفيذ JS في متصفح الضحية، سرقة جلسات.",
                    evidence=[Evidence(url=test_url, status=r.get('status',0), payload=payload, snippet=self._snippet_around(body, payload))],
                    remediation="رمّز المخرجات حسب السياق + CSP.",
                    retest="أعد إرسال الـ payload وتأكد من الترميز."))

    def _scan_ssti(self):
        self.log_phase("scan", "فحص SSTI...", "info")
        probes = [("{{7*7}}", "49"), ("${7*7}", "49"), ("<%= 7*7 %>", "49"), ("#{7*7}", "49"), ("{{7*'7'}}", "7777777")]
        tested = 0
        for u in self._param_urls(25):
            if tested >= 15:
                break
            for pl, expect in probes:
                tested += 1
                test_url, name = self._mutate_param(u, pl)
                r = self.client.get(test_url)
                body = r.get('text','')
                if expect in body and pl not in body:
                    self.add_finding(Finding(
                        id=self.next_id(), title=f"SSTI محتمل: {name}",
                        severity="High", cvss="8.6 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:L)",
                        category="Injection (SSTI)", asset=self.target.host, endpoint=test_url,
                        description=f"تعبير {pl} تم تقييمه إلى {expect}.",
                        impact="قد يؤدي إلى RCE حسب محرك القوالب.",
                        evidence=[Evidence(url=test_url, status=r.get('status',0), payload=pl, snippet=self._snippet_around(body, expect))],
                        remediation="لا تضع مدخلات المستخدم في القوالب، استخدم سياق escaping.",
                        retest="أرسل {{7*7}} وتأكد أنه يظهر حرفياً."))

    def _scan_command_injection_time(self):
        self.log_phase("scan", "فحص Command Injection (time-based خفيف)...", "info")
        baseline_delay = 0
        tested = 0
        for u in self._param_urls(15):
            if tested >= 8:
                break
            # baseline
            t0 = time.time()
            r0 = self.client.get(u)
            base = time.time() - t0
            if r0.get('status') == 0:
                continue
            for pl in [";sleep 3", "|sleep 3", "`sleep 3`", "$(sleep 3)"]:
                tested += 1
                test_url, name = self._mutate_param(u, pl)
                t1 = time.time()
                r = self.client.get(test_url, timeout=15)
                elapsed = time.time() - t1
                if elapsed - base >= 2.5:
                    self.add_finding(Finding(
                        id=self.next_id(), title=f"Command Injection محتمل (time-based): {name}",
                        severity="Critical", cvss="9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
                        category="Injection (Command)", asset=self.target.host, endpoint=test_url,
                        description=f"تأخير {elapsed:.1f}s مقابل baseline {base:.1f}s مع payload {pl}.",
                        impact="تنفيذ أوامر على الخادم.",
                        evidence=[Evidence(url=test_url, status=r.get('status',0), payload=pl, detail=f"elapsed={elapsed:.2f}s base={base:.2f}s")],
                        remediation="تجنّب shell، استخدم exec مع قائمة args، وطابق مدخلات صارم.",
                        retest="أعد الاختبار مع payload تأخير وتأكد من غياب الفرق الزمني."))
                    break
            if self.findings and any(f.category == "Injection (Command)" for f in self.findings):
                break

    def _scan_host_header(self):
        origin = get_origin(self.target.final_url or normalize_url(self.input_target))
        evil = "evil-host.example.com"
        r = self.client.get(origin + "/", headers={'Host': evil})
        body = r.get('text','') or ''
        loc = ''
        for k,v in r.get('headers',{}).items():
            if k.lower() == 'location':
                loc = v
        if evil in loc or evil in body:
            self.add_finding(Finding(
                id=self.next_id(), title="Host Header Injection",
                severity="Medium", cvss="5.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N)",
                category="Misconfiguration", asset=self.target.host, endpoint=origin+"/",
                description="الخادم يعكس قيمة Host المهاجم.",
                impact="قد يُستخدم في poisoning/cache/إعادة تعيين كلمة المرور.",
                evidence=[Evidence(url=origin+"/", detail=f"Location={loc}", request_headers={'Host': evil}, snippet=shorten(body,150))],
                remediation="تحقق من Host ضد whitelist، ولا تعكس Host.",
                retest="أرسل Host عشوائي وتأكد من عدم انعكاسه."))

    # -------------------- Phase 5: Reporting --------------------
    def phase5_report(self) -> Dict[str, Any]:
        self.banner_phase(5, 5, "التقرير (Reporting)", "تجميع النتائج وترتيبها بالأولوية وحفظ التقرير")
        t0 = time.time()
        safe_mkdir(self.outdir)
        ts = dt.datetime.now().strftime('%Y%m%d_%H%M%S')
        host = re.sub(r'[^A-Za-z0-9_.-]', '_', self.target.host or 'target')

        # sort findings by severity
        order = {"Critical":0, "High":1, "Medium":2, "Low":3, "Info":4}
        self.findings.sort(key=lambda f: (order.get(f.severity, 9), f.title))

        summary_counts: Dict[str, int] = {}
        for f in self.findings:
            summary_counts[f.severity] = summary_counts.get(f.severity, 0) + 1

        report = {
            'tool': 'VulnScan Pro',
            'version': VERSION,
            'generated_at': now_iso(),
            'target': asdict(self.target),
            'summary': summary_counts,
            'total_findings': len(self.findings),
            'phases': self.phase_stats,
            'coverage': {
                'recon': True, 'discovery': True, 'scanning': True,
                'vuln_detection': True, 'reporting': True
            },
            'findings': [f.to_dict() for f in self.findings],
        }

        json_path = os.path.join(self.outdir, f"vulnscan_{host}_{ts}.json")
        with open(json_path, 'w', encoding='utf-8') as fp:
            json.dump(report, fp, ensure_ascii=False, indent=2)

        txt_path = os.path.join(self.outdir, f"vulnscan_{host}_{ts}.txt")
        with open(txt_path, 'w', encoding='utf-8') as fp:
            fp.write(self._render_text_report(report))

        md_path = os.path.join(self.outdir, f"vulnscan_{host}_{ts}.md")
        with open(md_path, 'w', encoding='utf-8') as fp:
            fp.write(self._render_markdown_report(report))

        self.report_paths = {'json': json_path, 'txt': txt_path, 'md': md_path}
        self.phase_stats['report'] = {'duration_s': round(time.time()-t0,2), 'files': self.report_paths}

        self.log_phase("report", f"التقرير محفوظ: {txt_path}", "ok")
        self.log_phase("report", f"JSON: {json_path}", "ok")
        self.log_phase("report", f"Markdown: {md_path}", "ok")
        return report

    def _render_text_report(self, report: Dict[str, Any]) -> str:
        t = self.target
        lines = []
        lines.append("=" * 78)
        lines.append("  VulnScan Pro - تقرير فحص الثغرات")
        lines.append("=" * 78)
        lines.append(f"التاريخ: {report['generated_at']}")
        lines.append(f"الهدف: {t.input_url}")
        lines.append(f"النهائي: {t.final_url}")
        lines.append(f"Host: {t.host} | IP: {t.ip} | Port: {t.port} | Scheme: {t.scheme}")
        lines.append(f"HTTP Status: {t.status} | Server: {t.server} | Powered-By: {t.powered_by}")
        lines.append(f"Title: {t.title}")
        lines.append(f"التقنيات: {', '.join(t.technologies) if t.technologies else '-'}")
        lines.append(f"رابط مكتشفة: {t.links_count} | فورم: {t.forms_count} | بارامترات: {t.params_count}")
        lines.append(f"البورتات المفتوحة: {self.open_ports}")
        lines.append(f"WAF/CDN محتمل: {', '.join(self.waf_detected) if self.waf_detected else '-'}")
        lines.append("")
        lines.append("-" * 78)
        lines.append("ملخص الشدة:")
        for sev in ["Critical","High","Medium","Low","Info"]:
            n = report['summary'].get(sev, 0)
            if n:
                lines.append(f"  {sev:10s}: {n}")
        lines.append(f"  الإجمالي  : {report['total_findings']}")
        lines.append("-" * 78)
        lines.append("")
        for f in self.findings:
            lines.append(f"{f.id}")
            lines.append(f"Title:        {f.title}")
            lines.append(f"Severity:     {f.severity}")
            lines.append(f"CVSS:         {f.cvss}")
            lines.append(f"Domain:       {f.category}")
            lines.append(f"Asset:        {f.asset}")
            lines.append(f"Endpoint:     {f.endpoint}")
            lines.append(f"Confidence:   {f.confidence}")
            lines.append(f"Description:  {f.description}")
            lines.append(f"Impact:       {f.impact}")
            if f.evidence:
                ev = f.evidence[0]
                lines.append(f"Evidence:     [{ev.method} {ev.status}] {ev.url}")
                if ev.payload:
                    lines.append(f"  payload:    {ev.payload}")
                if ev.detail:
                    lines.append(f"  detail:     {ev.detail}")
                if ev.snippet:
                    lines.append(f"  snippet:    {ev.snippet}")
            lines.append(f"Fix:          {f.remediation}")
            lines.append(f"Retest:       {f.retest}")
            lines.append("-" * 78)
            lines.append("")
        # coverage map
        lines.append("خريطة التغطية:")
        for ph, st in self.phase_stats.items():
            if isinstance(st, dict) and 'duration_s' in st:
                lines.append(f"  - {ph}: done ({st['duration_s']}s)")
        lines.append("=" * 78)
        return "\n".join(lines) + "\n"

    def _render_markdown_report(self, report: Dict[str, Any]) -> str:
        t = self.target
        out = []
        out.append(f"# VulnScan Pro Report\n")
        out.append(f"**Target:** `{t.input_url}`  ")
        out.append(f"**Final URL:** `{t.final_url}`  ")
        out.append(f"**Host / IP:** `{t.host}` / `{t.ip}`  ")
        out.append(f"**Generated:** {report['generated_at']}\n")
        out.append("## Summary\n")
        out.append("| Severity | Count |")
        out.append("|---|---|")
        for sev in ["Critical","High","Medium","Low","Info"]:
            out.append(f"| {sev} | {report['summary'].get(sev,0)} |")
        out.append(f"| **Total** | **{report['total_findings']}** |\n")
        out.append("## Findings\n")
        for f in self.findings:
            out.append(f"### {f.id} - {f.title}\n")
            out.append(f"- **Severity:** {f.severity}")
            out.append(f"- **CVSS:** {f.cvss}")
            out.append(f"- **Category:** {f.category}")
            out.append(f"- **Asset:** {f.asset}")
            out.append(f"- **Endpoint:** `{f.endpoint}`\n")
            out.append(f"**Description:** {f.description}\n")
            out.append(f"**Impact:** {f.impact}\n")
            if f.evidence:
                ev = f.evidence[0]
                out.append(f"**Evidence:** `{ev.method} {ev.status} {ev.url}`")
                if ev.payload:
                    out.append(f"```\npayload: {ev.payload}\n```")
                if ev.snippet:
                    out.append(f"```\n{ev.snippet}\n```")
                out.append("")
            out.append(f"**Remediation:** {f.remediation}\n")
            out.append(f"**Retest:** {f.retest}\n")
            out.append("---\n")
        return "\n".join(out)

    # -------------------- Orchestration --------------------
    def run(self) -> Dict[str, Any]:
        safe_mkdir(self.outdir)
        log_path = os.path.join(self.outdir, "requests.log")
        self.client.set_log_file(log_path)
        self.log_phase("run", f"بدء الفحص الشامل: 5 مراحل | threads={self.threads} | timeout={self.timeout}s", "ok")
        try:
            self.phase1_recon()
            self.phase2_discovery()
            self.phase3_scan()
            self.phase4_vuln()
        except KeyboardInterrupt:
            self.log_phase("run", "تم الإيقاف بواسطة المستخدم — سيتم حفظ ما تم جمعه.", "warn")
        except Exception as e:
            self.log_phase("run", f"خطأ أثناء الفحص: {e}", "bad")
            self.errors.append(traceback.format_exc())
        report = self.phase5_report()
        return report

# -------------------- Self-test --------------------
def selftest() -> int:
    """يشغّل سيرفر محلي بواجهات مصابة ويتأكد أن الأداة تكتشفها."""
    import http.server
    import socketserver

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_GET(self):
            p = urllib.parse.urlparse(self.path)
            path = p.path
            q = urllib.parse.parse_qs(p.query)
            if path == '/':
                body = b'<html><head><title>SelfTest</title></head><body><a href="/search?q=test">search</a><a href="/ping?host=127.0.0.1">ping</a><a href="/item?id=1">item</a><a href="/file?f=x">file</a><form method="post" action="/login"><input name="user"><input name="pass"></form></body></html>'
                self.send_response(200)
                self.send_header('Content-Type', 'text/html')
                self.send_header('Server', 'SelfTest/1.0')
                self.send_header('X-Powered-By', 'SelfTestServer')
                self.end_headers()
                self.wfile.write(body)
            elif path == '/search':
                qv = q.get('q', [''])[0]
                # reflects unencoded -> XSS
                body = f'<html><body>results for {qv}</body></html>'.encode()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html')
                self.end_headers()
                self.wfile.write(body)
            elif path == '/item':
                idv = q.get('id', ['1'])[0]
                if "'" in idv:
                    body = b"You have an error in your SQL syntax near ..."
                else:
                    body = b'item ok'
                self.send_response(200)
                self.send_header('Content-Type', 'text/html')
                self.end_headers()
                self.wfile.write(body)
            elif path == '/file':
                fv = q.get('f', ['x'])[0]
                if 'etc/passwd' in fv:
                    body = b'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n'
                else:
                    body = b'not found'
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(body)
            elif path == '/.env':
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.end_headers()
                self.wfile.write(b'APP_KEY=secret\nDB_PASSWORD=hunter2\n')
            else:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b'not found')
        def do_POST(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'ok')
        def do_OPTIONS(self):
            self.send_response(200)
            self.send_header('Allow', 'GET, POST, PUT, DELETE, OPTIONS')
            self.end_headers()

    class ThreadingServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True

    srv = ThreadingServer(('127.0.0.1', 0), Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    url = f"http://127.0.0.1:{port}/"
    print(c(f"[selftest] mock server at {url}", CYAN))
    try:
        sc = VulnScanner(url, threads=5, timeout=5, outdir="/tmp/vulnscan_selftest",
                         crawl_limit=15, depth=1, max_rps=0)
        report = sc.run()
        titles = [f.title for f in sc.findings]
        checks = {
            'xss': any('XSS' in t for t in titles),
            'sqli': any('SQL' in t for t in titles),
            'lfi': any('Traversal' in t or 'LFI' in t for t in titles),
            'missing_hsts': any('HSTS' in t for t in titles),
            'xpowered': any('X-Powered-By' in t for t in titles),
            'env_exposed': any('.env' in (f.endpoint or '') for f in sc.findings),
        }
        print()
        ok = True
        for k, v in checks.items():
            print(c(f"  [{'PASS' if v else 'FAIL'}] {k}", GREEN if v else RED))
            ok = ok and v
        print(c(f"[selftest] total findings: {len(sc.findings)}", CYAN))
        return 0 if ok else 1
    finally:
        srv.shutdown()

# -------------------- CLI --------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='vulnscan',
        description='VulnScan Pro - أداة فحص ثغرات ويب احترافية بـ5 مراحل.',
    )
    p.add_argument('url', nargs='?', help='رابط الموقع المستهدف (مثال: https://example.com)')
    p.add_argument('-o', '--outdir', default='scan_results', help='مجلد حفظ التقارير (افتراضي: scan_results)')
    p.add_argument('-t', '--threads', type=int, default=THREADS, help='عدد الخيوط')
    p.add_argument('--timeout', type=int, default=DEFAULT_TIMEOUT, help='مهلة الطلب بالثواني')
    p.add_argument('--depth', type=int, default=2, help='عمق الزحف')
    p.add_argument('--crawl-limit', type=int, default=CRAWL_LIMIT, help='حد أقصى للصفحات المزحوفة')
    p.add_argument('--rps', type=float, default=30.0, help='حد أقصى للطلبات/ثانية')
    p.add_argument('-k', '--insecure', action='store_true', help='تجاهل تحقق شهادة SSL')
    p.add_argument('--proxy', default=None, help='بروكسي (http://host:port)')
    p.add_argument('--cookie', default='', help='كوكي للجلسة (name=value; ...)')
    p.add_argument('-H', '--header', action='append', default=[], help='هيدر إضافي "Name: value" (قابل للتكرار)')
    p.add_argument('--selftest', action='store_true', help='تشغيل اختبار داخلي على سيرفر وهمي')
    p.add_argument('-v', '--version', action='version', version=f'VulnScan Pro {VERSION}')
    return p

def interactive_prompt() -> str:
    print(c("أدخل رابط الموقع المستهدف (مثال: https://example.com):", BOLD))
    try:
        val = input(c("> ", CYAN)).strip()
    except EOFError:
        val = ""
    return val

def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    banner()
    if args.selftest:
        return selftest()
    url = args.url
    if not url:
        url = interactive_prompt()
    if not url:
        parser.print_help()
        return 2
    try:
        normalize_url(url)
    except ValueError as e:
        print(c(f"[-] رابط غير صالح: {e}", RED))
        return 2
    scanner = VulnScanner(
        url, threads=args.threads, timeout=args.timeout, verify_ssl=not args.insecure,
        proxy=args.proxy, outdir=args.outdir, crawl_limit=args.crawl_limit,
        max_rps=args.rps, cookies=args.cookie, headers=args.header, depth=args.depth,
    )
    try:
        report = scanner.run()
    except KeyboardInterrupt:
        print(c("\n[!] تم الإيقاف.", YELLOW))
        return 130
    # console summary
    print()
    print(c("=" * 60, CYAN))
    print(c("  الملخص النهائي", BOLD))
    print(c("=" * 60, CYAN))
    for sev in ["Critical","High","Medium","Low","Info"]:
        n = report['summary'].get(sev, 0)
        if n:
            col = {"Critical":RED,"High":RED,"Medium":YELLOW,"Low":BLUE,"Info":DIM}[sev]
            print(c(f"  {sev:10s}: {n}", col))
    print(c(f"  الإجمالي  : {report['total_findings']}", BOLD))
    return 0

if __name__ == '__main__':
    sys.exit(main())
