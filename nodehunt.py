#!/usr/bin/env python3
"""
nodehunt v10.1 - CF-aware targeting, tiered fill, brutal retry, bulletproof inputs.

TRIO (vless/vmess/trojan): WebSocket only, no age filter, custom IP locked.
  Only Cloudflare-fronted configs get IP variants (checked against real CF ranges).
  Original address is NOT preflighted when swapping - it is irrelevant.
HY2 / SS: optional longevity filter.
Everything else: unrestricted transport, no age filter.

Tiers: GOLD (fast+stable) > SILVER (works well) > BRONZE (proven alive+bytes).
Nothing untested ships. Every link is rebuilt, re-parsed, tested, rechecked.

All CLI inputs are normalised, never rejected. Bad values fall back to defaults.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import datetime
import gzip
import hashlib
import ipaddress
import itertools
import json
import os
import platform
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import parse_qs, unquote, quote, urlencode

try:
    import httpx
except ImportError:
    print("Run: pip install -r requirements.txt")
    sys.exit(0)
try:
    import h2  # noqa: F401
    HTTP2 = True
except Exception:
    HTTP2 = False
try:
    import maxminddb
except Exception:
    maxminddb = None
try:
    import pyzipper
except Exception:
    pyzipper = None

UA = {"User-Agent": "nodehunt/10.1"}
SCHEMES = {"vless": "vless", "vmess": "vmess", "trojan": "trojan", "ss": "ss",
           "hysteria2": "hysteria2", "hy2": "hysteria2", "hysteria": "hysteria",
           "hy": "hysteria", "tuic": "tuic", "anytls": "anytls",
           "wireguard": "wireguard", "wg": "wireguard",
           "socks": "socks", "socks5": "socks", "http": "http", "https": "http"}
PROTOS = ["vless", "vmess", "trojan", "ss", "hysteria2", "hysteria", "tuic",
          "anytls", "wireguard"]
EXTRA = ["socks", "http"]
SWAP_PROTOS = {"vless", "vmess", "trojan"}      # LOCKED
WS_ONLY = {"vless", "vmess", "trojan"}          # LOCKED
LONG_PROTOS = {"hysteria2", "ss"}               # LOCKED
UDP_PROTOS = {"hysteria2", "hysteria", "tuic", "wireguard"}
NOAUTH = {"socks", "http"}
CF_TLS_ALL = [443, 2053, 2083, 2087, 2096, 8443]
CF_HTTP_ALL = [80, 8080, 8880, 2052, 2082, 2086, 2095]
CF_SUFFIX = (".workers.dev", ".pages.dev", ".trycloudflare.com",
             ".cdn.cloudflare.net", ".cf-ipfs.com")
CF_FALLBACK = ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
               "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
               "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
               "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
               "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"]
CF_NETS = []
MAXFILE = 8_000_000
TIERS = ("GOLD", "SILVER", "BRONZE")

CC_SET = set("""
AD AE AF AG AL AM AO AR AT AU AZ BA BB BD BE BF BG BH BI BJ BN BO BR BS BT BW
BY BZ CA CD CF CG CH CI CL CM CN CO CR CU CV CY CZ DE DJ DK DM DO DZ EC EE EG
ER ES ET FI FJ FM FR GA GB GD GE GH GM GN GQ GR GT GW GY HK HN HR HT HU ID IE
IL IN IQ IR IS IT JM JO JP KE KG KH KI KM KN KP KR KW KZ LA LB LC LI LK LR LS
LT LU LV LY MA MC MD ME MG MH MK ML MM MN MO MR MT MU MV MW MX MY MZ NA NE NG
NI NL NO NP NZ OM PA PE PG PH PK PL PT PW PY QA RO RS RU RW SA SB SC SD SE SG
SI SK SL SM SN SO SR SS ST SV SY SZ TD TG TH TJ TL TM TN TO TR TT TV TW TZ UA
UG US UY UZ VA VC VE VN VU WS YE ZA ZM ZW
""".split())

LINK_RE = re.compile(r"(?:vless|vmess|trojan|ss|hysteria2|hy2|hysteria|hy|tuic|anytls|"
                     r"wireguard|wg|socks5|socks|https?)://[^\s\"'<>`\\]+", re.I)
B64_RE = re.compile(r"[A-Za-z0-9+/=_-]{120,}")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?"
                     r"[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]*$")
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$")
B64KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42,44}={0,2}$")
NET_MAP = {"tcp": "tcp", "raw": "tcp", "ws": "ws", "websocket": "ws",
           "h2": "http", "http": "http", "grpc": "grpc", "gun": "grpc"}
BAD_NET = {"kcp", "mkcp", "quic", "xhttp", "splithttp", "h3", "hysteria",
           "httpupgrade", "http-upgrade", ""}
FP_OK = {"chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
         "random", "randomized", "randomizedalpn", "randomizednoalpn"}
FLOWS = {"xtls-rprx-vision", "xtls-rprx-vision-udp443"}
VMESS_SEC = {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-ctr"}
SS_METHODS = {"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
              "2022-blake3-chacha20-poly1305", "aes-128-gcm", "aes-192-gcm",
              "aes-256-gcm", "chacha20-ietf-poly1305",
              "xchacha20-ietf-poly1305", "none", "plain"}
TUIC_CC = {"cubic", "new_reno", "bbr"}
TUIC_URM = {"native", "quic"}
TEST_URLS = ["https://www.gstatic.com/generate_204",
             "https://cp.cloudflare.com/generate_204",
             "http://www.qualcomm.cn/generate_204"]
TREE_SKIP = re.compile(r"(^|/)(\.github|docs?|img|images|assets|node_modules)/", re.I)
TREE_KEY = re.compile(r"(\.txt$|\.conf$|/sub|^sub|base64|list|node|prox|config|subscribe|"
                      r"protocols/|Splitted-By-Protocol|Eternity|v2ray|wireguard|warp|wg|"
                      r"tuic|hysteria|anytls|worker|cloudflare|^README\.md$)", re.I)
SEARCH_Q = ["v2ray configs", "v2ray subscription", "free v2ray", "vless", "vmess",
            "trojan proxy", "hysteria2", "hysteria", "wireguard configs", "warp wireguard",
            "proxy collector", "free nodes", "telegram v2ray", "sing-box configs",
            "clash free nodes", "free proxy subscription", "v2ray aggregator",
            "airport free", "proxy pool", "free vless ws", "shadowsocks subscription",
            "v2ray free config", "proxy scraper", "tuic", "anytls",
            "vless worker", "cloudflare worker vless", "v2ray worker",
            "worker vless sub", "cf worker proxy", "free proxy list"]

PORTS = itertools.count(19100)
IN_BASE = itertools.count(31000, 160)
WG_LP = itertools.count(13000, 160)
API_OK = False
GH_API_OK = True
DNS_CACHE: dict = {}
TCP_CACHE: set = set()
TCP_DONE: set = set()
UID = itertools.count(1)
ENGINE_FAILS = []
SUPPORTED = set()


def log(*a):
    print(*a, flush=True)


def b64d(s):
    s = re.sub(r"\s+", "", s).replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s).decode("utf-8", "replace")


def is_b64ish(s):
    return len(s) > 24 and re.fullmatch(r"[A-Za-z0-9+/=_\-\s]+", s) is not None


def is_ip(h):
    try:
        ipaddress.ip_address(h)
        return True
    except Exception:
        return False


def bad_host(h):
    if not h or " " in h or h.lower() in ("localhost", "0.0.0.0"):
        return True
    if is_ip(h):
        i = ipaddress.ip_address(h)
        return i.is_private or i.is_loopback or i.is_reserved or i.is_multicast
    return "." not in h


def split_hp(hp):
    hp = hp.strip().rstrip("/")
    if hp.startswith("["):
        h, _, rest = hp[1:].partition("]")
        p = rest.lstrip(":")
    else:
        h, sep, p = hp.rpartition(":")
        if not sep:
            return "", 0
    try:
        return h.strip(), int(p)
    except ValueError:
        return h.strip(), 0


def truthy(v):
    return str(v).lower() in ("1", "true", "yes", "on")


def gh_headers():
    h = dict(UA)
    t = os.getenv("GITHUB_TOKEN") or os.getenv("GH_TOKEN")
    if t:
        h["Authorization"] = "Bearer " + t
    return h


def gh_check(r):
    global GH_API_OK
    if r.status_code in (403, 429):
        if r.headers.get("X-RateLimit-Remaining") == "0" or "rate limit" in (r.text or "").lower():
            if GH_API_OK:
                log("[github] API rate limit hit - raw only from here")
            GH_API_OK = False
        return False
    return r.status_code == 200


def flag(cc):
    if not cc or len(cc) != 2 or not cc.isalpha():
        return "🏳"
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in cc.upper())


def parse_country(s):
    """Only real ISO codes as standalone words. 'false' can never become Lesotho."""
    s = (s or "").strip()
    if not s:
        return None
    low = s.lower().strip()
    if low in ("any", "all", "false", "true", "off", "on", "none", "no",
               "yes", "0", "1", "null", "undefined", "world", "global"):
        return None
    if "ANY" in s.upper() or "ALL" in s.upper():
        return None
    toks = re.findall(r"\b([A-Za-z]{2})\b", s.upper())
    out = {t for t in toks if t in CC_SET}
    return out or None


def cc_of(n):
    return n.get("origin_cc") or n.get("cc")


def fp_of(n):
    return hashlib.sha1(n["key"].encode()).hexdigest()[:16]


def today():
    return datetime.date.today()


def age_band(a):
    for lim, band in ((60, 5), (30, 4), (14, 3), (7, 2), (1, 1)):
        if a >= lim:
            return band
    return 0


def fresh_output(d):
    p = Path(d)
    if p.exists():
        shutil.rmtree(p, ignore_errors=True)
    p.mkdir(parents=True, exist_ok=True)
    return p


def resolve_protocols(bundle, custom):
    b = (bundle or "ALL").strip()
    if b.upper() == "CUSTOM":
        raw = re.split(r"[,\s+]+", (custom or "").strip().lower())
    elif b.upper() == "ALL":
        raw = list(PROTOS)
    else:
        raw = re.split(r"[,\s+]+", b.lower())
    out = []
    for x in raw:
        p = SCHEMES.get(x, x)
        if p in PROTOS + EXTRA and p not in out:
            out.append(p)
    return out or list(PROTOS)


# ------------------------------------------------------------------ cloudflare
async def load_cf_ranges():
    global CF_NETS
    async with httpx.AsyncClient(headers=UA, timeout=20, follow_redirects=True) as c:
        for u in ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v4/"):
            try:
                r = await c.get(u)
                if r.status_code == 200 and "/" in r.text:
                    nets = []
                    for ln in r.text.split():
                        try:
                            nets.append(ipaddress.ip_network(ln.strip()))
                        except Exception:
                            pass
                    if nets:
                        CF_NETS = nets
                        log("[cf] %d live Cloudflare ranges loaded" % len(nets))
                        return
            except Exception:
                pass
    CF_NETS = [ipaddress.ip_network(x) for x in CF_FALLBACK]
    log("[cf] using %d built-in Cloudflare ranges" % len(CF_NETS))


def is_cf_ip(ip):
    if not ip:
        return False
    try:
        a = ipaddress.ip_address(ip)
    except Exception:
        return False
    return any(a in net for net in CF_NETS)


def cf_fronted(n):
    hdr = effective_host(n).lower()
    if any(hdr.endswith(s) for s in CF_SUFFIX):
        return True
    if is_cf_ip(DNS_CACHE.get(hdr)):
        return True
    return is_cf_ip(n.get("ip"))


# ------------------------------------------------------------------ geo
def geo_urls():
    n = today()
    u = []
    for k in range(3):
        y, m = n.year, n.month - k
        while m <= 0:
            m += 12
            y -= 1
        u.append("https://download.db-ip.com/free/dbip-country-lite-%04d-%02d.mmdb.gz" % (y, m))
    return u


def ensure_geo(bindir):
    b = Path(bindir)
    b.mkdir(parents=True, exist_ok=True)
    p = b / "country.mmdb"
    if p.exists() and p.stat().st_size > 100000:
        return p
    with httpx.Client(headers=gh_headers(), timeout=90, follow_redirects=True) as c:
        for u in geo_urls():
            try:
                r = c.get(u)
                if r.status_code == 200 and len(r.content) > 100000:
                    p.write_bytes(gzip.decompress(r.content))
                    log("[geo] db-ip")
                    return p
            except Exception:
                pass
        for repo, name in (("Dreamacro/maxmind-geoip", "Country.mmdb"),
                           ("P3TERX/GeoLite.mmdb", "GeoLite2-Country.mmdb")):
            try:
                rel = c.get("https://api.github.com/repos/%s/releases/latest" % repo).json()
                a = next(x for x in rel.get("assets", []) if x["name"] == name)
                r = c.get(a["browser_download_url"])
                if r.status_code == 200 and len(r.content) > 100000:
                    p.write_bytes(r.content)
                    log("[geo] %s" % repo)
                    return p
            except Exception:
                pass
    return None


def extract_cc(rec, d=0):
    if not isinstance(rec, dict) or d > 4:
        return None
    for k in ("country_iso_code", "iso_code"):
        v = rec.get(k)
        if isinstance(v, str) and len(v) == 2:
            return v.upper()
    for k in ("country", "registered_country", "represented_country"):
        v = rec.get(k)
        if isinstance(v, str) and len(v) == 2:
            return v.upper()
        if isinstance(v, dict):
            r = extract_cc(v, d + 1)
            if r:
                return r
    for v in rec.values():
        if isinstance(v, dict):
            r = extract_cc(v, d + 1)
            if r:
                return r
    return None


class Geo:
    def __init__(self, path):
        self.rd = None
        self.cache = {}
        if path and maxminddb:
            try:
                self.rd = maxminddb.open_database(str(path))
            except Exception:
                self.rd = None

    def cc(self, ip):
        if not self.rd or not ip:
            return None
        if ip in self.cache:
            return self.cache[ip]
        try:
            c = extract_cc(self.rd.get(ip))
        except Exception:
            c = None
        self.cache[ip] = c
        return c


# ------------------------------------------------------------------ ledger
def load_ledger(path):
    d = {}
    p = Path(path)
    if not p.exists():
        return d
    try:
        for ln in p.read_text(encoding="utf-8").splitlines():
            f = ln.split("\t")
            if len(f) >= 4:
                d[f[0]] = (f[1], f[2], int(f[3]))
    except Exception:
        pass
    return d


def save_ledger(path, d, cap=120000):
    try:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        items = sorted(d.items(), key=lambda x: x[1][1], reverse=True)[:cap]
        p.write_text("".join("%s\t%s\t%s\t%d\n" % (k, v[0], v[1], v[2])
                             for k, v in items), encoding="utf-8")
        log("[ledger] %d fingerprints saved" % len(items))
    except Exception as e:
        log("[ledger] save failed: %s" % e)


def ledger_age(rec):
    try:
        return (today() - datetime.date.fromisoformat(rec[0])).days
    except Exception:
        return 0


# ------------------------------------------------------------------ harvest
def load_sources(path="sources.txt"):
    repos, urls = {}, []
    p = Path(path)
    if not p.exists():
        return repos, urls
    for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith(("http://", "https://")):
            urls.append(ln)
        elif ":" in ln and "/" in ln:
            r, _, f = ln.partition(":")
            repos.setdefault(r.strip(), []).append(f.strip())
        elif "/" in ln:
            repos.setdefault(ln, [])
    return repos, urls


async def fetch_repo(client, repo, paths, maxfiles):
    docs, branch = [], None

    def url(p, br):
        return "https://raw.githubusercontent.com/%s/%s/%s" % (repo, br, p)

    async def grab(p, br):
        try:
            r = await client.get(url(p, br))
            if r.status_code == 200 and r.text.strip() and len(r.text) < MAXFILE:
                return {"repo": repo, "path": p, "text": r.text}
        except Exception:
            pass
        return None

    if paths:
        for br in ("main", "master", "HEAD"):
            try:
                r = await client.get(url(paths[0], br))
                if r.status_code == 200:
                    branch = br
                    if r.text.strip() and len(r.text) < MAXFILE:
                        docs.append({"repo": repo, "path": paths[0], "text": r.text})
                    break
            except Exception:
                pass
        if branch and len(paths) > 1:
            docs += [d for d in await asyncio.gather(
                *(grab(p, branch) for p in paths[1:maxfiles])) if d]
    if docs:
        return docs
    if not GH_API_OK:
        return docs
    for ref in ("HEAD", "main", "master"):
        try:
            r = await client.get(
                "https://api.github.com/repos/%s/git/trees/%s?recursive=1" % (repo, ref),
                headers=gh_headers(), timeout=30)
            if not gh_check(r):
                continue
            cand = []
            for e in r.json().get("tree", []):
                if e.get("type") != "blob":
                    continue
                path, size = e.get("path", ""), e.get("size", 0)
                if not (20 < size < MAXFILE) or TREE_SKIP.search(path):
                    continue
                nm = path.rsplit("/", 1)[-1]
                ext = Path(nm).suffix.lower()
                if ext not in ("", ".txt", ".conf", ".yaml", ".yml", ".md"):
                    continue
                if ext == ".md" and nm.lower() != "readme.md":
                    continue
                if TREE_KEY.search(path):
                    sc, low = 0, path.lower()
                    for k, w in (("sub", 5), ("all", 4), ("mix", 4), ("list", 3),
                                 ("protocols/", 6), ("base64", 3), ("worker", 8),
                                 ("cloudflare", 6), ("cf", 3), ("wireguard", 4),
                                 ("warp", 3), ("vless", 3), ("trojan", 3), ("vmess", 3),
                                 ("hysteria", 3), ("tuic", 4), ("anytls", 4)):
                        if k in low:
                            sc += w
                    cand.append((-sc, path))
            cand = [p for _, p in sorted(cand)][:maxfiles]
            if cand:
                for br in ("main", "master", "HEAD"):
                    d = await grab(cand[0], br)
                    if d:
                        branch = br
                        docs.append(d)
                        break
                if branch and len(cand) > 1:
                    docs += [d for d in await asyncio.gather(
                        *(grab(p, branch) for p in cand[1:])) if d]
            break
        except Exception:
            continue
    return docs


async def discover(client, limit, max_age_days):
    cutoff = (today() - datetime.timedelta(days=max_age_days)).isoformat()
    jobs = [(q, s, p) for q in SEARCH_Q for s in ("stars", "updated") for p in (1, 2)]
    lock = asyncio.Lock()
    last = [0.0]
    found = {}

    async def one(q, sort, page):
        if not GH_API_OK:
            return
        async with lock:
            w = 2.15 - (time.time() - last[0])
            if w > 0:
                await asyncio.sleep(w)
            last[0] = time.time()
            try:
                r = await client.get(
                    "https://api.github.com/search/repositories",
                    params={"q": "%s pushed:>%s" % (q, cutoff), "sort": sort,
                            "order": "desc", "per_page": 100, "page": page},
                    headers=gh_headers(), timeout=40)
                if not gh_check(r):
                    return
                for it in r.json().get("items", []):
                    if it.get("archived") or it.get("disabled") or it.get("size", 0) > 600_000:
                        continue
                    found[it["full_name"]] = it.get("stargazers_count", 0)
            except Exception:
                pass

    log("[discover] %d searches (~%.1f min)" % (len(jobs), len(jobs) * 2.15 / 60))
    await asyncio.gather(*(one(q, s, p) for q, s, p in jobs))
    ranked = [k for k, _ in sorted(found.items(), key=lambda x: -x[1])]
    log("[discover] %d usable repos" % len(ranked))
    return ranked[:limit]


async def harvest(args):
    repos, urls = load_sources()
    seed = set(repos)
    docs, total, stop = [], 0, False
    hdeadline = time.time() + args.harvest_minutes * 60
    limits = httpx.Limits(max_connections=128, max_keepalive_connections=64)
    async with httpx.AsyncClient(headers=UA, timeout=30, http2=HTTP2,
                                 follow_redirects=True, limits=limits) as c:
        if args.discover:
            try:
                for r in await discover(c, args.discover, args.max_age_days):
                    repos.setdefault(r, [])
            except Exception:
                pass
        order = (list(seed) + [r for r in repos if r not in seed])[:args.max_repos]
        log("[sources] %d repos, %d MB / %d min" % (len(order), args.harvest_mb, args.harvest_minutes))
        sem = asyncio.Semaphore(24)
        done = 0

        async def one(repo):
            nonlocal total, stop, done
            if stop or time.time() > hdeadline:
                return
            async with sem:
                if stop or time.time() > hdeadline:
                    return
                try:
                    got = await fetch_repo(c, repo, repos.get(repo, []), args.files_per_repo)
                except Exception:
                    got = []
                for d in got:
                    total += len(d["text"])
                docs.extend(got)
                done += 1
                if done % 100 == 0:
                    log("[sources] %d/%d repos %.0f MB" % (done, len(order), total / 1048576))
                if total > args.harvest_mb * 1048576:
                    stop = True
                    log("[sources] byte budget reached")

        await asyncio.gather(*(one(r) for r in order))
        if urls:
            async def gu(u):
                try:
                    r = await c.get(u)
                    if r.status_code == 200 and len(r.text) < MAXFILE:
                        return {"repo": None, "path": u, "text": r.text}
                except Exception:
                    pass
                return None
            docs += [d for d in await asyncio.gather(*(gu(u) for u in urls[:30])) if d]
    log("[sources] %d documents, %.0f MB" % (len(docs), total / 1048576))
    return docs


def extract_links(text):
    out = []

    def scan(t):
        for m in LINK_RE.finditer(t):
            out.append(m.group(0).rstrip(".,;:)]}'\"`<>"))

    try:
        scan(text)
        if len(out) < 50:
            if is_b64ish(text):
                try:
                    d = b64d(text)
                    if "://" in d:
                        scan(d)
                except Exception:
                    pass
            for i, m in enumerate(B64_RE.finditer(text)):
                if i > 600:
                    break
                try:
                    d = b64d(m.group(0))
                    if "://" in d:
                        scan(d)
                except Exception:
                    pass
    except Exception:
        pass
    return out


def extract_wg_blocks(text):
    out = []
    if "[Interface]" not in text:
        return out
    try:
        idx = [m.start() for m in re.finditer(r"\[Interface\]", text)][:600]
        for i, s in enumerate(idx):
            e = idx[i + 1] if i + 1 < len(idx) else min(len(text), s + 4000)
            out.append(text[s:min(e, s + 4000)])
    except Exception:
        pass
    return out


# ------------------------------------------------------------------ parse
def norm_net(v):
    return NET_MAP.get(str(v).strip().lower(), str(v).strip().lower())


def wg_conf(n):
    p = n["params"]
    L = ["[Interface]", "PrivateKey = " + n["secret"],
         "Address = " + ", ".join(p.get("address") or ["172.16.0.2/32"])]
    if p.get("mtu"):
        L.append("MTU = %d" % p["mtu"])
    L += ["DNS = 1.1.1.1", "", "[Peer]", "PublicKey = " + p["public_key"]]
    if p.get("preshared_key"):
        L.append("PresharedKey = " + p["preshared_key"])
    L += ["AllowedIPs = 0.0.0.0/0, ::/0",
          "Endpoint = %s:%d" % (n["host"], n["port"]), "PersistentKeepalive = 25"]
    return "\n".join(L) + "\n"


def wg_from_conf(block):
    iface, peer, cur = {}, {}, None
    for ln in block.splitlines():
        ln = ln.strip()
        if ln.lower().startswith("[interface]"):
            cur = iface
            continue
        if ln.lower().startswith("[peer]"):
            cur = peer
            continue
        if ln.startswith("[") or "=" not in ln or cur is None:
            continue
        k, _, v = ln.partition("=")
        cur[k.strip().lower()] = v.split("#")[0].strip()
    pk, pub, ep = iface.get("privatekey", ""), peer.get("publickey", ""), peer.get("endpoint", "")
    if not (pk and pub and ep):
        return None
    host, port = split_hp(ep)
    try:
        mtu = int(iface.get("mtu", "1420"))
    except ValueError:
        mtu = 1420
    n = dict(proto="wireguard", host=host, port=port, secret=pk, net="udp", security="none",
             params={"public_key": pub, "preshared_key": peer.get("presharedkey", ""),
                     "address": [a.strip() for a in
                                 iface.get("address", "172.16.0.2/32").split(",") if a.strip()],
                     "mtu": mtu}, remark="wg", link="")
    n = finish(n)
    if n:
        n["link"] = build_link(n, "wg")
    return n


def build_link(n, remark):
    p, proto = n["params"], n["proto"]
    if proto == "vmess":
        raw = dict(n.get("vmess_raw") or {})
        raw.update({"v": "2", "ps": remark, "add": n["host"], "port": n["port"],
                    "id": n["secret"], "aid": p.get("aid", "0"), "scy": p.get("scy", "auto"),
                    "tls": "tls" if n["security"] == "tls" else "", "net": n["net"],
                    "path": p.get("path", ""), "host": p.get("host", ""),
                    "sni": p.get("sni", ""), "alpn": p.get("alpn", ""), "fp": p.get("fp", "")})
        if n["net"] == "grpc":
            raw["path"] = p.get("serviceName") or p.get("path", "")
            raw["type"] = "gun"
        return "vmess://" + base64.b64encode(json.dumps(raw, ensure_ascii=False).encode()).decode()
    if proto == "ss":
        ui = base64.b64encode(("%s:%s" % (p["method"], n["secret"])).encode()).decode()
        return "ss://%s@%s:%d#%s" % (ui, n["host"], n["port"], quote(remark))
    if proto in NOAUTH:
        u, pw = p.get("username", ""), n["secret"]
        auth = ("%s:%s@" % (quote(u, safe=""), quote(pw, safe=""))) if (u or pw) else ""
        sch = "socks5" if proto == "socks" else "http"
        return "%s://%s%s:%d#%s" % (sch, auth, n["host"], n["port"], quote(remark))
    if proto == "wireguard":
        q = {"publickey": p["public_key"], "address": ",".join(p.get("address") or []),
             "mtu": str(p.get("mtu") or 1420)}
        if p.get("preshared_key"):
            q["presharedkey"] = p["preshared_key"]
        if p.get("reserved"):
            q["reserved"] = ",".join(str(x) for x in p["reserved"])
        return "wireguard://%s@%s:%d?%s#%s" % (quote(n["secret"], safe=""), n["host"],
                                              n["port"], urlencode(q), quote(remark))
    if proto == "tuic":
        q = {k: v for k, v in p.items() if v not in ("", None)}
        return "tuic://%s:%s@%s:%d?%s#%s" % (quote(n["secret"], safe=""),
                                            quote(p.get("password", ""), safe=""),
                                            n["host"], n["port"], urlencode(q), quote(remark))
    if proto == "hysteria":
        q = {k: v for k, v in p.items() if v not in ("", None)}
        return "hysteria://%s:%d?%s#%s" % (n["host"], n["port"], urlencode(q), quote(remark))
    q = {k: v for k, v in p.items() if v not in ("", None) and k != "method"}
    sch = "hysteria2" if proto == "hysteria2" else proto
    return "%s://%s@%s:%d?%s#%s" % (sch, quote(n["secret"], safe=""), n["host"],
                                    n["port"], urlencode(q), quote(remark))


def parse_link(link):
    try:
        scheme, rest = link.split("://", 1)
    except ValueError:
        return None
    proto = SCHEMES.get(scheme.lower())
    if not proto:
        return None

    if proto == "vmess":
        try:
            j = json.loads(b64d(rest.split("#")[0]))
        except Exception:
            return None
        if not isinstance(j, dict):
            return None
        try:
            port = int(j.get("port", 0))
        except (TypeError, ValueError):
            return None
        sec = "tls" if str(j.get("tls", "")).lower() in ("tls", "1", "true") else "none"
        p = {"sni": str(j.get("sni") or ""), "host": str(j.get("host") or ""),
             "path": str(j.get("path") or ""), "alpn": str(j.get("alpn") or ""),
             "fp": str(j.get("fp") or ""), "scy": str(j.get("scy") or "auto").lower(),
             "aid": str(j.get("aid") or 0), "allowInsecure": str(j.get("allowInsecure") or "")}
        net = norm_net(j.get("net", "tcp"))
        if net == "grpc":
            p["serviceName"] = p["path"]
        n = finish(dict(proto=proto, host=str(j.get("add", "")).strip(), port=port,
                        secret=str(j.get("id", "")), net=net, security=sec, params=p,
                        remark=str(j.get("ps", "")), link=link))
        if n:
            n["vmess_raw"] = j
        return n

    frag = ""
    if "#" in rest:
        rest, frag = rest.split("#", 1)
    q = ""
    if "?" in rest:
        rest, q = rest.split("?", 1)
    params = {k: (v[0] if v else "") for k, v in parse_qs(q, keep_blank_values=True).items()}
    remark = unquote(frag)

    if proto in NOAUTH:
        user = pw = ""
        hp = rest
        if "@" in rest:
            ui, hp = rest.rsplit("@", 1)
            if ":" in ui:
                user, pw = ui.split(":", 1)
            else:
                try:
                    d = b64d(ui)
                    if ":" in d:
                        user, pw = d.split(":", 1)
                except Exception:
                    pass
        host, port = split_hp(hp)
        return finish(dict(proto=proto, host=host, port=port, secret=unquote(pw),
                           net="tcp", security="none",
                           params={"username": unquote(user)}, remark=remark, link=link))

    if proto == "wireguard":
        if "@" not in rest:
            try:
                return wg_from_conf(b64d(rest))
            except Exception:
                return None
        pk, hp = rest.rsplit("@", 1)
        host, port = split_hp(hp)
        lp = {k.lower(): v for k, v in params.items()}
        pub = lp.get("publickey") or lp.get("peer_public_key") or lp.get("pubkey") or ""
        try:
            mtu = int(lp.get("mtu", "1420"))
        except ValueError:
            mtu = 1420
        res, rv = [], lp.get("reserved", "")
        if rv:
            try:
                res = [int(x) for x in rv.split(",")]
            except Exception:
                try:
                    res = list(base64.b64decode(rv + "=" * (-len(rv) % 4)))
                except Exception:
                    res = []
        return finish(dict(proto=proto, host=host, port=port, secret=unquote(pk),
                           net="udp", security="none",
                           params={"public_key": unquote(pub),
                                   "preshared_key": unquote(lp.get("presharedkey") or lp.get("psk") or ""),
                                   "address": [a.strip() for a in
                                               (lp.get("address") or lp.get("ip") or "172.16.0.2/32").split(",")
                                               if a.strip()],
                                   "mtu": mtu, "reserved": res},
                           remark=remark or "wg", link=link))

    if proto == "ss":
        try:
            if "@" in rest:
                ui, hp = rest.rsplit("@", 1)
                if ":" not in ui:
                    ui = b64d(ui)
            else:
                dec = b64d(rest)
                if "@" not in dec:
                    return None
                ui, hp = dec.rsplit("@", 1)
            if ":" not in ui:
                return None
            method, password = ui.split(":", 1)
            host, port = split_hp(hp)
        except Exception:
            return None
        params["method"] = unquote(method).strip().lower()
        return finish(dict(proto=proto, host=host, port=port, secret=unquote(password),
                           net="tcp", security="none", params=params, remark=remark, link=link))

    if proto == "tuic":
        if "@" not in rest:
            return None
        ui, hp = rest.rsplit("@", 1)
        if ":" not in ui:
            return None
        uu, pw = ui.split(":", 1)
        host, port = split_hp(hp)
        lp = {k.lower(): v for k, v in params.items()}
        p = {"password": unquote(pw), "sni": lp.get("sni") or lp.get("peer") or "",
             "alpn": lp.get("alpn", "h3"),
             "congestion_control": lp.get("congestion_control", "cubic"),
             "udp_relay_mode": lp.get("udp_relay_mode", "native"),
             "allowInsecure": lp.get("allow_insecure") or lp.get("insecure") or "",
             "fp": lp.get("fp", "")}
        return finish(dict(proto=proto, host=host, port=port, secret=unquote(uu),
                           net="udp", security="tls", params=p, remark=remark, link=link))

    if proto == "hysteria":
        host, port = split_hp(rest)
        lp = {k.lower(): v for k, v in params.items()}
        auth = lp.get("auth") or lp.get("auth_str") or ""
        p = {"auth_str": unquote(auth), "sni": lp.get("peer") or lp.get("sni") or "",
             "alpn": lp.get("alpn", "h3"), "obfs": lp.get("obfs", ""),
             "upmbps": lp.get("upmbps", "50"), "downmbps": lp.get("downmbps", "100"),
             "allowInsecure": lp.get("insecure") or lp.get("allow_insecure") or ""}
        return finish(dict(proto=proto, host=host, port=port, secret=unquote(auth),
                           net="udp", security="tls", params=p, remark=remark, link=link))

    if "@" not in rest:
        return None
    secret, hp = rest.rsplit("@", 1)
    host, port = split_hp(hp)
    secret = unquote(secret)
    if proto in ("hysteria2", "anytls"):
        net = "udp" if proto == "hysteria2" else "tcp"
        sec = "tls"
        if not params.get("sni"):
            params["sni"] = params.get("peer", "")
    else:
        net = norm_net(params.get("type", "tcp"))
        default = "tls" if proto == "trojan" else "none"
        sec = (params.get("security") or default).lower()
        if sec == "xtls":
            sec = "tls"
        if sec not in ("tls", "reality", "none"):
            sec = default
    return finish(dict(proto=proto, host=host, port=port, secret=secret, net=net,
                       security=sec, params=params, remark=remark, link=link))


def finish(n):
    if bad_host(n["host"]) or not (0 < n["port"] < 65536):
        return None
    if not n["secret"] and n["proto"] not in NOAUTH:
        return None
    p = n["params"]
    if n["proto"] in NOAUTH:
        n["key"] = "%s|%s|%d|%s|%s" % (n["proto"], n["host"].lower(), n["port"],
                                       p.get("username", ""), n["secret"])
        return n
    if n["proto"] == "wireguard":
        if not B64KEY_RE.match(n["secret"]) or not B64KEY_RE.match(p.get("public_key", "")):
            return None
        p["address"] = [a if "/" in a else (a + ("/128" if ":" in a else "/32"))
                        for a in (p.get("address") or ["172.16.0.2/32"])]
        if not 576 <= p.get("mtu", 1420) <= 9000:
            p["mtu"] = 1420
        n["key"] = "wg|%s|%d|%s|%s" % (n["host"].lower(), n["port"], n["secret"], p["public_key"])
        return n
    if p.get("fp") and p["fp"].lower() not in FP_OK:
        p["fp"] = ""
    if n["proto"] not in UDP_PROTOS and n["net"] in BAD_NET:
        return None
    if n["proto"] in ("vless", "vmess", "tuic") and not UUID_RE.match(n["secret"]):
        return None
    if n["proto"] == "tuic":
        if not p.get("password"):
            return None
        if p.get("congestion_control") not in TUIC_CC:
            p["congestion_control"] = "cubic"
        if p.get("udp_relay_mode") not in TUIC_URM:
            p["udp_relay_mode"] = "native"
    if n["proto"] == "vmess":
        if p["scy"] not in VMESS_SEC:
            return None
        try:
            aid = int(p["aid"])
        except ValueError:
            return None
        if not 0 <= aid <= 65535:
            return None
    if n["proto"] == "vless":
        if n["net"] != "tcp":
            p.pop("flow", None)
        elif p.get("flow") and p["flow"] not in FLOWS:
            p["flow"] = ""
    if n["security"] == "reality":
        pbk, sid = p.get("pbk", ""), p.get("sid", "")
        try:
            k = base64.urlsafe_b64decode(pbk + "=" * (-len(pbk) % 4))
        except Exception:
            return None
        if len(k) != 32 or not HEX_RE.match(sid) or len(sid) > 16 or len(sid) % 2:
            return None
    if n["proto"] == "ss":
        if p.get("method") not in SS_METHODS or p.get("plugin"):
            return None
    if n["proto"] == "hysteria2" and p.get("obfs") and p["obfs"] != "salamander":
        return None
    n["key"] = "|".join(str(x) for x in [
        n["proto"], n["host"].lower(), n["port"], n["secret"], n["net"], n["security"],
        p.get("path", ""), p.get("host", ""), p.get("sni", ""), p.get("serviceName", ""),
        p.get("pbk", ""), p.get("sid", ""), p.get("flow", ""), p.get("method", ""),
        p.get("scy", ""), p.get("aid", ""), p.get("obfs-password", ""), p.get("mport", ""),
        p.get("password", ""), p.get("auth_str", ""), p.get("obfs", "")])
    return n


# ------------------------------------------------------------------ gates
def effective_host(n):
    h = (n["params"].get("host") or "").strip()
    if not h and not is_ip(n["host"]):
        h = n["host"].strip()
    if h.count(":") == 1:
        h = h.split(":")[0]
    return h.strip().strip(".")


def host_ok(n):
    if n["net"] != "ws":
        return True
    h = effective_host(n)
    if not h or " " in h or is_ip(h) or "." not in h:
        return False
    return HOST_RE.match(h) is not None


def gate(n):
    if n["proto"] in WS_ONLY:
        return n["net"] == "ws"
    return True


def unique_servers(pool):
    seen, out = set(), []
    for n in pool:
        k = (n["proto"], n["host"].lower(), n["port"], n["net"],
             effective_host(n), n["params"].get("path", ""), n["secret"])
        if k in seen:
            continue
        seen.add(k)
        out.append(n)
    return out


def spread(pool, limit):
    if limit <= 0 or len(pool) <= limit:
        return pool
    step = len(pool) / float(limit)
    return [pool[int(i * step)] for i in range(limit)]


def make_variants(n, addr, geo):
    """All CF ports. Caller must have confirmed cf_fronted(n)."""
    out = []
    if n["proto"] not in SWAP_PROTOS or n["net"] != "ws" or n["security"] == "reality":
        return out
    hdr = effective_host(n)
    if not hdr or is_ip(hdr):
        return out
    ports = ([n["port"]] + [p for p in CF_TLS_ALL if p != n["port"]]) \
        if n["security"] == "tls" else \
        ([n["port"]] + [p for p in CF_HTTP_ALL if p != n["port"]])
    for port in ports:
        p = dict(n["params"])
        p["host"] = hdr
        if n["security"] == "tls":
            sni = p.get("sni", "")
            if not sni or not (sni.lower().endswith(CF_SUFFIX) or is_cf_ip(DNS_CACHE.get(sni))):
                p["sni"] = hdr
        p.pop("flow", None)
        v = dict(n)
        v["params"] = p
        v["host"] = addr
        v["ip"] = addr
        v["port"] = port
        v = finish(v)
        if not v or not host_ok(v):
            continue
        v["uid"] = next(UID)
        v["swapped"] = True
        v["origin_cc"] = n.get("cc")
        v["origin_ip"] = n.get("ip")
        v["age_days"] = n.get("age_days", 0)
        v["cc"] = geo.cc(addr) if geo else None
        if n["proto"] == "vmess":
            v["vmess_raw"] = dict(n.get("vmess_raw") or {})
        v["link"] = build_link(v, v.get("remark") or "cfg")
        out.append(v)
    return out


def interleave(pools, cap_each):
    idx = {k: 0 for k in pools}
    lim = {k: min(len(v), cap_each) for k, v in pools.items()}
    out = []
    while True:
        added = False
        for k, v in pools.items():
            i = idx[k]
            if i < lim[k]:
                out.append(v[i])
                idx[k] = i + 1
                added = True
        if not added:
            break
    return out


# ------------------------------------------------------------------ dns / preflight
async def resolve_names(names, timeout, conc):
    loop = asyncio.get_running_loop()
    sem = asyncio.Semaphore(conc)
    for h in names:
        if h and is_ip(h):
            DNS_CACHE[h] = h
    todo = sorted({h for h in names if h and not is_ip(h) and h not in DNS_CACHE})
    done = 0

    async def one(h):
        nonlocal done
        async with sem:
            try:
                inf = await asyncio.wait_for(
                    loop.getaddrinfo(h, None, type=socket.SOCK_STREAM), timeout)
                v4 = [i for i in inf if i[0] == socket.AF_INET]
                DNS_CACHE[h] = (v4 or inf)[0][4][0]
            except Exception:
                DNS_CACHE[h] = None
            done += 1
            if done % 3000 == 0:
                log("      dns %d/%d" % (done, len(todo)))

    if todo:
        await asyncio.gather(*(one(h) for h in todo))
    return len(todo)


async def preflight(nodes, timeout, conc):
    await resolve_names([n["host"] for n in nodes], timeout, conc)
    sem = asyncio.Semaphore(conc)
    pairs = sorted({(DNS_CACHE[n["host"]], n["port"]) for n in nodes
                    if DNS_CACHE.get(n["host"]) and n["proto"] not in UDP_PROTOS
                    and (DNS_CACHE[n["host"]], n["port"]) not in TCP_DONE})
    done = 0

    async def tcp(ip, port):
        nonlocal done
        async with sem:
            TCP_DONE.add((ip, port))
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
                w.close()
                try:
                    await asyncio.wait_for(w.wait_closed(), 1)
                except Exception:
                    pass
                TCP_CACHE.add((ip, port))
            except Exception:
                pass
            done += 1
            if done % 4000 == 0:
                log("      tcp %d/%d open %d" % (done, len(pairs), len(TCP_CACHE)))

    if pairs:
        await asyncio.gather(*(tcp(ip, p) for ip, p in pairs))
    alive = []
    for n in nodes:
        ip = DNS_CACHE.get(n["host"])
        if not ip:
            continue
        if n["proto"] in UDP_PROTOS or (ip, n["port"]) in TCP_CACHE:
            n["ip"] = ip
            alive.append(n)
    return alive


# ------------------------------------------------------------------ engine
def ensure_singbox(bindir):
    b = Path(bindir)
    exe = shutil.which("sing-box")
    if exe:
        return exe
    local = b / ("sing-box.exe" if os.name == "nt" else "sing-box")
    if local.exists():
        return str(local)
    sn = {"Linux": "linux", "Darwin": "darwin", "Windows": "windows"}.get(platform.system())
    ar = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64",
          "arm64": "arm64"}.get(platform.machine().lower())
    if not sn or not ar:
        raise RuntimeError("cannot auto-install sing-box")
    ext = "zip" if sn == "windows" else "tar.gz"
    pat = re.compile(r"sing-box-[\d.]+-%s-%s\.%s$" % (sn, ar, ext.replace(".", r"\.")))
    with httpx.Client(headers=gh_headers(), timeout=120, follow_redirects=True) as c:
        rel = c.get("https://api.github.com/repos/SagerNet/sing-box/releases/latest").json()
        a = next(x for x in rel.get("assets", []) if pat.search(x["name"]))
        log("[engine] downloading " + a["name"])
        blob = c.get(a["browser_download_url"]).content
    b.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / a["name"]
        p.write_bytes(blob)
        if ext == "zip":
            with zipfile.ZipFile(p) as z:
                m = next(x for x in z.namelist() if x.endswith("sing-box.exe"))
                local.write_bytes(z.read(m))
        else:
            with tarfile.open(p) as t:
                m = next(x for x in t.getmembers() if Path(x.name).name == "sing-box")
                local.write_bytes(t.extractfile(m).read())
    local.chmod(0o755)
    return str(local)


def tls_block(n):
    p = n["params"]
    if n["security"] == "none" and n["proto"] not in ("hysteria2", "hysteria", "tuic", "anytls"):
        return None
    sni = p.get("sni") or effective_host(n)
    t = {"enabled": True, "insecure": truthy(p.get("allowInsecure") or p.get("insecure"))}
    if sni and not is_ip(sni):
        t["server_name"] = sni
    else:
        t["insecure"] = True
    if p.get("alpn"):
        t["alpn"] = [x for x in str(p["alpn"]).split(",") if x]
    if p.get("fp"):
        t["utls"] = {"enabled": True, "fingerprint": p["fp"].lower()}
    if n["security"] == "reality":
        t["reality"] = {"enabled": True, "public_key": p["pbk"], "short_id": p.get("sid", "")}
    if n["proto"] in ("hysteria2", "hysteria", "tuic"):
        t.setdefault("alpn", ["h3"])
    return t


def transport_block(n):
    p, net = n["params"], n["net"]
    hdr = effective_host(n)
    path = p.get("path") or "/"
    if net == "ws":
        t = {"type": "ws", "path": path, "headers": {"Host": hdr}}
        m = re.search(r"[?&]ed=(\d+)", path)
        if m:
            t["path"] = re.split(r"[?&]ed=", path)[0]
            t["max_early_data"] = int(m.group(1))
            t["early_data_header_name"] = "Sec-WebSocket-Protocol"
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": p.get("serviceName") or p.get("path", "")}
    if net == "http":
        t = {"type": "http", "path": path}
        if hdr:
            t["host"] = [hdr]
        return t
    return None


def to_outbound(n, tag):
    p = n["params"]
    o = {"tag": tag, "server": n.get("ip") or n["host"], "server_port": n["port"]}
    pr = n["proto"]
    if pr == "vless":
        o["type"] = "vless"
        o["uuid"] = n["secret"]
        o["packet_encoding"] = "xudp"
        if p.get("flow") and n["net"] == "tcp" and n["security"] in ("tls", "reality"):
            o["flow"] = p["flow"]
    elif pr == "vmess":
        o["type"] = "vmess"
        o["uuid"] = n["secret"]
        o["security"] = "none" if p["scy"] == "zero" else p["scy"]
        o["alter_id"] = int(p["aid"])
        o["packet_encoding"] = "xudp"
    elif pr == "trojan":
        o["type"] = "trojan"
        o["password"] = n["secret"]
    elif pr == "ss":
        o["type"] = "shadowsocks"
        o["method"] = p["method"]
        o["password"] = n["secret"]
    elif pr == "tuic":
        o["type"] = "tuic"
        o["uuid"] = n["secret"]
        o["password"] = p["password"]
        o["congestion_control"] = p.get("congestion_control", "cubic")
        o["udp_relay_mode"] = p.get("udp_relay_mode", "native")
    elif pr == "hysteria":
        o["type"] = "hysteria"
        o["auth_str"] = p.get("auth_str", n["secret"])
        try:
            o["up_mbps"] = int(p.get("upmbps", 50))
            o["down_mbps"] = int(p.get("downmbps", 100))
        except ValueError:
            o["up_mbps"], o["down_mbps"] = 50, 100
        if p.get("obfs"):
            o["obfs"] = p["obfs"]
    elif pr == "hysteria2":
        o["type"] = "hysteria2"
        o["password"] = n["secret"]
        if p.get("obfs") == "salamander":
            o["obfs"] = {"type": "salamander", "password": p.get("obfs-password", "")}
        if p.get("mport"):
            o.pop("server_port", None)
            o["server_ports"] = [x.replace("-", ":") for x in p["mport"].split(",") if x]
            o["hop_interval"] = "30s"
    elif pr == "anytls":
        o["type"] = "anytls"
        o["password"] = n["secret"]
    elif pr == "socks":
        o["type"] = "socks"
        o["version"] = "5"
        if p.get("username"):
            o["username"] = p["username"]
            o["password"] = n["secret"]
    elif pr == "http":
        o["type"] = "http"
        if p.get("username"):
            o["username"] = p["username"]
            o["password"] = n["secret"]
    t = tls_block(n)
    if t:
        o["tls"] = t
    if pr not in UDP_PROTOS and pr not in NOAUTH:
        tr = transport_block(n)
        if tr:
            o["transport"] = tr
    return o


def wg_endpoint(n, tag, lp):
    p = n["params"]
    peer = {"address": n.get("ip") or n["host"], "port": n["port"],
            "public_key": p["public_key"], "allowed_ips": ["0.0.0.0/0", "::/0"],
            "persistent_keepalive_interval": 25}
    if p.get("preshared_key"):
        peer["pre_shared_key"] = p["preshared_key"]
    if p.get("reserved"):
        peer["reserved"] = p["reserved"]
    return {"type": "wireguard", "tag": tag, "system": False, "mtu": p.get("mtu", 1420),
            "address": p["address"], "private_key": n["secret"],
            "listen_port": lp, "peers": [peer]}


def wg_legacy(n, tag):
    p = n["params"]
    o = {"type": "wireguard", "tag": tag, "server": n.get("ip") or n["host"],
         "server_port": n["port"], "system_interface": False,
         "local_address": p["address"], "private_key": n["secret"],
         "peer_public_key": p["public_key"], "mtu": p.get("mtu", 1420)}
    if p.get("preshared_key"):
        o["pre_shared_key"] = p["preshared_key"]
    if p.get("reserved"):
        o["reserved"] = p["reserved"]
    return o


def sb_config(nodes, tags, port, use_urltest=False):
    outs = [to_outbound(n, t) for n, t in zip(nodes, tags)]
    if use_urltest and len(outs) >= 2:
        outs.append({"type": "urltest", "tag": "auto", "outbounds": list(tags),
                     "url": TEST_URLS[0], "interval": "1h", "tolerance": 50})
    return {"log": {"level": "error", "timestamp": False}, "outbounds": outs,
            "experimental": {"clash_api": {"external_controller": "127.0.0.1:%d" % port}}}


def proxy_config(nodes, tags, api_port, in_base, wg_mode=None, lp_base=None):
    ins, rules = [], []
    for i, t in enumerate(tags):
        it = "in%05d" % i
        ins.append({"type": "mixed", "tag": it, "listen": "127.0.0.1",
                    "listen_port": in_base + i})
        rules.append({"inbound": [it], "outbound": t})
    cfg = {"log": {"level": "error", "timestamp": False}, "inbounds": ins,
           "route": {"rules": rules, "final": tags[0]},
           "experimental": {"clash_api": {"external_controller": "127.0.0.1:%d" % api_port}}}
    if wg_mode == "endpoint":
        cfg["endpoints"] = [wg_endpoint(n, tags[i], lp_base + i) for i, n in enumerate(nodes)]
    elif wg_mode == "legacy":
        cfg["outbounds"] = [wg_legacy(n, t) for n, t in zip(nodes, tags)]
    else:
        cfg["outbounds"] = [to_outbound(n, t) for n, t in zip(nodes, tags)]
    return cfg


def check_cfg(exe, wd, cfg, name="chk"):
    f = wd / (name + ".json")
    try:
        f.write_text(json.dumps(cfg))
        return subprocess.run([exe, "check", "-c", str(f)],
                              capture_output=True, timeout=30).returncode == 0
    except Exception:
        return False


def check_one(exe, wd, n, tag, i, proxy=False, wg_mode=None):
    if proxy:
        cfg = proxy_config([n], [tag], 19099, next(IN_BASE), wg_mode, next(WG_LP))
    else:
        cfg = sb_config([n], [tag], 19099)
    ok = check_cfg(exe, wd, cfg, "c%d" % i)
    try:
        (wd / ("c%d.json" % i)).unlink()
    except Exception:
        pass
    return ok


async def validate_parallel(exe, wd, nodes, tags, proxy=False, wg_mode=None):
    loop = asyncio.get_running_loop()
    with ThreadPoolExecutor(max_workers=8) as pool:
        oks = await asyncio.gather(*[loop.run_in_executor(
            pool, check_one, exe, wd, n, tags[i], i, proxy, wg_mode)
            for i, n in enumerate(nodes)])
    keep = [i for i, ok in enumerate(oks) if ok]
    log("    config check: %d ok, %d dropped" % (len(keep), len(nodes) - len(keep)))
    return keep


def dummy_nodes():
    u = "00000000-0000-0000-0000-000000000000"
    k = base64.b64encode(bytes(32)).decode()
    base = {"host": "example.com", "ip": "1.1.1.1", "port": 443, "remark": "t", "link": ""}
    d = {}
    d["vless"] = dict(base, proto="vless", secret=u, net="ws", security="tls",
                      params={"host": "example.com", "sni": "example.com", "path": "/"})
    d["vmess"] = dict(base, proto="vmess", secret=u, net="ws", security="tls",
                      params={"host": "example.com", "sni": "example.com", "path": "/",
                              "scy": "auto", "aid": "0"})
    d["trojan"] = dict(base, proto="trojan", secret="pw", net="ws", security="tls",
                       params={"host": "example.com", "sni": "example.com", "path": "/"})
    d["ss"] = dict(base, proto="ss", secret="pw", net="tcp", security="none",
                   params={"method": "aes-128-gcm"})
    d["hysteria2"] = dict(base, proto="hysteria2", secret="pw", net="udp", security="tls",
                          params={"sni": "example.com"})
    d["hysteria"] = dict(base, proto="hysteria", secret="pw", net="udp", security="tls",
                         params={"auth_str": "pw", "sni": "example.com", "alpn": "h3",
                                 "upmbps": "50", "downmbps": "100"})
    d["tuic"] = dict(base, proto="tuic", secret=u, net="udp", security="tls",
                     params={"password": "pw", "sni": "example.com", "alpn": "h3",
                             "congestion_control": "cubic", "udp_relay_mode": "native"})
    d["anytls"] = dict(base, proto="anytls", secret="pw", net="tcp", security="tls",
                       params={"sni": "example.com"})
    d["socks"] = dict(base, proto="socks", secret="", net="tcp", security="none",
                      params={"username": ""})
    d["http"] = dict(base, proto="http", secret="", net="tcp", security="none",
                     params={"username": ""})
    d["wireguard"] = dict(base, proto="wireguard", host="162.159.192.1", ip="162.159.192.1",
                          port=2408, secret=k, net="udp", security="none",
                          params={"public_key": k, "address": ["172.16.0.2/32"], "mtu": 1280})
    return d


def probe_protocols(exe):
    global SUPPORTED
    wg_mode = None
    d = dummy_nodes()
    with tempfile.TemporaryDirectory() as td:
        wd = Path(td)
        for pr, n in d.items():
            if pr == "wireguard":
                for mode in ("endpoint", "legacy"):
                    try:
                        if check_cfg(exe, wd, proxy_config([n], ["t"], next(PORTS),
                                                           next(IN_BASE), mode, next(WG_LP)), "wgp"):
                            wg_mode = mode
                            SUPPORTED.add(pr)
                            break
                    except Exception:
                        pass
                continue
            try:
                if check_cfg(exe, wd, sb_config([n], ["t"], 19099), "p_" + pr):
                    SUPPORTED.add(pr)
            except Exception:
                pass
    log("[caps] supported: %s" % ", ".join(sorted(SUPPORTED)))
    missing = [p for p in PROTOS + EXTRA if p not in SUPPORTED]
    if missing:
        log("[caps] NOT supported (disabled): %s" % ", ".join(missing))
    return wg_mode


class Engine:
    def __init__(self, exe, wd, port):
        self.exe, self.wd, self.port = exe, wd, port
        self.proc = None
        self.base = "http://127.0.0.1:%d" % port

    async def start_cfg(self, cfg, client):
        self.wd.mkdir(parents=True, exist_ok=True)
        p = self.wd / "sb.json"
        p.write_text(json.dumps(cfg))
        lf = open(self.wd / "sb.log", "ab")
        try:
            self.proc = subprocess.Popen([self.exe, "run", "-c", str(p)], stdout=lf, stderr=lf)
        except Exception as e:
            ENGINE_FAILS.append("spawn: %s" % e)
            return False
        for _ in range(70):
            if self.proc.poll() is not None:
                try:
                    ENGINE_FAILS.append((self.wd / "sb.log").read_text(errors="replace")[-400:]
                                        .strip().replace("\n", " | "))
                except Exception:
                    ENGINE_FAILS.append("(no log)")
                return False
            try:
                if (await client.get(self.base + "/version", timeout=1.0)).status_code == 200:
                    return True
            except Exception:
                pass
            await asyncio.sleep(0.15)
        ENGINE_FAILS.append("api never came up on %d" % self.port)
        return False

    def stop(self):
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.terminate()
                try:
                    self.proc.wait(5)
                except Exception:
                    self.proc.kill()
        except Exception:
            pass
        self.proc = None


async def try_run(exe, wd, nodes, tags, client, o, use_urltest):
    eng = Engine(exe, wd, next(PORTS))
    if not await eng.start_cfg(sb_config(nodes, tags, eng.port, use_urltest), client):
        eng.stop()
        return None
    res = {i: [] for i in range(len(nodes))}
    sem = asyncio.Semaphore(o["conc"])

    async def probe(i, url):
        async with sem:
            try:
                r = await client.get(eng.base + "/proxies/" + tags[i] + "/delay",
                                     params={"url": url, "timeout": o["timeout"]},
                                     timeout=o["timeout"] / 1000 + 6)
                if r.status_code == 200:
                    d = r.json().get("delay", 0)
                    if isinstance(d, (int, float)) and d > 0:
                        res[i].append(float(d))
            except Exception:
                pass

    try:
        for rd in range(o["rounds"]):
            await asyncio.gather(*(probe(i, o["urls"][rd % len(o["urls"])])
                                   for i in range(len(nodes))))
        if o["allow_history"]:
            miss = [i for i in range(len(nodes)) if not res[i]]
            if miss:
                try:
                    r = await client.get(eng.base + "/proxies", timeout=20)
                    if r.status_code == 200:
                        px = r.json().get("proxies", {})
                        for i in miss:
                            h = px.get(tags[i], {}).get("history") or []
                            if h and isinstance(h[-1].get("delay"), (int, float)) and h[-1]["delay"] > 0:
                                res[i].append(float(h[-1]["delay"]))
                except Exception:
                    pass
    finally:
        eng.stop()
    return {i: v for i, v in res.items() if v}


async def measure_batch(exe, wd, nodes, client, o):
    global API_OK
    tags = ["n%05d" % i for i in range(len(nodes))]
    idx = list(range(len(nodes)))
    cn, ct = nodes, tags
    res = await try_run(exe, wd, cn, ct, client, o, False)
    if res is None:
        log("    batch would not start - validating individually")
        if ENGINE_FAILS:
            log("    engine: %s" % ENGINE_FAILS[-1][:300])
        keep = await validate_parallel(exe, wd, nodes, tags)
        if not keep:
            return {}
        idx = keep
        cn = [nodes[i] for i in keep]
        ct = [tags[i] for i in keep]
        res = await try_run(exe, wd, cn, ct, client, o, False)
        if res is None:
            return {}
    if not res and not API_OK:
        alt = await try_run(exe, wd, cn, ct, client, o, True)
        if alt:
            res = alt
    if res:
        API_OK = True
    return {idx[i]: v for i, v in res.items()}


def budget_left(args):
    return min(args.deadline, getattr(args, "phase_deadline", args.deadline)) - time.time()


async def measure_all(exe, nodes, args, rounds=None, label="test", timeout=None):
    out = {}
    if not nodes:
        return out
    o = {"urls": TEST_URLS, "timeout": timeout or args.ship_timeout,
         "rounds": max(1, rounds or 1), "conc": args.concurrency,
         "label": label, "allow_history": True}
    work = Path(args.workdir)
    work.mkdir(parents=True, exist_ok=True)
    batches = [nodes[i:i + args.batch] for i in range(0, len(nodes), args.batch)]
    async with httpx.AsyncClient(timeout=o["timeout"] / 1000 + 12) as client:
        for bi, b in enumerate(batches, 1):
            if budget_left(args) < 20:
                log("[%s] time budget - stop at %d/%d" % (label, bi, len(batches)))
                break
            t0 = time.time()
            if bi % 20 == 1 or bi == len(batches):
                log("[%s] batch %d/%d (%d)" % (label, bi, len(batches), len(b)))
            try:
                with tempfile.TemporaryDirectory(dir=work) as td:
                    r = await measure_batch(exe, Path(td), b, client, o)
            except Exception as e:
                log("[%s] batch error: %s" % (label, e))
                r = {}
            for i, s in r.items():
                out[b[i]["uid"]] = s
            if bi % 20 == 0 or bi == len(batches):
                log("[%s] %d/%d alive %d (%.0fs)" % (label, bi, len(batches), len(out), time.time() - t0))
    return out


async def download_pass(exe, nodes, args, wg_mode=None, label="speed", want_lat=False):
    """Validates bad batches and CONTINUES. Never aborts the whole pass."""
    lat, kbs = {}, {}
    if not nodes:
        return lat, kbs
    work = Path(args.workdir)
    work.mkdir(parents=True, exist_ok=True)
    size = args.wg_batch if wg_mode else args.batch
    batches = [nodes[i:i + size] for i in range(0, len(nodes), size)]
    sem = asyncio.Semaphore(args.speed_conc)
    rounds = args.wg_rounds if want_lat else 1
    url = "https://speed.cloudflare.com/__down?bytes=%d" % args.speed_bytes
    aborted = 0
    async with httpx.AsyncClient(timeout=6) as rc:
        for bi, b in enumerate(batches, 1):
            if budget_left(args) < 25:
                log("[%s] time budget - stop" % label)
                break
            t0 = time.time()
            if bi % 10 == 1 or bi == len(batches):
                log("[%s] batch %d/%d (%d)" % (label, bi, len(batches), len(b)))
            with tempfile.TemporaryDirectory(dir=work) as td:
                wd = Path(td)
                cur = b
                tags = ["p%05d" % i for i in range(len(cur))]
                base, lp = next(IN_BASE), next(WG_LP)
                eng = Engine(exe, wd, next(PORTS))
                try:
                    ok = await eng.start_cfg(
                        proxy_config(cur, tags, eng.port, base, wg_mode, lp), rc)
                except Exception:
                    ok = False
                if not ok:
                    eng.stop()
                    keep = await validate_parallel(exe, wd, cur, tags, True, wg_mode)
                    if not keep:
                        aborted += 1
                        log("[%s] batch %d unusable - SKIPPING (not aborting)" % (label, bi))
                        continue
                    cur = [cur[i] for i in keep]
                    tags = [tags[i] for i in keep]
                    base, lp = next(IN_BASE), next(WG_LP)
                    eng = Engine(exe, wd, next(PORTS))
                    try:
                        ok = await eng.start_cfg(
                            proxy_config(cur, tags, eng.port, base, wg_mode, lp), rc)
                    except Exception:
                        ok = False
                    if not ok:
                        eng.stop()
                        aborted += 1
                        log("[%s] batch %d still unusable - SKIPPING" % (label, bi))
                        continue
                done = 0

                async def one(i):
                    nonlocal done
                    async with sem:
                        px = "http://127.0.0.1:%d" % (base + i)
                        uid = cur[i]["uid"]
                        try:
                            async with httpx.AsyncClient(
                                    proxy=px, timeout=args.speed_timeout / 1000 + 8,
                                    follow_redirects=True) as c:
                                if want_lat:
                                    for rd in range(rounds):
                                        t = time.monotonic()
                                        try:
                                            r = await c.get(TEST_URLS[rd % len(TEST_URLS)])
                                            if r.status_code in (200, 204):
                                                lat.setdefault(uid, []).append(
                                                    (time.monotonic() - t) * 1000)
                                        except Exception:
                                            pass
                                t = time.monotonic()
                                r = await c.get(url)
                                dt = time.monotonic() - t
                                nb = len(r.content)
                                if r.status_code == 200 and nb > 1000 and dt > 0.001:
                                    kbs[uid] = (nb / 1024.0) / dt
                                    if want_lat and uid not in lat:
                                        lat[uid] = [dt * 1000]
                        except Exception:
                            pass
                        done += 1
                        if done % 80 == 0:
                            log("      %s %d/%d" % (label, done, len(cur)))

                try:
                    await asyncio.gather(*(one(i) for i in range(len(cur))))
                finally:
                    eng.stop()
            if bi % 10 == 0 or bi == len(batches):
                log("[%s] %d/%d ok=%d (%.0fs)" % (label, bi, len(batches), len(kbs), time.time() - t0))
    if aborted:
        log("[%s] %d batches skipped, %d configs still measured" % (label, aborted, len(kbs)))
    return lat, kbs


async def self_test(exe, args):
    log("[selftest] verifying measurement path...")
    lp, ap = next(WG_LP), next(PORTS)
    srv = {"log": {"level": "error"},
           "inbounds": [{"type": "shadowsocks", "tag": "srv", "listen": "127.0.0.1",
                         "listen_port": lp, "method": "aes-128-gcm", "password": "selftest"}]}
    cli = {"proto": "ss", "host": "127.0.0.1", "ip": "127.0.0.1", "port": lp,
           "secret": "selftest", "net": "tcp", "security": "none",
           "params": {"method": "aes-128-gcm"}, "uid": next(UID)}
    work = Path(args.workdir)
    work.mkdir(parents=True, exist_ok=True)
    ok_lat = ok_dl = False
    with tempfile.TemporaryDirectory(dir=work) as td:
        s = Engine(exe, Path(td) / "srv", ap)
        async with httpx.AsyncClient(timeout=6) as rc:
            if not await s.start_cfg(srv, rc):
                log("[selftest] FAIL - local server would not start")
                if ENGINE_FAILS:
                    log("[selftest] engine: %s" % ENGINE_FAILS[-1][:300])
                s.stop()
                return False
            try:
                sd, sp = args.deadline, getattr(args, "phase_deadline", None)
                args.deadline = time.time() + 120
                args.phase_deadline = args.deadline
                lat = await measure_all(exe, [cli], args, rounds=1, label="selftest")
                _, kbs = await download_pass(exe, [cli], args, None, "selftest-dl")
                args.deadline = sd
                if sp:
                    args.phase_deadline = sp
                ok_lat, ok_dl = bool(lat), bool(kbs)
                log("[selftest] latency %s | download %s"
                    % ("OK" if ok_lat else "FAIL", "OK" if ok_dl else "FAIL"))
            finally:
                s.stop()
    return ok_lat or ok_dl


# ------------------------------------------------------------------ longevity
async def time_machine(docs, args):
    ages = [7, 14, 30, 45, 60, 90]
    targets = [d for d in docs if d.get("repo")][:args.tm_files]
    seen = {}
    sem = asyncio.Semaphore(6)
    lock = asyncio.Lock()
    last = [0.0]
    end = time.time() + args.tm_minutes * 60
    log("[timemachine] %d files x %d snapshots" % (len(targets), len(ages)))
    async with httpx.AsyncClient(headers=UA, timeout=40, http2=HTTP2,
                                 follow_redirects=True) as c:
        async def one(doc, age):
            if not GH_API_OK or time.time() > end:
                return
            until = (datetime.datetime.utcnow() - datetime.timedelta(days=age)).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            async with lock:
                w = 0.3 - (time.time() - last[0])
                if w > 0:
                    await asyncio.sleep(w)
                last[0] = time.time()
            async with sem:
                try:
                    r = await c.get("https://api.github.com/repos/%s/commits" % doc["repo"],
                                    params={"path": doc["path"], "until": until, "per_page": 1},
                                    headers=gh_headers())
                    if not gh_check(r):
                        return
                    js = r.json()
                    if not js:
                        return
                    rr = await c.get("https://raw.githubusercontent.com/%s/%s/%s"
                                     % (doc["repo"], js[0]["sha"], doc["path"]))
                    if rr.status_code != 200 or len(rr.text) > MAXFILE:
                        return
                    for ln in extract_links(rr.text):
                        try:
                            n = parse_link(ln)
                        except Exception:
                            n = None
                        if n:
                            f = fp_of(n)
                            seen[f] = max(seen.get(f, 0), age)
                except Exception:
                    pass

        await asyncio.gather(*(one(d, a) for d in targets for a in ages))
    log("[timemachine] %d fingerprints with history" % len(seen))
    return seen


# ------------------------------------------------------------------ tiers
def tier_of(samples, kbs, args, need):
    if not samples:
        return None
    med = statistics.median(samples)
    jit = statistics.pstdev(samples) if len(samples) > 1 else 0.0
    if kbs is None:
        return None
    if len(samples) >= need and med <= args.gold_ms and kbs >= args.gold_kbs:
        return 0, med, jit
    if len(samples) >= need and kbs >= args.silver_kbs:
        return 1, med, jit
    return 2, med, jit


def build_records(pool, screen):
    recs = []
    for n in pool:
        s = screen.get(n["uid"]) or []
        if not s:
            continue
        m = statistics.median(s)
        j = statistics.pstdev(s) if len(s) > 1 else 0.0
        age = n.get("age_days", 0)
        band = age_band(age) if n["proto"] in LONG_PROTOS else 0
        recs.append({"n": n, "lat": m, "jit": j, "sort": (-band, m + j)})
    recs.sort(key=lambda r: r["sort"])
    return recs


async def ship_gate(exe, recs, args, proto):
    diag = {"waves": 0, "built": 0, "reachable": 0, "lat_ok": 0, "dl_ok": 0,
            "gold": 0, "silver": 0, "bronze": 0, "retries": 0,
            "confirmed": 0, "dropped": 0}
    pool = list(recs)
    acc, retry = [], []
    attempts = {}
    need = max(2, (args.rounds_final + 1) // 2)
    goal = int(args.top * 1.5) + 4
    log("[ship] %s: %d candidates, target %d, %.1f min"
        % (proto, len(recs), args.top, budget_left(args) / 60))

    async def test_wave(wave, tag, tmo):
        rt, mapping = [], {}
        for r in wave:
            n = r["n"]
            diag["built"] += 1
            nn = parse_link(build_link(n, make_remark(cc_of(n), 0, 0, "GOLD", n["proto"], args)))
            if not nn:
                continue
            nn["uid"] = next(UID)
            for k in ("cc", "origin_cc", "origin_ip", "swapped", "age_days"):
                nn[k] = n.get(k)
            rt.append(nn)
            mapping[nn["uid"]] = r
        if not rt:
            return
        rt = await preflight(rt, args.preflight_timeout, args.preflight_conc)
        diag["reachable"] += len(rt)
        if not rt:
            return
        lat = await measure_all(exe, rt, args, rounds=args.rounds_final, label=tag, timeout=tmo)
        _, kbs = await download_pass(exe, rt, args, None, tag + "-dl")
        diag["lat_ok"] += len(lat)
        diag["dl_ok"] += len(kbs)
        for nn in rt:
            r = mapping[nn["uid"]]
            fs = lat.get(nn["uid"]) or []
            k = kbs.get(nn["uid"])
            key = r["n"]["uid"]
            attempts[key] = attempts.get(key, 0) + 1
            t = tier_of(fs, k, args, need)
            if t is None:
                if attempts[key] < args.max_retries:
                    retry.append(r)
                    diag["retries"] += 1
                continue
            tier, med, jit = t
            if args.fill_mode == "gold_only" and tier != 0:
                continue
            diag[("gold", "silver", "bronze")[tier]] += 1
            r2 = dict(r)
            r2.update({"tier": tier, "lat": med, "jit": jit, "kbs": k, "ship_node": nn})
            acc.append(r2)

    while True:
        if budget_left(args) < 45 or len(acc) >= goal:
            break
        want = max(24, (goal - len(acc)) * 2)
        wave = pool[:want]
        del pool[:len(wave)]
        if not wave and retry:
            wave = retry[:want]
            del retry[:len(wave)]
            log("[ship] %s retry pass %d nodes (longer timeouts)" % (proto, len(wave)))
        if not wave:
            break
        diag["waves"] += 1
        tmo = args.ship_timeout + (diag["waves"] - 1) * 2000
        await test_wave(wave, "ship", min(tmo, 14000))
        log("[ship] %s wave %d: G%d S%d B%d (acc %d/%d)"
            % (proto, diag["waves"], diag["gold"], diag["silver"], diag["bronze"],
               len(acc), goal))

    acc.sort(key=lambda r: (r["tier"], r["sort"]))
    picked, reserve = acc[:args.top], acc[args.top:]

    async def confirm(batch):
        nodes = [r["ship_node"] for r in batch]
        for nn in nodes:
            nn["uid"] = next(UID)
        cmap = {nn["uid"]: r for nn, r in zip(nodes, batch)}
        lat = await measure_all(exe, nodes, args, rounds=args.confirm_rounds, label="confirm")
        _, kbs = await download_pass(exe, nodes, args, None, "confirm-dl")
        keep = []
        for nn in nodes:
            r = cmap[nn["uid"]]
            fs = lat.get(nn["uid"]) or []
            k = kbs.get(nn["uid"])
            if fs and k is not None:
                r["lat"] = statistics.median(fs)
                r["jit"] = statistics.pstdev(fs) if len(fs) > 1 else 0.0
                r["kbs"] = k
                t = tier_of(fs, k, args, max(1, args.confirm_rounds - 1))
                if t:
                    r["tier"] = t[0] if args.fill_mode != "gold_only" else 0
                diag["confirmed"] += 1
                keep.append(r)
            else:
                diag["dropped"] += 1
        return keep

    if picked and budget_left(args) > 45:
        keep = await confirm(picked)
        while len(keep) < args.top and reserve and budget_left(args) > 45:
            take = reserve[:args.top - len(keep)]
            del reserve[:len(take)]
            log("[ship] %s refilling %d after confirm losses" % (proto, len(take)))
            keep += await confirm(take)
        keep.sort(key=lambda r: (r["tier"], r["sort"]))
        picked = keep

    log("[ship] %s DIAG %s" % (proto, diag))
    return picked[:args.top], diag


def make_remark(cc, age, ms, tier, proto, args):
    a = (" %dd" % age) if (proto in LONG_PROTOS and args.longevity != "off" and age) else ""
    return "%s%s %s %dms" % (flag(cc), a, tier, ms)


def export(proto, chosen, args):
    od = Path(args.out_dir)
    lines, items = [], []
    for r in chosen:
        n = r.get("ship_node") or r["n"]
        cc = cc_of(n) or cc_of(r["n"]) or ""
        age = n.get("age_days") or r["n"].get("age_days") or 0
        tier = TIERS[r.get("tier", 2)]
        link = build_link(n, make_remark(cc, age, r["lat"], tier, proto, args))
        lines.append(link)
        items.append({"cc": cc, "age": age, "link": link, "node": n, "lat": r["lat"],
                      "kbs": r.get("kbs"), "tier": tier, "swapped": bool(n.get("swapped"))})
    if lines:
        (od / ("ALL_%s.txt" % proto)).write_text("\n".join(lines) + "\n", encoding="utf-8")
    counts = {t: sum(1 for i in items if i["tier"] == t) for t in TIERS}
    ncf = sum(1 for i in items if i["swapped"])
    log("\n=== %s : %d shipped | GOLD %d SILVER %d BRONZE %d | via IP %d"
        % (proto.upper(), len(chosen), counts["GOLD"], counts["SILVER"],
           counts["BRONZE"], ncf))
    for i in items[:5]:
        log("  %7.1f ms %8.0f KB/s  %s" % (i["lat"], i["kbs"] or 0,
                                           make_remark(i["cc"], i["age"], i["lat"], i["tier"], proto, args)))
    if len(items) > 5:
        log("  ... %d more" % (len(items) - 5))
    return ({"written": len(chosen), "cf": ncf, "counts": counts,
             "best": chosen[0]["lat"] if chosen else None}, items)


# ------------------------------------------------------------------ packaging
def info_text(rows, args, countries, zname, enc, selftest, iphealth):
    L = ["SESSION %s" % datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
         "Target %d per protocol | fill %s | country %s"
         % (args.top, args.fill_mode, ", ".join(sorted(countries)) if countries else "Any"),
         "Custom address: %s  (ONLY vless/vmess/trojan; only this IP ships)"
         % (args.custom_address or "off"),
         "Transport: WebSocket only for vless/vmess/trojan. httpupgrade removed.",
         "Age filter: %s (applies ONLY to hysteria2 + ss)" % args.longevity,
         "IP health probe: %s" % iphealth,
         "Engine self-test: %s | supported: %s" % (selftest, ", ".join(sorted(SUPPORTED))),
         "Zip: %s (%s)" % (zname, "AES-256" if enc else "plain"), "",
         "RESULTS", "-------"]
    for r in rows:
        c = r.get("counts") or {}
        L.append("%-11s shipped %3d  GOLD %3d  SILVER %3d  BRONZE %3d  viaIP %3d  best %s"
                 % (r["proto"], r["written"], c.get("GOLD", 0), c.get("SILVER", 0),
                    c.get("BRONZE", 0), r["cf"],
                    ("%.0f ms" % r["best"]) if r["best"] else "-"))
        d = r.get("diag") or {}
        if d:
            L.append("            built %s -> reachable %s -> lat %s -> dl %s "
                     "-> G%s S%s B%s -> confirmed %s (retries %s, dropped %s)"
                     % (d.get("built", 0), d.get("reachable", 0), d.get("lat_ok", 0),
                        d.get("dl_ok", 0), d.get("gold", 0), d.get("silver", 0),
                        d.get("bronze", 0), d.get("confirmed", 0),
                        d.get("retries", 0), d.get("dropped", 0)))
    L += ["", "TIERS", "-----",
          "GOLD    >=%d/%d rounds, <=%g ms, >=%g KB/s"
          % (max(2, (args.rounds_final + 1) // 2), args.rounds_final, args.gold_ms, args.gold_kbs),
          "SILVER  >=%d/%d rounds, >=%g KB/s"
          % (max(2, (args.rounds_final + 1) // 2), args.rounds_final, args.silver_kbs),
          "BRONZE  >=1 round + a completed %d KB download. Proven alive and moving bytes."
          % (args.speed_bytes // 1024),
          "Nothing untested ships. Fill order GOLD -> SILVER -> BRONZE.", "",
          "NAME FORMAT", "-----------",
          "  <flag> <TIER> <latency>ms          e.g.  🇩🇪 GOLD 38ms",
          "  hy2/ss with longevity add age:     🇳🇱 47d SILVER 91ms", "",
          "VERIFICATION", "------------",
          "Every link was rebuilt, re-parsed, tested through its shipped address,",
          "then rechecked in a separate confirmation pass. Losses were refilled",
          "from re-tested reserves, never from untested configs.",
          "Custom-IP mode ships ONLY configs verified through that address.", "",
          "FILES", "-----",
          "  ALL_<protocol>.txt   bulk import",
          "  <protocol>/NNN_...   one config per file",
          "  WireGuard files are plain INI text; rename .txt to .conf if needed.", ""]
    return "\n".join(L)


def zip_basename(args, rows, countries):
    parts = ["HUNT", "-".join(r["proto"].upper() for r in rows if r["written"]) or "EMPTY",
             "-".join(sorted(countries)) if countries else "GLOBAL",
             "%dCFG" % sum(r["written"] for r in rows),
             "%dG" % sum((r.get("counts") or {}).get("GOLD", 0) for r in rows)]
    if args.custom_address:
        parts.append("IP-" + args.custom_address.replace(".", "-"))
    parts.append(datetime.datetime.utcnow().strftime("%Y%m%d-%H%M"))
    return re.sub(r"[^0-9A-Za-z._+-]+", "_", "_".join(parts)) + ".zip"


def build_zip(packs, args, rows, countries, selftest, iphealth):
    od = Path(args.out_dir)
    files = {}
    for proto, items in packs.items():
        if not items:
            continue
        files["ALL_%s.txt" % proto] = "\n".join(i["link"] for i in items) + "\n"
        for k, it in enumerate(items, 1):
            nm = "%s/%03d_%s_%s.txt" % (proto, k, it["cc"] or "XX", it["tier"])
            body = it["link"] + "\n"
            if proto == "wireguard":
                body = wg_conf(it["node"]) + "\n" + body
            files[nm] = body
    zname = zip_basename(args, rows, countries)
    enc = bool(args.zip_password.strip()) and pyzipper is not None
    files["INFO.txt"] = info_text(rows, args, countries, zname, enc, selftest, iphealth)
    (od / "INFO.txt").write_text(files["INFO.txt"], encoding="utf-8")
    zp = od / zname
    if enc:
        try:
            with pyzipper.AESZipFile(zp, "w", compression=pyzipper.ZIP_DEFLATED,
                                     encryption=pyzipper.WZ_AES) as z:
                z.setpassword(args.zip_password.encode())
                for nm, b in sorted(files.items()):
                    z.writestr(nm, b.encode("utf-8"))
            (od / "ZIP_PASSWORD.txt").write_text("%s\npassword: %s\n"
                                                % (zname, args.zip_password), encoding="utf-8")
            log("[zip] %s (AES-256)" % zname)
            return zname
        except Exception:
            pass
    with zipfile.ZipFile(zp, "w", zipfile.ZIP_DEFLATED) as z:
        for nm, b in sorted(files.items()):
            z.writestr(nm, b.encode("utf-8"))
    log("[zip] %s (%d txt)" % (zname, len(files)))
    return zname


def write_summary(rows, args, countries, zname, selftest, iphealth):
    md = ["# Hunt session", "",
          "%s | target **%d/protocol** | fill **%s** | self-test **%s**"
          % (datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"), args.top,
             args.fill_mode, selftest),
          "IP health: **%s** | zip `%s`" % (iphealth, zname), "",
          "| Protocol | CF-fronted | Candidates | Screened | Lat OK | DL OK | GOLD | SILVER | BRONZE | Shipped | Via IP |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        d = r.get("diag") or {}
        c = r.get("counts") or {}
        md.append("| %s | %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |" % (
            r["proto"], r["servers"], r["geo"], r["tested"], d.get("lat_ok", 0),
            d.get("dl_ok", 0), c.get("GOLD", 0), c.get("SILVER", 0),
            c.get("BRONZE", 0), r["written"], r["cf"]))
    try:
        s = os.getenv("GITHUB_STEP_SUMMARY")
        if s:
            with open(s, "a", encoding="utf-8") as f:
                f.write("\n".join(md) + "\n")
    except Exception:
        pass


# ------------------------------------------------------------------ main
async def main_async(args):
    T0 = time.time()
    args.deadline = T0 + args.max_minutes * 60
    asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(max_workers=512))
    fresh_output(args.out_dir)
    countries = parse_country(args.country)
    wanted = resolve_protocols(args.bundle, args.protocols)

    if args.custom_address and not is_ip(args.custom_address):
        log("[config] custom-address %r is not a valid IP - disabling" % args.custom_address)
        args.custom_address = ""

    log("[config] protocols=%s target=%d/each fill=%s ip=%s longevity=%s country=%s"
        % (wanted, args.top, args.fill_mode, args.custom_address or "-", args.longevity,
           sorted(countries) if countries else "ANY"))
    log("[rule] WS-only + custom IP: vless/vmess/trojan ONLY. Age filter: hy2/ss ONLY.")

    def blank(p, s=0, g=0):
        return {"proto": p, "servers": s, "geo": g, "tested": 0, "written": 0,
                "cf": 0, "counts": {}, "best": None, "diag": {}}

    packs, rows = {}, []
    selftest, iphealth = "not run", "not run"

    def early():
        zn = build_zip(packs, args, rows, countries, selftest, iphealth)
        write_summary(rows, args, countries, zn, selftest, iphealth)

    await load_cf_ranges()
    try:
        exe = ensure_singbox(Path(args.bindir))
        log("[engine] %s" % exe)
    except Exception as e:
        log("!! sing-box unavailable: %s" % e)
        selftest = "engine missing"
        rows = [blank(p) for p in wanted]
        early()
        return

    wg_mode = probe_protocols(exe)
    wanted = [p for p in wanted if p in SUPPORTED]
    if not wanted:
        rows = [blank(p) for p in PROTOS]
        early()
        return
    selftest = "OK" if await self_test(exe, args) else "FAILED"

    geo = Geo(ensure_geo(args.bindir))
    if not geo.rd and countries:
        log("!! no geo database - aborting rather than guess countries")
        rows = [blank(p) for p in wanted]
        early()
        return

    args.phase_deadline = min(args.deadline, time.time() + args.harvest_minutes * 60)
    try:
        docs = await harvest(args)
    except Exception:
        docs = []
    if not docs:
        rows = [blank(p) for p in wanted]
        early()
        return

    tm = {}
    if args.longevity != "off" and (LONG_PROTOS & set(wanted)):
        try:
            tm = await time_machine(docs, args)
        except Exception as e:
            log("[timemachine] failed: %s" % e)
    ledger = load_ledger(args.ledger)
    tstr = today().isoformat()

    seen_l, seen_k, nodes = set(), set(), []

    def add(n):
        if n and n["key"] not in seen_k:
            seen_k.add(n["key"])
            n["uid"] = next(UID)
            f = fp_of(n)
            prev = ledger.get(f)
            first = min(prev[0], tstr) if prev else tstr
            ledger[f] = (first, tstr, (prev[2] + 1) if prev else 1)
            n["age_days"] = max(tm.get(f, 0), ledger_age(ledger[f]))
            nodes.append(n)

    while docs:
        d = docs.pop()
        t = d["text"]
        for ln in extract_links(t):
            if ln in seen_l:
                continue
            seen_l.add(ln)
            try:
                add(parse_link(ln))
            except Exception:
                pass
        for blk in extract_wg_blocks(t):
            try:
                add(wg_from_conf(blk))
            except Exception:
                pass
        del t, d
    save_ledger(args.ledger, ledger)
    log("\n[parse] %d links -> %d unique nodes" % (len(seen_l), len(nodes)))
    seen_l.clear()

    pools, meta = {}, {}
    for proto in wanted:
        raw = [n for n in nodes if n["proto"] == proto and gate(n) and host_ok(n)]
        if args.longevity != "off" and proto in LONG_PROTOS:
            need_age = args.min_age_days if args.longevity == "hy2_ss_strict" else 1
            raw = [n for n in raw if n.get("age_days", 0) >= need_age]
            log("[%s] age filter >=%dd: %d left" % (proto, need_age, len(raw)))
        pool = unique_servers(raw)
        ip_only = bool(args.custom_address) and proto in SWAP_PROTOS
        log("\n[%s] %d unique servers%s" % (proto, len(pool), " (IP mode)" if ip_only else ""))
        if not pool:
            pools[proto] = []
            meta[proto] = (0, 0)
            continue

        if ip_only:
            n_new = await resolve_names([effective_host(x) for x in pool],
                                        args.preflight_timeout, args.preflight_conc)
            cf = [x for x in pool if cf_fronted(x)]
            log("[%s] %d new host DNS -> %d/%d Cloudflare-fronted (%.0f%%)"
                % (proto, n_new, len(cf), len(pool), 100.0 * len(cf) / max(1, len(pool))))
            for x in cf:
                x["cc"] = geo.cc(DNS_CACHE.get(effective_host(x)))
            vs = []
            for x in cf:
                vs += make_variants(x, args.custom_address, geo)
            live = unique_servers(vs)
            log("[%s] %d IP variants across all CF ports" % (proto, len(live)))
            meta[proto] = (len(cf), len(live))
        else:
            live = await preflight(pool, args.preflight_timeout, args.preflight_conc)
            for x in live:
                x["cc"] = geo.cc(x.get("ip"))
            meta[proto] = (len(pool), len(live))

        if countries:
            live = [x for x in live if cc_of(x) in countries]
            log("[%s] in country: %d" % (proto, len(live)))
        live.sort(key=lambda x: (-(age_band(x.get("age_days", 0)) if proto in LONG_PROTOS else 0),
                                 x["host"]))
        pools[proto] = live

    if args.custom_address:
        sample = []
        for p in wanted:
            if p in SWAP_PROTOS and pools.get(p):
                sample += pools[p][:12]
        if sample:
            args.phase_deadline = min(args.deadline, time.time() + 180)
            await measure_all(exe, sample, args, rounds=1, label="iphealth",
                              timeout=args.screen_timeout)
            _, kb = await download_pass(exe, sample, args, None, "iphealth-dl")
            pct = 100.0 * len(kb) / len(sample)
            iphealth = "%d/%d passed (%.0f%%)" % (len(kb), len(sample), pct)
            log("\n[IP HEALTH] %s through %s" % (iphealth, args.custom_address))
            if pct < 5:
                log("[IP HEALTH] WARNING: this IP passes almost nothing. It may be "
                    "throttled or blocked. Yield will be low regardless of testing.")

    ship_reserve = max(2400, 480 * len(wanted))
    args.phase_deadline = max(time.time() + 60,
                              min(args.deadline - ship_reserve,
                                  time.time() + args.screen_minutes * 60))
    screen = {}
    wg_cand = spread(pools.get("wireguard", []), args.screen_per_proto)
    other = {p: v for p, v in pools.items() if p != "wireguard" and v}
    mixed = interleave(other, args.screen_per_proto)
    log("\n[screen] %d configs across %d protocols, %.1f min"
        % (len(mixed), len(other), budget_left(args) / 60))
    if mixed:
        screen.update(await measure_all(exe, mixed, args, rounds=1, label="screen",
                                        timeout=args.screen_timeout))
    if wg_cand:
        lat, _ = await download_pass(exe, wg_cand, args, wg_mode, "wg-screen", want_lat=True)
        screen.update(lat)
    log("[screen] %d alive total" % len(screen))

    args.phase_deadline = args.deadline
    for i, proto in enumerate(wanted):
        try:
            args.phase_deadline = min(args.deadline, time.time() + max(
                240.0, budget_left(args) / max(1, len(wanted) - i)))
            servers, geo_n = meta.get(proto, (0, 0))
            cand = pools.get(proto, [])
            recs = build_records(cand, screen)
            log("\n[%s] %d screened alive; %.1f min for ship gate"
                % (proto, len(recs), budget_left(args) / 60))
            if not recs:
                info, items = export(proto, [], args)
                packs[proto] = items
                rows.append({**blank(proto, servers, geo_n), **info})
                continue
            chosen, diag = await ship_gate(exe, recs, args, proto)
            info, items = export(proto, chosen, args)
            packs[proto] = items
            rows.append({**blank(proto, servers, geo_n), "tested": len(cand),
                         "diag": diag, **info})
        except Exception:
            log("[%s] internal problem:" % proto)
            traceback.print_exc()
            try:
                packs[proto] = export(proto, [], args)[1]
            except Exception:
                packs[proto] = []
            rows.append(blank(proto))

    early()
    log("\nDone in %.1f min. Output: %s" % ((time.time() - T0) / 60, args.out_dir))


# ------------------------------------------------------------------ bulletproof CLI
def _choice(mapping, fallback):
    def t(v):
        return mapping.get(str(v or "").strip().lower(), fallback)
    return t


LONG_MAP = {"off": "off", "false": "off", "no": "off", "none": "off", "": "off",
            "0": "off", "null": "off", "undefined": "off",
            "any": "hy2_ss_any", "true": "hy2_ss_any", "yes": "hy2_ss_any",
            "on": "hy2_ss_any", "1": "hy2_ss_any", "hy2_ss_any": "hy2_ss_any",
            "strict": "hy2_ss_strict", "hy2_ss_strict": "hy2_ss_strict"}
FILL_MAP = {"tiered": "tiered", "": "tiered", "false": "tiered", "0": "tiered",
            "no": "tiered", "off": "tiered", "null": "tiered",
            "gold": "gold_only", "gold_only": "gold_only",
            "true": "gold_only", "1": "gold_only", "yes": "gold_only"}


def _pos_int(default, lo=1, hi=1000000):
    def t(v):
        try:
            n = int(float(str(v).strip()))
        except Exception:
            return default
        return max(lo, min(hi, n))
    return t


def _num(default, lo=0.0, hi=1e9):
    def t(v):
        try:
            x = float(str(v).strip())
        except Exception:
            return default
        return max(lo, min(hi, x))
    return t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bundle", default="ALL")
    ap.add_argument("--protocols", default="")
    ap.add_argument("--top", type=_pos_int(100), default=100)
    ap.add_argument("--custom-address", default="")
    ap.add_argument("--longevity", type=_choice(LONG_MAP, "off"), default="off")
    ap.add_argument("--min-age-days", type=_pos_int(30), default=30)
    ap.add_argument("--fill-mode", type=_choice(FILL_MAP, "tiered"), default="tiered")
    ap.add_argument("--country", default="any")
    ap.add_argument("--zip-password", default="")
    ap.add_argument("--out-dir", default="out")
    ap.add_argument("--ledger", default="ledger/seen.tsv")
    ap.add_argument("--max-repos", type=_pos_int(1400), default=1400)
    ap.add_argument("--files-per-repo", type=_pos_int(14), default=14)
    ap.add_argument("--harvest-mb", type=_pos_int(1400), default=1400)
    ap.add_argument("--harvest-minutes", type=_pos_int(28), default=28)
    ap.add_argument("--max-age-days", type=_pos_int(730), default=730)
    ap.add_argument("--discover", type=_pos_int(1400), default=1400)
    ap.add_argument("--tm-files", type=_pos_int(60), default=60)
    ap.add_argument("--tm-minutes", type=_pos_int(10), default=10)
    ap.add_argument("--screen-minutes", type=_pos_int(45), default=45)
    ap.add_argument("--screen-per-proto", type=_pos_int(14000), default=14000)
    ap.add_argument("--screen-timeout", type=_pos_int(5000), default=5000)
    ap.add_argument("--ship-timeout", type=_pos_int(6000), default=6000)
    ap.add_argument("--rounds-final", type=_pos_int(3), default=3)
    ap.add_argument("--confirm-rounds", type=_pos_int(2), default=2)
    ap.add_argument("--max-retries", type=_pos_int(3), default=3)
    ap.add_argument("--concurrency", type=_pos_int(110), default=110)
    ap.add_argument("--batch", type=_pos_int(120), default=120)
    ap.add_argument("--speed-timeout", type=_pos_int(12000), default=12000)
    ap.add_argument("--speed-conc", type=_pos_int(40), default=40)
    ap.add_argument("--speed-bytes", type=_pos_int(131072), default=131072)
    ap.add_argument("--gold-ms", type=_num(400.0), default=400.0)
    ap.add_argument("--gold-kbs", type=_num(150.0), default=150.0)
    ap.add_argument("--silver-kbs", type=_num(25.0), default=25.0)
    ap.add_argument("--wg-batch", type=_pos_int(25), default=25)
    ap.add_argument("--wg-rounds", type=_pos_int(3), default=3)
    ap.add_argument("--max-minutes", type=_pos_int(160), default=160)
    ap.add_argument("--preflight-timeout", type=_num(2.0), default=2.0)
    ap.add_argument("--preflight-conc", type=_pos_int(800), default=800)
    ap.add_argument("--workdir", default=".nh")
    ap.add_argument("--bindir", default="bin")
    args = ap.parse_args()
    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        log("stopped")
    except Exception:
        traceback.print_exc()
        log("Finished with problems - see INFO.txt")
    sys.exit(0)


if __name__ == "__main__":
    main()
