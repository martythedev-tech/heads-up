#!/usr/bin/env python3
"""Heads Up: an internal dashboard of critical vulnerabilities.

Sources, polled politely in the background:
  - Cloudflare Radar Zero Wire briefings (RSS)
  - CISA Known Exploited Vulnerabilities catalog (JSON)
  - Ubuntu Security Notices (JSON)
Each CVE is enriched with FIRST EPSS, NVD CVSS and Ubuntu's own priority and
per-release fix status. Anyone on the network can read the dashboard; marking
an item Investigating / Not affected / Patched needs the shared password.
"""
import asyncio
import hashlib
import json
import os
import re
import secrets
import sqlite3
import ssl
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html import escape
from html.parser import HTMLParser
from pathlib import Path

from aiohttp import ClientSession, ClientTimeout, web

import charts as C
from dbutil import batch
import exploits as X
import backups as BK
import health as H
import msrc as MS
import search as SR
import truenas as TN
import fortinet as FN
import inventory as INV
import versions as VS
import invcheck as IC
import coverage as COV
import vulncheck as VC
import vmware as VM
import vmsa as VMSA
import nodejs as NJ
import proxmox as PX
import cvelist as CL
import makers as MK
import ssvc as SSVC
import selfcheck as SC
import cvetext as CT
import cvecheck as CC
import users as U
import vulns as V
import webhooks as W

VERSION = "0.32.0"
UA = f"heads-up/{VERSION} (internal vulnerability dashboard)"
HERE = Path(__file__).resolve().parent
STATE = Path(os.environ.get("STATE_DIRECTORY", HERE / "state"))
BACKUP_DIR = Path(os.environ.get("HU_BACKUP_DIR", STATE / "backups"))
CREDS = Path(os.environ.get("CREDENTIALS_DIRECTORY", "/nonexistent"))
DEV = os.environ.get("HU_DEV") == "1"
BIND = os.environ.get("HU_BIND", "127.0.0.1" if DEV else "0.0.0.0")
HTTPS_PORT = int(os.environ.get("HU_HTTPS_PORT", "9443"))
HTTP_PORT = int(os.environ.get("HU_HTTP_PORT", "8765" if DEV else "9080"))
TLS_CERT = os.environ.get("HU_TLS_CERT", "/etc/heads-up/tls/server.crt")
CA_CERT = os.environ.get("HU_CA_CERT", "/etc/heads-up/tls/ca.crt")
# Ubuntu releases the dashboard reports fix status for (codenames, oldest last).
UBUNTU_RELEASES = os.environ.get("HU_UBUNTU_RELEASES", "resolute noble jammy").split()
SERVER_NAME = os.environ.get("SERVER_NAME", "")
PUBLIC_URL = os.environ.get("HU_PUBLIC_URL") or (
    f"http://127.0.0.1:{HTTP_PORT}" if DEV else f"https://{SERVER_NAME or 'localhost'}:{HTTPS_PORT}")
COOKIE = "hu_session"
ASSET_VERSION = hashlib.sha256(b"".join(
    (HERE / "static" / f).read_bytes() for f in ("app.js", "charts.js", "style.css", "index.html"))).hexdigest()[:10]
SESSION_DAYS = 30

ZERO_WIRE_RSS = "https://radar.cloudflare.com/zero-wire/rss"
KEV_JSON = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USN_JSON = "https://ubuntu.com/security/notices.json"
UBUNTU_CVE = "https://ubuntu.com/security/cves/{}.json"
EPSS = "https://api.first.org/data/v1/epss"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV = "https://api.osv.dev/v1/vulns/UBUNTU-{}"
UNRATED_RECHECK = 3 * 3600   # notice CVEs OSV has no Ubuntu rating for yet
TRACKER_NEW_DAYS = 30        # OSV-404 CVEs older than this skip the (hang-prone) Ubuntu tracker

KEV_WINDOW_DAYS = 45      # KEV additions shown as their own items
USN_WINDOW_DAYS = 21      # Ubuntu notices shown
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
NS = {"content": "http://purl.org/rss/1.0/modules/content/",
      "dc": "http://purl.org/dc/elements/1.1/"}
STATES = ("untriaged", "investigating", "not_affected", "patched")


def log(*args):
    print(*args, flush=True)


def now():
    return time.time()


# --- storage ---------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
  id TEXT PRIMARY KEY, source TEXT NOT NULL, title TEXT, link TEXT,
  published TEXT, updated TEXT, category TEXT, headline TEXT, summary TEXT,
  body TEXT, cves TEXT, tags TEXT, extra TEXT, fingerprint TEXT,
  first_seen REAL, changed_at REAL, active INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS cve (
  id TEXT PRIMARY KEY, epss REAL, epss_pct REAL, epss_at REAL,
  cvss REAL, severity TEXT, vector TEXT, nvd_at REAL,
  ubuntu_priority TEXT, ubuntu_status TEXT, ubuntu_at REAL);
CREATE TABLE IF NOT EXISTS kev (
  cve TEXT PRIMARY KEY, vendor TEXT, product TEXT, name TEXT, added TEXT,
  due TEXT, ransomware TEXT, description TEXT, action TEXT, cwes TEXT);
CREATE TABLE IF NOT EXISTS triage (
  item_id TEXT PRIMARY KEY, state TEXT, note TEXT, by TEXT, at REAL);
CREATE TABLE IF NOT EXISTS triage_log (
  item_id TEXT, state TEXT, note TEXT, by TEXT, at REAL);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, username TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS sources (
  name TEXT PRIMARY KEY, ok_at REAL, err_at REAL, error TEXT, count INTEGER);
"""


def db_open():
    STATE.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(STATE / "heads-up.db", isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    # With WAL, NORMAL syncs to disk at checkpoints instead of on every
    # commit: still crash-safe, far fewer waits on a slow disk.
    db.execute("PRAGMA synchronous=NORMAL")
    db.execute("PRAGMA busy_timeout=5000")
    # 0.3 sessions belonged to the shared password; accounts replace them.
    cols = [r[1] for r in db.execute("PRAGMA table_info(sessions)")]
    if cols and "username" not in cols:
        db.execute("DROP TABLE sessions")
    db.executescript(SCHEMA)
    if "cwes" not in [r[1] for r in db.execute("PRAGMA table_info(kev)")]:
        db.execute("ALTER TABLE kev ADD COLUMN cwes TEXT")
    db.executescript(C.RADAR_SCHEMA)
    X.migrate(db)
    MS.migrate(db)
    TN.migrate(db)
    FN.migrate(db)
    INV.migrate(db)
    VC.migrate(db)
    VM.migrate(db)
    VMSA.migrate(db)
    NJ.migrate(db)
    PX.migrate(db)
    CL.migrate(db)
    MK.migrate(db)
    SSVC.migrate(db)
    CC.migrate(db)
    return db


def source_ok(db, name, count):
    db.execute("INSERT INTO sources(name, ok_at, count, error) VALUES(?,?,?,NULL) "
               "ON CONFLICT(name) DO UPDATE SET ok_at=excluded.ok_at, count=excluded.count, error=NULL",
               (name, now(), count))


def source_err(db, name, error):
    # Some exceptions (a timeout, for one) have no message of their own.
    text = str(error) or type(error).__name__
    log(f"[{name}] {text}")
    db.execute("INSERT INTO sources(name, err_at, error) VALUES(?,?,?) "
               "ON CONFLICT(name) DO UPDATE SET err_at=excluded.err_at, error=excluded.error",
               (name, now(), text[:300]))


def upsert_item(db, item):
    """Insert or update one item; changed_at moves only when its fingerprint changes."""
    row = db.execute("SELECT fingerprint, first_seen, changed_at FROM items WHERE id=?",
                     (item["id"],)).fetchone()
    t = now()
    first_seen = row["first_seen"] if row else t
    changed_at = (row["changed_at"] if row and row["fingerprint"] == item["fingerprint"] else t)
    if row and row["fingerprint"] != item["fingerprint"]:
        log(f"updated: {item['id']}")
    db.execute(
        "INSERT OR REPLACE INTO items(id, source, title, link, published, updated, category, headline,"
        " summary, body, cves, tags, extra, fingerprint, first_seen, changed_at, active)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
        (item["id"], item["source"], item["title"], item["link"], item.get("published"),
         item.get("updated"), item.get("category"), item.get("headline"), item.get("summary"),
         item.get("body"), json.dumps(item.get("cves", [])), json.dumps(item.get("tags", [])),
         json.dumps(item.get("extra", {})), item["fingerprint"], first_seen, changed_at))


def retire_missing(db, source, keep_ids):
    marks = ",".join("?" * len(keep_ids)) or "''"
    db.execute(f"UPDATE items SET active=0 WHERE source=? AND id NOT IN ({marks})",
               (source, *keep_ids))


# --- HTML from feeds: keep a small safe subset -------------------------------

class Sanitizer(HTMLParser):
    ALLOWED = {"p", "strong", "b", "em", "i", "ul", "ol", "li", "a", "h2", "h3", "h4",
               "code", "pre", "time", "br", "blockquote", "table", "thead", "tbody",
               "tr", "th", "td"}
    DROP_CONTENT = {"script", "style", "iframe", "object", "svg", "noscript", "template"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in self.DROP_CONTENT:
            self.skip += 1
            return
        if self.skip or tag not in self.ALLOWED:
            return
        attrs = dict(attrs)
        extra = ""
        if tag == "a":
            href = attrs.get("href") or ""
            if href.startswith("/"):
                href = "https://radar.cloudflare.com" + href
            if not href.startswith(("https://", "http://")):
                return
            extra = f' href="{escape(href)}" target="_blank" rel="noopener noreferrer"'
        elif tag == "time" and attrs.get("datetime"):
            extra = f' datetime="{escape(attrs["datetime"])}"'
        self.out.append(f"<{tag}{extra}>")

    def handle_endtag(self, tag):
        if tag in self.DROP_CONTENT:
            self.skip = max(0, self.skip - 1)
            return
        if not self.skip and tag in self.ALLOWED and tag != "br":
            self.out.append(f"</{tag}>")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(escape(data))


def sanitize(markup):
    s = Sanitizer()
    s.feed(markup or "")
    s.close()
    return "".join(s.out)


def strip_tags(markup):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", markup or "")).strip()


# --- fetching -----------------------------------------------------------------

def kev_title(vendor, product):
    if product.lower().startswith(vendor.lower()):
        return product
    return f"{vendor} {product}".strip()


def nvd_score(cve):
    """(score, severity, vector) from one NVD record, newest CVSS version first."""
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        entries = sorted(metrics.get(key) or [], key=lambda m: m.get("type") != "Primary")
        if entries:
            d = entries[0]["cvssData"]
            return d.get("baseScore"), d.get("baseSeverity") or entries[0].get("baseSeverity"), d.get("vectorString")
    return None, None, None


class Fetcher:
    def __init__(self, db):
        self.db = db
        self.session = None
        self.nvd_last = 0.0
        self.ubuntu_failed = {}  # CVE -> when its tracker lookup last failed
        self.nvd_cache = {}      # CVE -> (when, answer), for searches
        self.lock = asyncio.Lock()
        self.last_run = {}
        self.after_refresh = None
        self.radar_token = lambda: None
        self.vulncheck_token = lambda: None
        self.watch_asns = lambda: []
        self.on_routing = None
        self.on_patch_tuesday = None
        self.on_truenas = None
        self.on_fortinet = None
        self.on_vmsa = None
        self.on_nodejs = None
        self.on_proxmox = None
        self.record_quietly = None
        self.rounds = 0

    async def get(self, url, *, params=None, as_json=False):
        for attempt in (1, 2):
            async with self.session.get(url, params=params) as r:
                if r.status == 200:
                    return await (r.json(content_type=None) if as_json else r.text())
                if r.status < 500 or attempt == 2:
                    raise RuntimeError(f"HTTP {r.status} from {url.split('?')[0]}")
            await asyncio.sleep(5)

    def due(self, name, every):
        return now() - self.last_run.get(name, 0) >= every

    async def run_forever(self):
        self.session = ClientSession(headers={"User-Agent": UA},
                                     timeout=ClientTimeout(total=60))
        while True:
            try:
                await self.refresh()
            except Exception as e:  # never let the loop die
                log(f"refresh failed: {e!r}")
            await asyncio.sleep(60)

    async def refresh(self, force=False):
        async with self.lock:
            jobs = [("zerowire", 30 * 60, self.zero_wire),
                    ("kev", 3 * 3600, self.kev),
                    ("ubuntu", 60 * 60, self.ubuntu),
                    ("exploits", 24 * 3600, self.exploits),
                    ("msrc", 6 * 3600, self.msrc),
                    ("vulncheck", 6 * 3600, self.vulncheck),
                    ("truenas", 6 * 3600, self.truenas),
                    ("fortinet", 6 * 3600, self.fortinet),
                    ("vmsa", 3 * 3600, self.vmsa),
                    ("nodejs", 3 * 3600, self.nodejs),
                    # before proxmox, whose advisories take their CVEs' scores from the records
                    ("cvelist", 3600, self.cvelist),
                    ("proxmox", 3 * 3600, self.proxmox),
                    ("makers", 3 * 3600, self.makers),
                    ("enrich", 60 * 60, self.enrich),
                    ("radar", 60 * 60, self.radar),
                    ("backup", 24 * 3600, self.backup),
                    # last, so it compares the sites with what this round just stored
                    ("selfcheck", 24 * 3600, self.selfcheck)]
            for name, every, job in jobs:
                if force or self.due(name, every):
                    self.last_run[name] = now()
                    try:
                        await job()
                    except Exception as e:
                        source_err(self.db, name, e)
                    # Check for alerts after every source, so a slow one
                    # (enrichment can take minutes) never delays them.
                    if self.after_refresh:
                        try:
                            await self.after_refresh()
                        except Exception as e:
                            log(f"after refresh: {e!r}")
            self.rounds += 1

    async def selfcheck(self):
        """Did the newest entries on each site make it in? Findings alert like a failing source."""
        findings, skipped = await SC.run(self.db, self.session, UBUNTU_RELEASES, TN.KEEP_SINCE, log=log)
        if findings:
            source_err(self.db, "selfcheck", "; ".join(findings))
        else:
            source_ok(self.db, "selfcheck", 10 - len(skipped))

    async def backup(self):
        kept = await asyncio.to_thread(BK.run, STATE / "heads-up.db", BACKUP_DIR)
        source_ok(self.db, "backup", kept)

    async def zero_wire(self):
        root = ET.fromstring(await self.get(ZERO_WIRE_RSS))
        with batch(self.db):
            ids, parsed = [], 0
            for it in root.iter("item"):
                link = it.findtext("link") or ""
                slug = link.rstrip("/").rsplit("/", 1)[-1]
                guid = it.findtext("guid") or slug
                raw = it.findtext("content:encoded", namespaces=NS) or ""
                cats = it.findall("category")
                category = next((c.text for c in cats if c.text in ("Needs attention", "Reference")), "")
                tags = [c.text for c in cats if c.get("domain")]
                # The briefing's own CVEs; older ones it only refers to ("an incomplete fix for
                # CVE-...", "the original php2shell CVEs") are kept apart, see cvetext.py.
                own, mentioned = CT.split(raw)
                cves = sorted({c.text for c in cats if c.text and CVE_RE.fullmatch(c.text)} | set(own))
                mentioned = sorted(set(mentioned) - set(cves))
                body = sanitize(raw)
                m = re.match(r"<p><strong>(.*?)</strong>.*?Last (?:checked|reviewed) <time datetime=\"([^\"]+)\"", body)
                headline, checked = (m.group(1), m.group(2)) if m else ("", "")
                parsed += bool(m)
                # Drop the status line from the body; the dashboard shows it itself.
                body = re.sub(r"^<p><strong>.*?</p>", "", body, count=1)
                chronology = re.findall(r"<li><time datetime=\"([^\"]+)\">.*?</time>:\s*(.*?)</li>",
                                        re.split(r"<h2>(?:What happened|Details)</h2>", body, maxsplit=1)[0])
                published = it.findtext("pubDate")
                try:
                    published = parsedate_to_datetime(published).date().isoformat()
                except (TypeError, ValueError):
                    pass
                item_id = f"zw:{slug}"
                ids.append(item_id)
                upsert_item(self.db, {
                    "id": item_id, "source": "zerowire", "title": it.findtext("title"), "link": link,
                    "published": published, "updated": checked or published, "category": category,
                    "headline": headline,
                    "summary": re.sub(rf"^{re.escape(headline)}\.\s*", "", strip_tags(it.findtext("description") or "")),
                    "body": body, "cves": cves, "tags": tags, "fingerprint": guid,
                    "extra": {"chronology": [{"date": d, "text": strip_tags(t)} for d, t in chronology][:8],
                              "author": it.findtext("dc:creator", namespaces=NS),
                              "mentioned": mentioned},
                })
            retire_missing(self.db, "zerowire", ids)
            source_ok(self.db, "zerowire", len(ids))
            if ids and not parsed:  # show it on the page instead of quietly losing the advice
                source_err(self.db, "zerowire", "Cloudflare's feed format changed: briefings have no status line we can read")

    async def kev(self):
        data = await self.get(KEV_JSON, as_json=True)
        vulns = data["vulnerabilities"]
        with batch(self.db):
            self.db.execute("DELETE FROM kev")
            self.db.executemany(
                "INSERT OR REPLACE INTO kev VALUES(?,?,?,?,?,?,?,?,?,?)",
                [(v["cveID"], v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"),
                  v.get("dateAdded"), v.get("dueDate"), v.get("knownRansomwareCampaignUse"),
                  v.get("shortDescription"), v.get("requiredAction"), json.dumps(v.get("cwes") or []))
                 for v in vulns])
            since = (datetime.now(timezone.utc) - timedelta(days=KEV_WINDOW_DAYS)).date().isoformat()
            ids = []
            for v in vulns:
                if (v.get("dateAdded") or "") < since:
                    continue
                item_id = f"kev:{v['cveID']}"
                ids.append(item_id)
                upsert_item(self.db, {
                    "id": item_id, "source": "kev",
                    "title": kev_title(v.get("vendorProject") or "", v.get("product") or ""),
                    "link": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
                    "published": v.get("dateAdded"), "updated": v.get("dateAdded"),
                    "category": "Known exploited", "headline": v.get("vulnerabilityName"),
                    "summary": v.get("shortDescription"), "cves": [v["cveID"]],
                    "tags": [t for t in ([v.get("vendorProject")] + (v.get("cwes") or [])) if t],
                    "fingerprint": f"{v.get('dateAdded')}|{v.get('dueDate')}|{v.get('knownRansomwareCampaignUse')}",
                    "extra": {"due": v.get("dueDate"), "ransomware": v.get("knownRansomwareCampaignUse"),
                              "action": v.get("requiredAction"),
                              "notes": [n.strip() for n in (v.get("notes") or "").split(";")
                                        if n.strip().startswith("https://")][:6]},
                })
            retire_missing(self.db, "kev", ids)
            source_ok(self.db, "kev", len(vulns))

    async def ubuntu(self):
        since = datetime.now(timezone.utc) - timedelta(days=USN_WINDOW_DAYS)
        notices, offset, complete = [], 0, False
        while offset < 600:  # the API returns at most 20 per page
            page = await self.get(USN_JSON, params={"limit": 20, "offset": offset,
                                                     "order": "newest"}, as_json=True)
            page_items = page.get("notices") or []
            notices += page_items
            if not page_items:
                break   # an empty page before the window's end: a hiccup, not the end
            if (page_items[-1].get("published") or "")[:10] < since.date().isoformat():
                complete = True
                break
            offset += 20
            await asyncio.sleep(1)
        if not notices:
            raise RuntimeError("Ubuntu returned no notices")
        with batch(self.db):
            ids = []
            for n in notices:
                if (n.get("published") or "")[:10] < since.date().isoformat():
                    continue
                releases = [r.get("codename") for r in n.get("releases") or []]
                if UBUNTU_RELEASES and not set(releases) & set(UBUNTU_RELEASES):
                    continue
                cves = n.get("cves_ids") or [c.get("id") for c in n.get("cves") or [] if isinstance(c, dict)]
                cves = [c for c in cves if CVE_RE.fullmatch(c or "")]
                item_id = f"usn:{n['id']}"
                ids.append(item_id)
                upsert_item(self.db, {
                    "id": item_id, "source": "ubuntu", "title": n.get("title"),
                    "link": f"https://ubuntu.com/security/notices/{n['id']}",
                    "published": (n.get("published") or "")[:10], "updated": (n.get("published") or "")[:10],
                    "category": "", "headline": n["id"], "summary": strip_tags(n.get("summary") or ""),
                    "body": sanitize("<p>" + escape(n.get("description") or "").replace("\n\n", "</p><p>") + "</p>"),
                    "cves": sorted(set(cves)), "tags": sorted(set(n.get("release_packages") or {}) & set(releases)),
                    "fingerprint": n.get("published") or n["id"],
                    "extra": {"releases": [r for r in releases if r in UBUNTU_RELEASES] or releases,
                              "packages": sorted({p.get("name") for ps in (n.get("release_packages") or {}).values()
                                                  for p in ps if p.get("name")})[:12],
                              "instructions": strip_tags(n.get("instructions") or "")[:400]},
                })
            # Only a full walk back to the window's start may hide notices; a short
            # answer would hide older ones until the next round, and bring them back as new.
            if complete:
                retire_missing(self.db, "ubuntu", ids)
            source_ok(self.db, "ubuntu", len(ids))

    async def vulncheck(self):
        token = self.vulncheck_token()
        if not token:
            return
        n = await VC.refresh(self.db, self.session, token)
        with batch(self.db):
            since = (datetime.now(timezone.utc) - timedelta(days=KEV_WINDOW_DAYS)).date().isoformat()
            cisa = {r[0] for r in self.db.execute("SELECT cve FROM kev")}
            ids = []
            for item in VC.items(self.db, since, cisa):
                ids.append(item["id"])
                upsert_item(self.db, item)
            retire_missing(self.db, "vulncheck", ids)
            source_ok(self.db, "vulncheck", n)

    def sync_ms_items(self):
        with batch(self.db):
            ids = []
            for item in MS.zero_day_items(self.db):
                ids.append(item["id"])
                upsert_item(self.db, item)
            retire_missing(self.db, "msrc", ids)

    async def msrc(self):
        n = await MS.refresh(self.db, self.session)
        self.sync_ms_items()
        # fix months for older Microsoft CVEs on the list (What we run: "patched through")
        await MS.lookup_old(self.db, self.session)
        source_ok(self.db, "msrc", n)
        if self.on_patch_tuesday:
            await self.on_patch_tuesday()

    async def truenas(self):
        n = await TN.refresh(self.db, self.session)
        with batch(self.db):
            ids = []
            for item in TN.items(self.db):
                ids.append(item["id"])
                upsert_item(self.db, item)
            retire_missing(self.db, "truenas", ids)
            source_ok(self.db, "truenas", n)
        if self.on_truenas:
            await self.on_truenas()

    async def fortinet(self):
        n = await FN.refresh(self.db, self.session)
        with batch(self.db):
            ids = []
            for item in FN.items(self.db):
                ids.append(item["id"])
                upsert_item(self.db, item)
            retire_missing(self.db, "fortinet", ids)
            source_ok(self.db, "fortinet", n)
        if self.on_fortinet:
            await self.on_fortinet()

    async def vmsa(self):
        n = await VMSA.refresh(self.db, self.session, log=log)
        with batch(self.db):
            ids = []
            for item in VMSA.items(self.db):
                ids.append(item["id"])
                upsert_item(self.db, item)
                # its CVEs get Broadcom's scores right away, before enrichment gets to them
                self.db.executemany("INSERT OR IGNORE INTO cve(id) VALUES(?)", [(c,) for c in item["cves"]])
            retire_missing(self.db, "vmsa", ids)
            source_ok(self.db, "vmsa", n)
        if self.on_vmsa:
            await self.on_vmsa()

    async def nodejs(self):
        n = await NJ.refresh(self.db, self.session, log=log)
        with batch(self.db):
            ids = []
            for item in NJ.items(self.db):
                ids.append(item["id"])
                upsert_item(self.db, item)
                # its CVEs get scores (NVD) and exploit checks like any other
                self.db.executemany("INSERT OR IGNORE INTO cve(id) VALUES(?)", [(c,) for c in item["cves"]])
            retire_missing(self.db, "nodejs", ids)
            source_ok(self.db, "nodejs", n)
        if self.on_nodejs:
            await self.on_nodejs()

    async def proxmox(self):
        fresh = not self.db.execute("SELECT 1 FROM proxmox LIMIT 1").fetchone()
        n = await PX.refresh(self.db, self.session)
        with batch(self.db):
            ids = []
            for item in PX.items(self.db):
                ids.append(item["id"])
                upsert_item(self.db, item)
                self.db.executemany("INSERT OR IGNORE INTO cve(id) VALUES(?)", [(c,) for c in item["cves"]])
            retire_missing(self.db, "proxmox", ids)
            source_ok(self.db, "proxmox", n)
        if fresh and self.record_quietly:   # weeks of advisories at once: on the page, not in chat
            await self.record_quietly()
        if self.on_proxmox:
            await self.on_proxmox()

    def sync_cve_records(self):
        """The CVE records and makers' advisories matching What we run, after new records or an edited list."""
        with batch(self.db):
            ids = []
            entries = INV.entries(self.db)
            for item in [*CL.items(self.db, entries), *MK.items(self.db, entries)]:
                ids.append(item["id"])
                upsert_item(self.db, item)
                self.db.executemany("INSERT OR IGNORE INTO cve(id) VALUES(?)", [(c,) for c in item["cves"]])
            retire_missing(self.db, "cverec", ids)
            retire_missing(self.db, "maker", ids)

    async def makers(self):
        n, new, problems = await MK.refresh(self.db, self.session, INV.entries(self.db))
        self.sync_cve_records()
        if new and self.record_quietly:     # weeks of a product's advisories at once aren't news
            await self.record_quietly()
        if problems:
            raise RuntimeError("; ".join(problems)[:300])
        source_ok(self.db, "makers", n)

    async def cvelist(self):
        n, catching_up = await CL.refresh(self.db, self.session, log=log)
        self.sync_cve_records()
        source_ok(self.db, "cvelist", n)
        if catching_up and self.record_quietly:   # weeks-old records arriving for the first time aren't news
            await self.record_quietly()

    async def exploits(self):
        n = await X.refresh_index(self.db, self.session)
        source_ok(self.db, "exploits", n)

    async def radar(self):
        token = self.radar_token()
        if not token:
            return
        errors = await C.radar_refresh(self.db, self.session, token, self.watch_asns())
        if len(errors) >= len(C.RADAR_QUERIES):
            raise RuntimeError(errors[0])
        for e in errors:
            log(f"[radar] {e}")
        source_ok(self.db, "radar", len(C.RADAR_QUERIES) - len(errors))
        if self.on_routing:
            await self.on_routing()

    async def enrich(self):
        rows = self.db.execute("SELECT source, title, tags, extra, cves FROM items WHERE active=1").fetchall()
        everything, detailed, briefed, scored, checked = set(), set(), set(), set(), set()
        # CVEs of items for products on What we run with a version: their CVE records
        # (affected versions) are read first
        versioned = INV.Matcher([e for e in INV.entries(self.db) if str(e.get("version") or "").strip()])
        ours, in_notices = set(), set()
        for r in rows:
            cves = json.loads(r["cves"] or "[]")
            everything.update(cves)
            if r["source"] == "ubuntu":
                in_notices.update(cves)
            # (CVE-record items came with their affected versions and score: nothing to look up)
            if versioned and r["source"] not in ("ubuntu", "cverec") and versioned.match(INV.product_text(
                    {"source": r["source"], "title": r["title"], "tags": json.loads(r["tags"] or "[]"),
                     "extra": json.loads(r["extra"] or "{}")})):
                ours.update(cves)
            if r["source"] in ("zerowire", "kev"):
                detailed.update(cves)
            if r["source"] == "zerowire":
                briefed.update(cves)
            if r["source"] in CC.SOURCES:  # the old-CVE check needs their publish dates
                checked.update(cves)
            # Everything but Ubuntu notices, which carry thousands of CVEs and Ubuntu's own priority.
            if r["source"] not in ("ubuntu", "cverec"):
                scored.update(cves)
        everything = sorted(everything)
        marks_all = ",".join("?" * len(everything)) or "''"
        marks_detailed = ",".join("?" * len(detailed)) or "''"
        with batch(self.db):
            self.db.executemany("INSERT OR IGNORE INTO cve(id) VALUES(?)", [(c,) for c in everything])
        # EPSS: cheap, batched, daily.
        stale = [r["id"] for r in self.db.execute(
            f"SELECT id FROM cve WHERE id IN ({marks_all})"
            " AND (epss_at IS NULL OR epss_at < ?)", (*everything, now() - 12 * 3600))]
        for i in range(0, len(stale), 80):
            chunk = stale[i:i + 80]
            data = await self.get(EPSS, params={"cve": ",".join(chunk)}, as_json=True)
            got = {d["cve"]: d for d in data.get("data") or []}
            with batch(self.db):
                self.db.executemany("UPDATE cve SET epss=?, epss_pct=?, epss_at=? WHERE id=?",
                                    [(float(got[c]["epss"]) if c in got else None,
                                      float(got[c]["percentile"]) if c in got else None, now(), c) for c in chunk])
        source_ok(self.db, "epss", len(everything))
        # Exploit-chance history and GitHub proof-of-concept repos, for the
        # CVEs in briefings and CISA items (not every CVE in an Ubuntu notice).
        try:
            await X.refresh_series(self.db, self.session, sorted(detailed))
            source_ok(self.db, "epss-history", len(detailed))
        except Exception as e:
            source_err(self.db, "epss-history", e)
        n = await X.refresh_poc(self.db, self.session, sorted(detailed), log)
        source_ok(self.db, "poc", n)
        try:
            await X.refresh_ms_poc(self.db, self.session, log)
            self.sync_ms_items()
        except Exception as e:
            source_err(self.db, "poc", e)
        # VMware fixed versions from the CVE records (What we run: vCenter / ESXi versions)
        try:
            await VM.lookup(self.db, self.session)
        except Exception as e:
            log(f"VMware CVE records: {e!r}")
        # CISA's SSVC rating (and publish date) from the CVE records: briefing, CISA and
        # old-CVE-check CVEs first, then the rest scored
        try:
            first = detailed | checked
            n = await SSVC.lookup(self.db, self.session, sorted(ours) + sorted(first - ours),
                                  sorted(scored - first - ours))
            source_ok(self.db, "ssvc", n)
        except Exception as e:
            source_err(self.db, "ssvc", e)
        # Ubuntu's priority for every CVE in a notice, via OSV (reliable, fast).
        # A CVE named in a Ubuntu notice is in Ubuntu: when OSV has no Ubuntu rating
        # for it yet (404 or no Ubuntu score), that is OSV lagging the notice, so look
        # again every few hours instead of weekly. Otherwise a new notice only shows up
        # (and alerts) when the weekly recheck finds its rating (USN-9784-1: 7 days late).
        marks = ",".join("?" * len(everything)) or "''"
        todo = [r["id"] for r in self.db.execute(
            f"SELECT id FROM cve WHERE id IN ({marks}) AND (ubuntu_at IS NULL OR ubuntu_at < ?)"
            " ORDER BY ubuntu_at IS NOT NULL, id DESC LIMIT 2500",
            (*everything, now() - 7 * 86400))]
        unrated = sorted(in_notices)
        marks_n = ",".join("?" * len(unrated)) or "''"
        todo += [r["id"] for r in self.db.execute(
            f"SELECT id FROM cve WHERE id IN ({marks_n}) AND ubuntu_at >= ? AND ubuntu_at < ?"
            " AND (ubuntu_priority IS NULL OR ubuntu_priority = 'not-in-ubuntu') LIMIT 500",
            (*unrated, now() - 7 * 86400, now() - UNRATED_RECHECK))]
        sem = asyncio.Semaphore(8)

        async def one(c):
            async with sem:
                return c, await self.osv_priority(c)
        results = await asyncio.gather(*(one(c) for c in todo if c not in detailed))
        with batch(self.db):
            self.db.executemany("UPDATE cve SET ubuntu_priority=?, ubuntu_at=? WHERE id=?",
                                [(prio, now(), c) for c, prio in results if prio is not False])
        if todo:
            source_ok(self.db, "osv", len(todo))
        # NVD: per CVE. It allows 5 requests / 30 s without a key, so space them
        # out, a batch per round, CVEs never looked up first.
        marks_scored = ",".join("?" * len(scored)) or "''"
        todo = [r["id"] for r in self.db.execute(
            f"SELECT id FROM cve WHERE id IN ({marks_scored})"
            " AND (nvd_at IS NULL OR nvd_at < ?) ORDER BY nvd_at IS NOT NULL, id DESC LIMIT 40",
            (*sorted(scored), now() - 24 * 3600))]
        for c in todo:
            await self.nvd_one(c)
        # Ubuntu tracker: only for briefings and KEV items.
        # The tracker hangs on some CVEs while answering others at once, so a CVE
        # that failed goes to the back of the queue and can't block the rest.
        # Briefings come first, then CVEs never looked up, then the stalest.
        stale = self.db.execute(
            f"SELECT id, ubuntu_at, ubuntu_priority FROM cve WHERE id IN ({marks_detailed})"
            " AND (ubuntu_at IS NULL OR ubuntu_at < ?)",
            (*sorted(detailed), now() - 6 * 3600)).fetchall()
        # Old CVEs Ubuntu doesn't ship: weekly is enough (they used to be retried every 6 h)
        published = SSVC.published_dates(self.db, [r["id"] for r in stale])
        stale = [r for r in stale if not (
            r["ubuntu_priority"] == "not-in-ubuntu" and r["id"] not in in_notices
            and is_old(published.get(r["id"])) and r["ubuntu_at"] > now() - 7 * 86400)]
        stale.sort(key=lambda r: (self.ubuntu_failed.get(r["id"], 0), r["id"] not in briefed,
                                  r["ubuntu_at"] is not None, r["ubuntu_at"] or 0))
        failures = 0
        for r in stale[:60]:
            c = r["id"]
            if await self.ubuntu_one(c, in_notice=c in in_notices):
                self.ubuntu_failed.pop(c, None)
                failures = 0
            else:
                self.ubuntu_failed[c] = now()
                failures += 1
            if failures >= 10:  # that many in a row: the tracker itself is down
                log("[ubuntu-cve] tracker is failing; trying again next round")
                break
            await asyncio.sleep(1)
        # a finished round clears an old enrich error (one from November stayed for weeks)
        source_ok(self.db, "enrich", len(everything))

    async def nvd_one(self, cve_id):
        wait = self.nvd_last + 7 - now()
        if wait > 0:
            await asyncio.sleep(wait)
        self.nvd_last = now()
        try:
            data = await self.get(NVD, params={"cveId": cve_id}, as_json=True)
        except Exception as e:
            source_err(self.db, "nvd", e)
            return
        score = severity = vector = None
        for v in data.get("vulnerabilities") or []:
            score, severity, vector = nvd_score(v["cve"])
        self.db.execute("UPDATE cve SET cvss=?, severity=?, vector=?, nvd_at=? WHERE id=?",
                        (score, severity, vector, now(), cve_id))
        source_ok(self.db, "nvd", 1)

    async def nvd_lookup(self, cve_id):
        """A CVE someone searched for that Heads Up has never seen. Shares NVD's
        rate limit with nvd_one; an answer is remembered for an hour."""
        cached = self.nvd_cache.get(cve_id)
        if cached and now() - cached[0] < 3600:
            return cached[1]
        if not self.session:
            return {"error": "Heads Up is still starting"}
        slot = max(now(), self.nvd_last + 7)
        if slot - now() > 20:
            return {"error": "NVD is busy, try again in a moment"}
        self.nvd_last = slot
        await asyncio.sleep(max(0, slot - now()))
        try:
            data = await asyncio.wait_for(self.get(NVD, params={"cveId": cve_id}, as_json=True), 20)
        except Exception as e:
            return {"error": f"NVD could not be reached ({str(e) or type(e).__name__})"}
        answer = {"found": False}
        for v in data.get("vulnerabilities") or []:
            c = v["cve"]
            score, severity, _ = nvd_score(c)
            answer = {"found": True, "cvss": score, "severity": severity, "published": (c.get("published") or "")[:10],
                      "description": next((d["value"] for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")[:400]}
        if len(self.nvd_cache) >= 500:
            self.nvd_cache.clear()
        self.nvd_cache[cve_id] = (now(), answer)
        return answer

    async def osv_priority(self, cve_id):
        try:
            async with self.session.get(OSV.format(cve_id)) as r:
                if r.status == 404:
                    prio = "not-in-ubuntu"
                elif r.status != 200:
                    return False
                else:
                    d = await r.json(content_type=None)
                    prio = next((s["score"] for s in d.get("severity") or [] if s.get("type") == "Ubuntu"), None)
        except Exception as e:
            log(f"[osv] {cve_id}: {e!r}")
            return False
        return prio

    async def ubuntu_one(self, cve_id, in_notice=False):
        """True when OSV or the tracker answered (found or not), False when both failed.
        OSV's UBUNTU- record answers fast and reliably for every CVE Ubuntu has triaged; the
        tracker (which often hangs) is only asked for the rest: new CVEs still "needs-triage"
        aren't in OSV yet. A CVE OSV doesn't know that was published over a month ago (and
        isn't in a Ubuntu notice, which would mean OSV is just lagging) is one Ubuntu doesn't
        ship: the tracker isn't asked (it hung on FortiWeb, Veeam, Drupal... every round)."""
        osv_404 = False
        try:
            async with self.session.get(OSV.format(cve_id), timeout=ClientTimeout(total=15)) as r:
                osv_404 = r.status == 404
                d = await r.json(content_type=None) if r.status == 200 else None
        except Exception:
            d = None
        if d and d.get("affected"):
            status = osv_ubuntu_status(d, UBUNTU_RELEASES)
            prio = next((x["score"] for x in d.get("severity") or [] if x.get("type") == "Ubuntu"), None)
            self.db.execute("UPDATE cve SET ubuntu_priority=COALESCE(?, ubuntu_priority), ubuntu_status=?, ubuntu_at=?"
                            " WHERE id=?", (prio, json.dumps(status[:6]), now(), cve_id))
            source_ok(self.db, "ubuntu-cve", 1)
            return True
        if osv_404 and not in_notice and is_old(SSVC.published_dates(self.db, [cve_id]).get(cve_id)):
            self.db.execute("UPDATE cve SET ubuntu_priority='not-in-ubuntu', ubuntu_status='[]',"
                            " ubuntu_at=? WHERE id=?", (now(), cve_id))
            return True
        try:
            async with self.session.get(UBUNTU_CVE.format(cve_id), timeout=ClientTimeout(total=20)) as r:
                if r.status == 404:
                    self.db.execute("UPDATE cve SET ubuntu_priority='not-in-ubuntu', ubuntu_status='[]',"
                                    " ubuntu_at=? WHERE id=?", (now(), cve_id))
                    return True
                if r.status != 200:
                    raise RuntimeError(f"HTTP {r.status} for {cve_id}")
                d = await r.json(content_type=None)
        except Exception as e:
            source_err(self.db, "ubuntu-cve", f"{cve_id}: {str(e) or type(e).__name__}")
            return False
        status = []
        for p in d.get("packages") or []:
            per = {s["release_codename"]: s["status"] for s in p.get("statuses") or []
                   if s.get("release_codename") in UBUNTU_RELEASES}
            if any(v not in ("DNE", "not-affected") for v in per.values()):
                status.append({"package": p["name"], "releases": per})
        self.db.execute("UPDATE cve SET ubuntu_priority=?, ubuntu_status=?, ubuntu_at=? WHERE id=?",
                        (d.get("priority"), json.dumps(status[:6]), now(), cve_id))
        source_ok(self.db, "ubuntu-cve", 1)
        return True


def is_old(published, days=TRACKER_NEW_DAYS):
    """A CVE record's publish date (YYYY-MM-DD) more than `days` ago. Unknown = not old."""
    try:
        return datetime.strptime(published[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp() \
            < now() - days * 86400
    except (TypeError, ValueError):
        return False


def osv_ubuntu_status(d, releases):
    """An OSV UBUNTU- record -> [{package, releases: {codename: released|needed}}] like the
    tracker's: "Ubuntu:24.04:LTS" and "Ubuntu:Pro:24.04:LTS" are both noble (a fix in Ubuntu Pro
    counts as released, as the tracker says); a release with a "fixed" event is released, one
    without is needed. Releases Heads Up doesn't report on, or doesn't know, are left out."""
    per_pkg = {}
    for a in d.get("affected") or []:
        pkg = (a.get("package") or {})
        m = re.match(r"Ubuntu:(?:Pro:)?(\d\d\.\d\d)", pkg.get("ecosystem") or "")
        code = V.UBUNTU_CODENAMES.get(m[1]) if m else None
        if not code or code not in releases or not pkg.get("name"):
            continue
        fixed = any("fixed" in e for rg in a.get("ranges") or [] for e in rg.get("events") or [])
        rels = per_pkg.setdefault(pkg["name"], {})
        if fixed or rels.get(code) != "released":
            rels[code] = "released" if fixed else rels.get(code, "needed")
    return [{"package": p, "releases": r} for p, r in per_pkg.items()]


# --- auth ---------------------------------------------------------------------

def read_admin_hash():
    if DEV:
        return os.environ.get("HU_DEV_ADMIN_HASH", "")
    try:
        return (CREDS / "admin-hash").read_text().strip()
    except OSError:
        return ""


def session_user(request):
    """The signed-in user (dict with username, name, role) or None."""
    token = request.cookies.get(COOKIE)
    if not token:
        return None
    row = request.app["db"].execute(
        "SELECT u.username, u.name, u.role FROM sessions s JOIN users u ON u.username = s.username"
        " WHERE s.token_hash=? AND s.expires>? AND u.disabled=0",
        (hashlib.sha256(token.encode()).hexdigest(), now())).fetchone()
    return dict(row) if row else None


def need_user(request):
    user = session_user(request)
    if not user:
        raise web.HTTPUnauthorized(text="Sign in first")
    return user


def need_admin(request):
    user = need_user(request)
    if user["role"] != "admin":
        raise web.HTTPForbidden(text="Only admins can do that")
    return user


# --- web ------------------------------------------------------------------------

# Everything else under /api/ needs a signed-in user: the list says what we run
# and what isn't patched yet, which is a map for anyone on the network.
OPEN_API = {"/api/login", "/api/logout", "/api/health"}

SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                "script-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                                "form-action 'self'"),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "X-Frame-Options": "DENY",
}


@web.middleware
async def guard(request, handler):
    if request.method == "POST":
        site = request.headers.get("Sec-Fetch-Site")
        origin = request.headers.get("Origin")
        ok = site in ("same-origin", "none") if site is not None else \
            origin is not None and origin.split("://", 1)[-1] == request.host
        if not ok:
            raise web.HTTPForbidden(text="Bad origin")
    if request.path.startswith("/api/") and request.path not in OPEN_API:
        request["user"] = need_user(request)
    resp = await handler(request)
    for k, v in SECURITY_HEADERS.items():
        resp.headers.setdefault(k, v)
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    elif request.path == "/" or request.path.startswith("/static/"):
        # Re-check with the server every time (cheap: ETag), so a deploy never
        # leaves a browser running an old script against a new page.
        resp.headers["Cache-Control"] = "no-cache"
    return resp


RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "negligible": 0}


def item_row(r, cves, triage):
    category = r["category"]
    if r["source"] == "ubuntu":
        levels = [cves.get(c, {}).get("ubuntuPriority") for c in json.loads(r["cves"] or "[]")]
        category = max(levels, key=lambda p: RANK.get(p, -1), default="") if levels else ""
        category = category if category in RANK else ""
    return {
        "id": r["id"], "source": r["source"], "title": r["title"], "link": r["link"],
        "published": r["published"], "updated": r["updated"], "category": category,
        "headline": r["headline"], "summary": r["summary"], "body": r["body"],
        "cves": [cves.get(c, {"id": c}) for c in json.loads(r["cves"] or "[]")],
        "tags": json.loads(r["tags"] or "[]"), "extra": json.loads(r["extra"] or "{}"),
        "firstSeen": r["first_seen"], "changedAt": r["changed_at"],
        "triage": triage.get(r["id"]),
    }


def use_vendor_score(cve, info, vendor):
    """NVD's score wins; until it has one, the vendor's own."""
    if cve["cvss"] is None and info.get("cvss") is not None:
        cve["cvss"], cve["cvssFrom"] = info["cvss"], vendor


def build_state(db, inventory=None):
    """inventory: the "what we run" entries to match (default: the saved list)."""
    # The stored CVE-record items are the saved list's; a draft entry gets its own.
    draft = [*CL.items(db, inventory), *MK.items(db, inventory)] if inventory is not None else []
    kev = {r["cve"]: dict(r) for r in db.execute("SELECT cve, added, due, ransomware FROM kev")}
    cves = {}
    for r in db.execute("SELECT * FROM cve"):
        cves[r["id"]] = {
            "id": r["id"], "epss": r["epss"], "epssPct": r["epss_pct"], "cvss": r["cvss"],
            "severity": r["severity"], "vector": r["vector"],
            "ubuntuPriority": r["ubuntu_priority"],
            "ubuntu": json.loads(r["ubuntu_status"]) if r["ubuntu_status"] else None,
            "kev": kev.get(r["id"]),
            "epssSeries": json.loads(r["epss_series"]) if r["epss_series"] else None,
            "poc": json.loads(r["poc"]) if r["poc"] is not None else None,
        }
    for c in {c for it in draft for c in it["cves"]} - set(cves):
        cves[c] = {"id": c, "epss": None, "epssPct": None, "cvss": None, "severity": None, "vector": None,
                   "ubuntuPriority": None, "ubuntu": None, "kev": kev.get(c), "epssSeries": None, "poc": None}
    for cve_id, info in MS.cve_info(db, cves).items():
        cves[cve_id]["msrc"] = info
        use_vendor_score(cves[cve_id], info, "Microsoft")
    for cve_id, fix in MS.fix_months(db, cves).items():
        cves[cve_id]["msFix"] = fix
    for cve_id, rs in VM.cve_ranges(db, cves).items():
        cves[cve_id]["vmware"] = rs
    # Broadcom's advisory comes first and is kept current; it wins over the CVE record
    for cve_id, rs in VMSA.cve_ranges(db, cves).items():
        cves[cve_id]["vmware"] = rs
    for cve_id, info in VMSA.cve_info(db, cves).items():
        cves[cve_id]["vmsa"] = info
        use_vendor_score(cves[cve_id], info, "Broadcom")
    for cve_id, info in NJ.cve_info(db, cves).items():
        cves[cve_id]["nodejs"] = info
    for cve_id, s in SSVC.cve_info(db, cves).items():
        cves[cve_id]["ssvc"] = s
    for cve_id, d in SSVC.published_dates(db, cves).items():
        cves[cve_id]["published"] = d
    for cve_id, a in SSVC.affected(db, cves).items():
        cves[cve_id]["record"] = a
    for cve_id, info in FN.cve_info(db, cves).items():
        cves[cve_id]["fortinet"] = info
        use_vendor_score(cves[cve_id], info, "Fortinet")
    for cve_id, info in TN.cve_info(db, cves).items():
        cves[cve_id]["truenas"] = info
    for cve_id, info in CL.cve_info(db, cves).items():   # what the lookups above don't have (yet)
        c = cves[cve_id]
        use_vendor_score(c, info, "the CVE record")
        c.setdefault("published", info["published"])
        c.setdefault("record", info["affected"])
        if info["ssvc"]:
            c.setdefault("ssvc", info["ssvc"])
    for cve_id, info in VC.cve_info(db, cves).items():
        cves[cve_id]["vulncheck"] = info
    for cve_id, ex in X.exploit_rows(db, cves).items():
        cves[cve_id]["edb"] = ex["edb"][:5]
        cves[cve_id]["msf"] = ex["msf"][:5]
    triage = {r["item_id"]: {"state": r["state"], "note": r["note"], "by": r["by"], "at": r["at"]}
              for r in db.execute("SELECT * FROM triage")}
    items = [item_row(r, cves, triage) for r in
             db.execute("SELECT * FROM items WHERE active=1 ORDER BY updated DESC, published DESC")]
    if inventory is not None:
        items = [i for i in items if i["source"] not in ("cverec", "maker")]
        items += [{**it, "cves": [cves[c] for c in it["cves"]], "body": None, "firstSeen": 0, "changedAt": 0,
                   "triage": triage.get(it["id"])} for it in draft]
    sources = {r["name"]: dict(r) for r in db.execute("SELECT * FROM sources")}
    return {"items": items, "sources": sources, "kevTotal": len(kev),
            "vulns": V.build(items, UBUNTU_RELEASES, INV.entries(db) if inventory is None else inventory),
            "cveChecks": CC.find(items, CC.ok_keys(db))}


async def api_state(request):
    state = build_state(request.app["db"])
    user = session_user(request)
    return compressed(request, {
        "version": VERSION, "now": now(), "user": user,
        "canSignIn": request.app["users"].count() > 0, "releases": UBUNTU_RELEASES,
        "fortinetProducts": FN.PRODUCTS,
        "inventoryCount": request.app["db"].execute("SELECT COUNT(*) FROM inventory").fetchone()[0],
        # entries with a warning or error, for the count on the What we run button (signed in only)
        "inventoryProblems": inventory_problems(request.app["db"]) if user else 0,
        "webhooksAvailable": request.app["hooks"].box is not None,
        **state,
    })


async def api_health(request):
    """For the watchdog or an outside monitor: small, and touches the database.
    Open without signing in, so it says nothing but whether fetching runs."""
    request.app["db"].execute("SELECT 1").fetchone()
    return web.json_response({"ok": True,
                              "lastFetch": max(request.app["fetcher"].last_run.values(), default=None)})


async def api_search(request):
    q = request.query.get("q", "").strip()[:120]
    if len(q) < 2:
        return web.json_response({"results": [], "total": 0, "onMain": False})
    found = SR.search(request.app["db"], q)
    # A full CVE number Heads Up knows nothing about: ask NVD.
    if SR.CVE_ID.fullmatch(q) and not found["results"] and not found["onMain"]:
        found["nvd"] = {"id": q.upper(), **await request.app["fetcher"].nvd_lookup(q.upper())}
    return compressed(request, found)


def compressed(request, payload):
    # zlib_executor_size: compress big bodies in a worker thread, not on the event loop
    resp = web.Response(text=json.dumps(payload), content_type="application/json", zlib_executor_size=32768)
    if "gzip" in request.headers.get("Accept-Encoding", ""):
        resp.enable_compression()
    return resp


async def announce_patch_tuesday(app):
    """Tell webhooks once when a new month's Microsoft updates appear."""
    db = app["db"]
    latest = next(iter(MS.summary(db)), None)
    if not latest:
        return
    row = db.execute("SELECT value FROM meta WHERE key='msrc_announced'").fetchone()
    db.execute("INSERT OR REPLACE INTO meta VALUES('msrc_announced', ?)", (latest["release"],))
    if row is None or row[0] == latest["release"]:
        return  # first run records what's already out; same month: nothing new
    log(f"alerts: patch tuesday {latest['release']}")
    await app["hooks"].send_note("patch", f"Microsoft {latest['label']} security updates", (
        f"{latest['total']} fixes: {latest['critical']} critical, {latest['exploited']} already exploited, "
        f"{latest['disclosed']} publicly disclosed, {latest['likely']} rated exploitation more likely."),
        [("Exploited (zero-days)", str(latest["exploited"])), ("Critical", str(latest["critical"])),
         ("Publicly disclosed", str(latest["disclosed"])), ("Patch first", ", ".join(f["cve"] for f in latest["first"][:5]) or "–")],
        f"{app['hooks'].base_url}/")


async def announce_truenas(app):
    """Tell webhooks once about each new TrueNAS advisory or impact statement."""
    db = app["db"]
    rows = [dict(r) for r in db.execute("SELECT * FROM truenas ORDER BY published DESC")]
    row = db.execute("SELECT value FROM meta WHERE key='truenas_seen'").fetchone()
    seen = set(json.loads(row[0])) if row else None
    db.execute("INSERT OR REPLACE INTO meta VALUES('truenas_seen', ?)",
               (json.dumps(sorted({r["id"] for r in rows} | (seen or set()))),))
    if seen is None:
        return  # first run records what's already published
    for r in [r for r in rows if r["id"] not in seen][:5]:
        log(f"alerts: truenas {r['id']}")
        facts = [("TrueNAS rating", r["rating"] or "–")]
        if r["upstream"]:
            facts.append(("Upstream rating", TN.shorten(r["upstream"], 120)))
        if r["fixed_in"]:
            facts.append(("Fixed in", r["fixed_in"]))
        if r["cves"]:
            facts.append(("CVEs", r["cves"].replace(",", ", ")))
        body = " ".join(x for x in (r["impact"], r["todo"] or r["summary"]) if x)
        await app["hooks"].send_note("truenas", f"TrueNAS: {r['title']}", TN.shorten(body, 600), facts, r["link"])


async def announce_vmsa(app):
    """One webhook note per new VMware security advisory (VMSA) from Broadcom."""
    db = app["db"]
    rows = list(db.execute("SELECT * FROM vmsa ORDER BY published DESC"))
    row = db.execute("SELECT value FROM meta WHERE key='vmsa_seen'").fetchone()
    seen = set(json.loads(row[0])) if row else None
    db.execute("INSERT OR REPLACE INTO meta VALUES('vmsa_seen', ?)",
               (json.dumps(sorted({r["id"] for r in rows} | (seen or set()))),))
    if seen is None:
        return  # first run records what's already published
    for r in rows:
        if r["id"] in seen:
            continue
        x = VMSA.info(r)
        log(f"alerts: vmsa {x['id']}")
        top = sorted([s for s in x["sections"] if s["cvss"] is not None], key=lambda s: -s["cvss"])[:5]
        body = "; ".join(f"{s['title']} ({s['cvss']:.1f})" for s in top) or x["title"]
        mine = INV.Matcher(INV.entries(db)).match(" | ".join(["VMware", *x["products"]]))
        facts = [("Severity", x["severity"] or "–"),
                 ("Highest CVSS", f"{x['cvss']:.1f}" if x["cvss"] is not None else "–"),
                 ("CVEs", str(len(json.loads(r["cves"] or "[]"))))]
        if mine:
            facts.append(("You run", ", ".join(mine)))
        if x["exploited"]:
            facts.append(("Exploited", "Broadcom says it is exploited in the wild"))
        flag = "EXPLOITED · " if x["exploited"] else ""
        await app["hooks"].send_note("vmware", f"{flag}VMware {x['rev']}: {x['title']}",
                                     TN.shorten(body, 600), facts, x["link"])


async def announce_nodejs(app):
    """One webhook note when the Node.js project announces security releases, and one when they're out."""
    db = app["db"]
    sched = NJ.schedule(db)
    rows = [NJ.info(r, sched) for r in db.execute("SELECT * FROM nodejs ORDER BY published DESC")]
    row = db.execute("SELECT value FROM meta WHERE key='nodejs_seen'").fetchone()
    seen = set(json.loads(row[0])) if row else None
    keys = {f"{x['id']}:{x['status']}" for x in rows}
    db.execute("INSERT OR REPLACE INTO meta VALUES('nodejs_seen', ?)", (json.dumps(sorted(keys | (seen or set()))),))
    if seen is None:
        return  # first run records what's already published
    entries = [e for e in INV.entries(db) if NJ.is_node(e)]
    for x in rows:
        key = f"{x['id']}:{x['status']}"
        if key in seen:
            continue
        log(f"alerts: nodejs {key}")
        counts = NJ.counts_text(x["counts"])
        facts = [("Highest severity", (x["highest"] or "–").title()),
                 ("Release lines", ", ".join(f"{m}.x" for m in x["lines"]) or "–")]
        if counts:
            facts.append(("Issues", counts))
        if x["fixes"]:
            facts.append(("Fixed in", ", ".join(x["fixes"].values())))
        if entries:
            notes = [n for e in entries for n in NJ.check(e, x)]
            said = {"fixed": "already fixed", "notaffected": "not affected", "upgrade": "upgrade to {fix}",
                    "line": "check it's on {fix} or later", "due": "fix due {fix}",
                    "affectedline": "end-of-life, no fix", "noversion": "no version entered", "unlisted": "not listed"}
            facts.append(("You run", "; ".join(
                f"{n['product']}{' ' + n['version'] if n.get('version') else ''}: "
                + said.get(n["state"], n["state"]).format(fix=n.get("fix") or "") for n in notes)))
        await app["hooks"].send_note("nodejs", NJ.title_of(x), TN.shorten(NJ.summary_of(x), 600), facts, x["link"])


async def announce_proxmox(app):
    """One webhook note per batch of new Proxmox VE advisories."""
    db = app["db"]
    rows = PX.advisories(db)
    row = db.execute("SELECT value FROM meta WHERE key='proxmox_seen'").fetchone()
    seen = set(json.loads(row[0])) if row else None
    db.execute("INSERT OR REPLACE INTO meta VALUES('proxmox_seen', ?)",
               (json.dumps(sorted({a["id"] for a in rows} | (seen or set()))),))
    if seen is None:
        return  # first run records what's already published
    new = [a for a in rows if a["id"] not in seen]
    if not new:
        return
    log("alerts: proxmox " + ", ".join(a["id"] for a in new))
    new.sort(key=lambda a: not a["serious"])
    fixes = list(dict.fromkeys(f"{f['package']} {f['version']}" for a in new for f in a["fixes"]))
    title = f"Proxmox VE: {new[0]['title']}" if len(new) == 1 else f"Proxmox VE: {len(new)} new security advisories"
    body = new[0]["details"] if len(new) == 1 else "; ".join(a["title"] for a in new)
    await app["hooks"].send_note("proxmox", title, TN.shorten(body, 600), [
        ("Fixed in", TN.shorten(", ".join(fixes), 300) or "–"), ("Advisories", ", ".join(a["id"] for a in new[:6])),
        ("CVEs", ", ".join(sorted({c for a in new for c in a["cves"]})[:8]) or "none named")],
        new[0]["link"] if len(new) == 1 else f"{app['hooks'].base_url}/")


async def announce_fortinet(app):
    """One webhook note per batch of new Fortinet advisories for your products (or exploited ones)."""
    db = app["db"]
    rows = [r for r in db.execute("SELECT * FROM fortinet ORDER BY cvss DESC") if FN.relevant(r)]
    row = db.execute("SELECT value FROM meta WHERE key='fortinet_seen'").fetchone()
    seen = set(json.loads(row[0])) if row else None
    db.execute("INSERT OR REPLACE INTO meta VALUES('fortinet_seen', ?)",
               (json.dumps(sorted({r["id"] for r in rows} | (seen or set()))),))
    if seen is None:
        return  # first run records what's already published
    new = [FN.info(r) for r in rows if r["id"] not in seen]
    if not new:
        return
    log("alerts: fortinet " + ", ".join(x["id"] for x in new))
    lines = []
    for x in new[:8]:
        score = f"CVSS {x['cvss']:.1f}" if x["cvss"] is not None else "unscored"
        flag = "EXPLOITED · " if x["exploited"] else ""
        fix = f" Fix: {x['fixes'][0]}." if x["fixes"] else ""
        mine = "" if x["yours"] else " (not one of your products)"
        lines.append(f"{flag}{', '.join(x['yours'] or x['products'])}{mine} · {score}: {x['title']}.{fix}")
    more = f" (+{len(new) - 8} more in Heads Up)" if len(new) > 8 else ""
    exploited = sum(x["exploited"] for x in new)
    mine = sum(bool(x["yours"]) for x in new)
    title = f"Fortinet: {mine} new advisor{'y' if mine == 1 else 'ies'} for your products" if mine else "Fortinet:"
    if exploited:
        title += f"{',' if mine else ''} {exploited} exploited in the wild"
    await app["hooks"].send_note("fortinet", title, " ".join(lines) + more,
                                 [("Highest CVSS", f"{max((x['cvss'] or 0) for x in new):.1f}"),
                                  ("Advisories", ", ".join(x["id"] for x in new[:6]))],
                                 new[0]["link"] if len(new) == 1 else f"{app['hooks'].base_url}/")


async def notify_changes(app):
    hooks = app["hooks"]
    # On a fresh install, the whole first round only records what exists, so
    # sources arriving one after another don't look like a flood of news.
    record_only = app["fresh"] and app["fetcher"].rounds == 0
    events = hooks.detect(build_state(app["db"])["vulns"], record_only=record_only)
    if events:
        log("alerts: " + ", ".join(f"{e}:{v['id']}" for e, v, _ in events))
    await hooks.send(events)
    await check_sources(app)


async def record_quietly(app):
    """Older records arriving all at once (a new source catching up): no "Patch soon" flood,
    but something you run that is being exploited is still said."""
    record_only = app["fresh"] and app["fetcher"].rounds == 0
    events = [e for e in app["hooks"].detect(build_state(app["db"])["vulns"], record_only=record_only) if e[0] == "act"]
    if events:
        log("alerts: " + ", ".join(f"{e}:{v['id']}" for e, v, _ in events))
        await app["hooks"].send(events)


async def check_sources(app):
    """Say so when a source keeps failing or goes quiet, and when it recovers."""
    if app["fetcher"].rounds == 0:  # the first round after a start is still filling in
        return
    note = H.message(*H.update(app["db"], now()))
    if note:
        log(f"sources: {note[0]}")
        await app["hooks"].send_note("source", note[0], note[1], [], f"{app['hooks'].base_url}/")


def background(app, coro):
    task = asyncio.get_running_loop().create_task(coro)
    app["tasks"].add(task)
    task.add_done_callback(app["tasks"].discard)


async def api_webhooks(request):
    need_admin(request)
    hooks = request.app["hooks"]
    return web.json_response({"available": hooks.box is not None, "kinds": W.KINDS, "events": W.EVENTS,
                              "defaultEvents": W.DEFAULT_EVENTS, "webhooks": hooks.list()})


async def api_webhook_save(request):
    user = need_admin(request)
    try:
        wid = request.app["hooks"].save(await request.json(), user["name"])
    except ValueError as e:
        return web.json_response({"error": str(e)}, status=400)
    return web.json_response({"id": wid})


async def api_webhook_delete(request):
    user = need_admin(request)
    request.app["hooks"].delete(str((await request.json()).get("id") or ""), user["name"])
    return web.json_response({})


async def api_webhook_test(request):
    need_admin(request)
    try:
        ok, detail = await request.app["hooks"].test(str((await request.json()).get("id") or ""))
    except ValueError as e:
        return web.json_response({"error": str(e)}, status=400)
    return web.json_response({"ok": ok, "detail": detail})


async def api_inventory(request):
    user = need_user(request)
    db = request.app["db"]
    items = [dict(r, tags=json.loads(r["tags"] or "[]"), extra=json.loads(r["extra"] or "{}"))
             for r in db.execute("SELECT source, title, tags, extra FROM items WHERE active=1")]
    counts = {}
    for v in build_state(db)["vulns"]:
        for name in v["ours"]:
            counts[name] = counts.get(name, 0) + (v["group"] != "done")
    entries = INV.entries(db)
    checks = IC.all_checks(db, entries)
    return web.json_response({"entries": entries, "counts": counts, "canEdit": user["role"] == "admin",
                              "suggestions": INV.suggestions(items), "checks": checks,
                              "coverage": {e["id"]: c for e, c in zip(entries, COV.coverage(db, entries))},
                              "problems": IC.problems(checks)})


def inventory_problems(db):
    try:
        return IC.problems(IC.all_checks(db, INV.entries(db)))
    except Exception as e:   # the checks are advice; never let them break the page
        log(f"inventory checks failed: {e!r}")
        return 0


def draft_findings(db, body):
    """The checks for an entry as typed in the form (the same cleaning as INV.save)."""
    raw = body.get("terms")
    terms = [INV.clean(t, 40) for t in (raw if isinstance(raw, list) else str(raw or "").split(","))]
    name = INV.clean(body.get("name"), 60)
    draft = {"id": str(body.get("id") or ""), "name": name,
             "terms": [t for t in terms if len(t) >= 2][:INV.MAX_TERMS] or [name],
             "version": INV.clean(body.get("version"), 120), "repo": body.get("repo")}
    return IC.check(draft, IC.context(db), INV.entries(db))


def inventory_changed(app):
    # The person editing the list is looking at the page, so entries that move
    # into Act now / Patch soon because of the edit are recorded, not announced.
    app["fetcher"].sync_cve_records()
    app["hooks"].detect(build_state(app["db"])["vulns"], record_only=True)


async def api_inventory_save(request):
    user = need_admin(request)
    body = await request.json()
    # versions that can't be read the way this product's source needs them are refused;
    # warnings are shown in the form but don't stop the save
    errs = IC.errors(draft_findings(request.app["db"], body))
    if errs:
        return web.json_response({"error": " ".join(errs), "errors": errs}, status=400)
    db, fetcher = request.app["db"], request.app["fetcher"]
    try:
        if "repo" in body:
            body["repo"] = MK.clean_repo(body["repo"])
            product = MK.own_repo({"name": INV.clean(body.get("name"), 60), "repo": body["repo"]})
            if product and product["key"] not in MK.read_at(db) and getattr(fetcher, "session", None):
                try:    # a new repository: read it now, so a typo is told and its advisories show at once
                    MK.store(db, product["key"], await MK.fetch(fetcher.session, product))
                except MK.RepoError:
                    raise
                except Exception as e:      # GitHub is down: the next round reads it
                    log(f"[makers] {product['repo']}: {e!r}")
        eid = INV.save(db, body, user["name"])
    except (INV.InventoryError, MK.RepoError) as e:
        return web.json_response({"error": str(e)}, status=400)
    inventory_changed(request.app)
    return web.json_response({"id": eid})


async def api_inventory_delete(request):
    need_admin(request)
    INV.delete(request.app["db"], str((await request.json()).get("id") or ""))
    inventory_changed(request.app)
    return web.json_response({})


async def api_inventory_preview(request):
    """What a draft entry would match right now: open items, and how many its version already fixes."""
    need_user(request)
    body = await request.json()
    raw = body.get("terms")
    terms = [t.strip() for t in (raw if isinstance(raw, list) else str(raw or "").split(",")) if len(t.strip()) >= 2][:INV.MAX_TERMS]
    db = request.app["db"]
    checks = draft_findings(db, body) if (terms or body.get("version")) else []
    if not terms:
        return web.json_response({"count": 0, "examples": [], "checks": checks})
    try:
        repo = MK.clean_repo(body.get("repo"))
    except MK.RepoError as e:
        repo, checks = "", [*checks, {"level": "warning", "text": str(e)}]
    draft = {"name": str(body.get("name") or "draft")[:60] or "draft", "terms": terms,
             "version": str(body.get("version") or "")[:120], "repo": repo}
    return web.json_response({**inventory_preview(db, draft), "checks": checks,
                              "coverage": COV.coverage(db, [draft])[0]})


def inventory_preview(db, draft):
    """A draft entry -> {count: open items it matches, fixed: matching items its version already fixes, examples}."""
    ours = [v for v in build_state(db, [draft])["vulns"] if v["ours"]]
    hits = [v for v in ours if v["group"] != "done"]
    order = {"act": 0, "soon": 1, "aware": 2}
    hits.sort(key=lambda v: v["latest"] or "", reverse=True)   # newest first...
    hits.sort(key=lambda v: order.get(v["group"], 3))          # ...within Act now, Patch soon, For awareness
    return {"count": len(hits), "fixed": sum(1 for v in ours if v.get("autoDone")),
            "examples": [{"title": v["title"], "group": v["group"]} for v in hits[:8]]}


async def api_charts(request):
    db = request.app["db"]
    state = build_state(db)
    out = C.build(db, state["vulns"], state["items"])
    radar, at = C.radar_data(db)
    src = db.execute("SELECT * FROM sources WHERE name='radar'").fetchone()
    out["patchTuesday"] = mark_ours_patch_tuesday(MS.summary(db), INV.entries(db))
    out["vulncheck"] = VC.stats(db, datetime.now(timezone.utc).date().isoformat()) if secret_setting(request.app, "vulncheck_token") else None
    out["radar"] = {"configured": bool(radar_token(request.app)), "data": radar, "at": at,
                    "watch": watch_asns(request.app), "watched": C.watched_events(radar),
                    "error": src["error"] if src and src["error"] and (not src["ok_at"] or src["err_at"] > src["ok_at"]) else None}
    return compressed(request, out)


def mark_ours_patch_tuesday(months, entries):
    """Patch these first: WE RUN on rows for products on What we run (matched like a Microsoft
    item on the list), "patched" when every matching entry is patched through that month or
    later; our rows first, Microsoft's order otherwise."""
    matcher = INV.Matcher(entries)
    by_name = {e["name"]: e for e in entries}
    for m in months:
        try:
            y, mon = m["release"].split("-")
            month = (int(y), MS.MONTHS.index(mon) + 1)
        except (ValueError, KeyError):
            month = None
        for r in m["first"]:
            names = matcher.match(INV.product_text({"source": "msrc", "title": r["title"], "tags": [r["product"] or ""]})) if matcher else []
            r["ours"] = names
            through = [VS.parse_month(by_name[n].get("version")) for n in names]
            r["patched"] = bool(names) and month is not None and all(t and t >= month for t in through)
        m["first"].sort(key=lambda r: not r["ours"])   # stable: Microsoft's order within each part
    return months


def watch_asns(app):
    row = app["db"].execute("SELECT value FROM meta WHERE key='watch_asns'").fetchone()
    return json.loads(row[0]) if row else []


async def api_settings_watch(request):
    admin = need_admin(request)
    raw = str((await request.json()).get("asns") or "")
    asns = []
    for part in raw.replace(",", " ").split():
        part = part.upper().removeprefix("AS")
        if not part.isdigit() or not 0 < int(part) < 4294967296:
            return web.json_response({"error": f"“{part}” isn't an AS number (e.g. 13335 or AS13335)"}, status=400)
        asns.append(int(part))
    asns = sorted(set(asns))[:5]
    db = request.app["db"]
    db.execute("INSERT OR REPLACE INTO meta VALUES('watch_asns', ?)", (json.dumps(asns),))
    db.execute("DELETE FROM meta WHERE key='routing_seen'")  # next check records history instead of alerting on it
    db.execute("DELETE FROM radar WHERE key LIKE 'watch%'")
    log(f"watched networks set to {asns} by {admin['username']}")
    fetcher = request.app["fetcher"]

    async def refetch():
        async with fetcher.lock:
            try:
                await fetcher.radar()
            except Exception as e:
                source_err(db, "radar", e)
    if radar_token(request.app):
        background(request.app, refetch())
    return web.json_response({"asns": asns})


async def announce_routing(app):
    """Alert webhooks about new hijacks/leaks involving watched networks."""
    db = app["db"]
    radar, _ = C.radar_data(db)
    events = C.watched_events(radar)
    row = db.execute("SELECT value FROM meta WHERE key='routing_seen'").fetchone()
    seen = set(json.loads(row[0])) if row else None
    db.execute("INSERT OR REPLACE INTO meta VALUES('routing_seen', ?)",
               (json.dumps(sorted({e["id"] for e in events} | (seen or set()))[-1000:]),))
    if seen is None:
        return  # first look after (re)setting the list: record, don't alert on history
    for e in [e for e in events if e["id"] not in seen][:5]:
        if e["kind"] == "hijack":
            title = f"Possible route hijack involving AS{e['watchedAsn']}"
            body = (f"{(e['hijacker'] or {}).get('name') or 'AS' + str(e['hijacker']['asn'])} (AS{e['hijacker']['asn']}) announced "
                    f"{e['prefixCount']} prefix(es) belonging to " + ", ".join(f"{v.get('name') or ''} (AS{v['asn']})" for v in e["victims"]) +
                    f". Cloudflare confidence {e['confidence']}." + (" Still ongoing." if e["ongoing"] else ""))
        else:
            title = f"Route leak involving AS{e['watchedAsn']}"
            body = (f"{(e['leaker'] or {}).get('name') or ''} (AS{e['leaker']['asn']}) leaked {e['routes']} routes "
                    f"along " + " → ".join(f"AS{n['asn']}" for n in e["path"]) + "." + (" Still ongoing." if e["ongoing"] else ""))
        log(f"alerts: routing {e['id']}")
        await app["hooks"].send_note("routing", title, body,
                                     [("Started", (e.get("start") or "")[:16].replace("T", " ") + " UTC"),
                                      ("Watched network", f"AS{e['watchedAsn']}")],
                                     f"{app['hooks'].base_url}/")


def radar_token(app):
    return secret_setting(app, "radar_token")


def secret_setting(app, key):
    hooks = app["hooks"]
    row = app["db"].execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    if not row or not hooks.box:
        return ""
    try:
        return hooks.box.open(bytes.fromhex(row[0]))
    except Exception:
        return ""


async def api_settings(request):
    need_admin(request)
    db = request.app["db"]
    src = db.execute("SELECT * FROM sources WHERE name='radar'").fetchone()
    vsrc = db.execute("SELECT * FROM sources WHERE name='vulncheck'").fetchone()
    return web.json_response({"watchAsns": watch_asns(request.app),
                              "radar": {"configured": bool(radar_token(request.app)),
                                        "okAt": src["ok_at"] if src else None,
                                        "error": src["error"] if src else None},
                              "vulncheck": {"configured": bool(secret_setting(request.app, "vulncheck_token")),
                                            "okAt": vsrc["ok_at"] if vsrc else None,
                                            "error": vsrc["error"] if vsrc else None,
                                            "count": vsrc["count"] if vsrc else None},
                              "canStoreSecrets": request.app["hooks"].box is not None})


async def api_settings_radar(request):
    admin = need_admin(request)
    app = request.app
    body = await request.json()
    if body.get("remove"):
        app["db"].execute("DELETE FROM meta WHERE key='radar_token'")
        app["db"].execute("DELETE FROM radar")
        app["db"].execute("DELETE FROM sources WHERE name='radar'")
        log(f"radar token removed by {admin['username']}")
        return web.json_response({})
    token = str(body.get("token") or "").strip()
    if not token or len(token) > 200 or not app["hooks"].box:
        return web.json_response({"error": "Paste the API token"}, status=400)
    fetcher = app["fetcher"]
    if fetcher.session is None:
        fetcher.session = ClientSession(headers={"User-Agent": UA}, timeout=ClientTimeout(total=60))
    try:
        await C.radar_get(fetcher.session, token, *C.RADAR_TEST)
    except Exception as e:
        return web.json_response({"error": f"Cloudflare didn't accept the token: {e}"}, status=400)
    app["db"].execute("INSERT OR REPLACE INTO meta VALUES('radar_token', ?)", (app["hooks"].box.seal(token).hex(),))
    log(f"radar token set by {admin['username']}")

    async def first_fetch():
        async with fetcher.lock:
            try:
                await fetcher.radar()
            except Exception as e:
                source_err(app["db"], "radar", e)
    background(app, first_fetch())
    return web.json_response({"ok": True})


async def api_settings_vulncheck(request):
    admin = need_admin(request)
    app = request.app
    body = await request.json()
    db = app["db"]
    if body.get("remove"):
        db.execute("DELETE FROM meta WHERE key='vulncheck_token'")
        db.execute("DELETE FROM vckev")
        retire_missing(db, "vulncheck", [])
        db.execute("DELETE FROM sources WHERE name='vulncheck'")
        log(f"vulncheck token removed by {admin['username']}")
        return web.json_response({})
    token = str(body.get("token") or "").strip()
    if not token or len(token) > 300 or not app["hooks"].box:
        return web.json_response({"error": "Paste the API token"}, status=400)
    fetcher = app["fetcher"]
    if fetcher.session is None:
        fetcher.session = ClientSession(headers={"User-Agent": UA}, timeout=ClientTimeout(total=60))
    try:
        await VC.check_token(fetcher.session, token)
    except Exception as e:
        return web.json_response({"error": f"VulnCheck didn't accept the token: {e}"}, status=400)
    db.execute("INSERT OR REPLACE INTO meta VALUES('vulncheck_token', ?)", (app["hooks"].box.seal(token).hex(),))
    log(f"vulncheck token set by {admin['username']}")

    async def first_fetch():
        # Wait for any running refresh: the big downloads must not overlap
        # (together they can exceed the service's memory limit).
        async with fetcher.lock:
            try:
                await fetcher.vulncheck()
                await notify_changes(app)
            except Exception as e:
                source_err(db, "vulncheck", e)
    background(app, first_fetch())
    return web.json_response({"ok": True})


async def api_history(request):
    rows = request.app["db"].execute(
        "SELECT * FROM triage_log WHERE item_id=? ORDER BY at DESC LIMIT 30",
        (request.match_info["id"],)).fetchall()
    return web.json_response([dict(r) for r in rows])


async def api_login(request):
    body = await request.json()
    attempts = request.app["attempts"]
    ip = request.remote or "?"
    recent = [t for t in attempts.get(ip, []) if t > now() - 600]
    if len(recent) >= 8:
        raise web.HTTPTooManyRequests(text="Too many attempts; try again in 10 minutes")
    await asyncio.sleep(0.4)
    user = request.app["users"].authenticate(str(body.get("username") or ""), str(body.get("password") or ""))
    if not user:
        attempts[ip] = recent + [now()]
        log(f"failed sign-in for {str(body.get('username') or '')[:32]!r} from {ip}")
        return web.json_response({"error": "Wrong username or password"}, status=401)
    attempts.pop(ip, None)
    token = secrets.token_urlsafe(32)
    request.app["db"].execute("INSERT INTO sessions VALUES(?,?,?)",
                              (hashlib.sha256(token.encode()).hexdigest(), user["username"],
                               now() + SESSION_DAYS * 86400))
    log(f"sign-in: {user['username']}")
    resp = web.json_response({"user": {k: user[k] for k in ("username", "name", "role")}})
    resp.set_cookie(COOKIE, token, max_age=SESSION_DAYS * 86400, httponly=True,
                    secure=not DEV, samesite="Strict", path="/")
    return resp


def user_error(e):
    return web.json_response({"error": str(e)}, status=400)


async def api_me_password(request):
    user = need_user(request)
    body = await request.json()
    try:
        request.app["users"].change_own_password(user["username"], str(body.get("current") or ""),
                                                 str(body.get("new") or ""))
    except U.UserError as e:
        return user_error(e)
    log(f"password changed: {user['username']}")
    return web.json_response({})


async def api_users(request):
    need_admin(request)
    return web.json_response({"users": request.app["users"].list(), "minPassword": U.MIN_PASSWORD})


async def api_user_create(request):
    admin = need_admin(request)
    try:
        username, password = request.app["users"].create(await request.json(), admin["username"])
    except U.UserError as e:
        return user_error(e)
    log(f"user created: {username} by {admin['username']}")
    return web.json_response({"username": username, "password": password})


async def api_user_update(request):
    admin = need_admin(request)
    body = await request.json()
    try:
        request.app["users"].update(str(body.get("username") or ""), body, admin["username"])
    except U.UserError as e:
        return user_error(e)
    log(f"user updated: {body.get('username')} by {admin['username']}")
    return web.json_response({})


async def api_user_reset(request):
    admin = need_admin(request)
    username = str((await request.json()).get("username") or "")
    try:
        password = request.app["users"].reset_password(username)
    except U.UserError as e:
        return user_error(e)
    log(f"password reset: {username} by {admin['username']}")
    return web.json_response({"password": password})


async def api_user_delete(request):
    admin = need_admin(request)
    username = str((await request.json()).get("username") or "")
    try:
        request.app["users"].delete(username, admin["username"])
    except U.UserError as e:
        return user_error(e)
    log(f"user deleted: {username} by {admin['username']}")
    return web.json_response({})


async def api_logout(request):
    token = request.cookies.get(COOKIE)
    if token:
        request.app["db"].execute("DELETE FROM sessions WHERE token_hash=?",
                                  (hashlib.sha256(token.encode()).hexdigest(),))
    resp = web.json_response({})
    resp.del_cookie(COOKIE, path="/")
    return resp


async def api_triage(request):
    user = need_user(request)["name"]
    body = await request.json()
    item_id = str(body.get("id") or "")
    state = body.get("state")
    note = str(body.get("note") or "").strip()[:1000]
    db = request.app["db"]
    if state not in STATES or not db.execute("SELECT 1 FROM items WHERE id=?", (item_id,)).fetchone():
        raise web.HTTPBadRequest(text="Bad item or state")
    t = now()
    db.execute("INSERT OR REPLACE INTO triage VALUES(?,?,?,?,?)", (item_id, state, note, user, t))
    db.execute("INSERT INTO triage_log VALUES(?,?,?,?,?)", (item_id, state, note, user, t))
    log(f"triage {item_id} -> {state} by {user}")
    v = next((x for x in build_state(db)["vulns"] if x["id"] == item_id), None)
    if v:
        background(request.app, request.app["hooks"].send(
            [("status", v, {"by": user, "state": state, "note": note})]))
    return web.json_response({"state": state, "note": note, "by": user, "at": t})


async def api_cve_check_ok(request):
    """Someone looked at an old CVE on a newer item and it is right: stop listing it."""
    user = need_user(request)["name"]
    k = str((await request.json()).get("key") or "")
    db = request.app["db"]
    if not any(c["key"] == k for c in build_state(db)["cveChecks"]):
        raise web.HTTPBadRequest(text="Not on the list")
    CC.mark_ok(db, k)
    log(f"cve check {k} marked right by {user}")
    return web.json_response({"ok": True})


async def api_refresh(request):
    need_user(request)
    fetcher = request.app["fetcher"]
    if fetcher.lock.locked():
        return web.json_response({"busy": True})
    background(request.app, fetcher.refresh(force=True))
    return web.json_response({"ok": True})


async def index(request):
    # Versioned asset URLs, so browsers fetch new ones after every deploy.
    page = (HERE / "static" / "index.html").read_text()
    for asset in ("app.js", "charts.js", "style.css", "favicon.svg"):
        page = page.replace(f"/static/{asset}", f"/static/{asset}?v={ASSET_VERSION}")
    return web.Response(text=page, content_type="text/html")


async def ca_cert(request):
    return web.FileResponse(CA_CERT, headers={
        "Content-Type": "application/x-x509-ca-cert",
        "Content-Disposition": 'attachment; filename="heads-up-ca.crt"'})


def read_settings_key():
    if DEV:
        f = STATE / "dev-settings-key"
        if not f.exists():
            f.write_text(secrets.token_hex(32))
        return f.read_text().strip()
    try:
        return (CREDS / "settings-key").read_text().strip()
    except OSError:
        log("no settings-key credential: webhooks disabled")
        return ""


def make_app(db, fetcher):
    app = web.Application(middlewares=[guard], client_max_size=64 * 1024)
    app["db"], app["fetcher"], app["attempts"], app["tasks"] = db, fetcher, {}, set()
    app["users"] = U.Users(db)
    app["users"].sync_bootstrap_admin(read_admin_hash(), log)
    app["hooks"] = W.Webhooks(db, read_settings_key(), PUBLIC_URL)
    app["fresh"] = app["hooks"].is_empty()
    app["hooks"].adopt_source_event()
    fetcher.after_refresh = lambda: notify_changes(app)
    fetcher.radar_token = lambda: radar_token(app)
    fetcher.vulncheck_token = lambda: secret_setting(app, "vulncheck_token")
    fetcher.watch_asns = lambda: watch_asns(app)
    fetcher.on_routing = lambda: announce_routing(app)
    fetcher.on_patch_tuesday = lambda: announce_patch_tuesday(app)
    fetcher.on_truenas = lambda: announce_truenas(app)
    fetcher.on_fortinet = lambda: announce_fortinet(app)
    fetcher.on_vmsa = lambda: announce_vmsa(app)
    fetcher.on_nodejs = lambda: announce_nodejs(app)
    fetcher.on_proxmox = lambda: announce_proxmox(app)
    fetcher.record_quietly = lambda: record_quietly(app)
    app.router.add_get("/api/charts", api_charts)
    app.router.add_get("/api/settings", api_settings)
    app.router.add_post("/api/settings/radar", api_settings_radar)
    app.router.add_post("/api/settings/vulncheck", api_settings_vulncheck)
    app.router.add_post("/api/settings/watch", api_settings_watch)
    app.router.add_post("/api/me/password", api_me_password)
    app.router.add_get("/api/users", api_users)
    app.router.add_post("/api/users/create", api_user_create)
    app.router.add_post("/api/users/update", api_user_update)
    app.router.add_post("/api/users/reset", api_user_reset)
    app.router.add_post("/api/users/delete", api_user_delete)
    app.router.add_get("/api/inventory", api_inventory)
    app.router.add_post("/api/inventory/save", api_inventory_save)
    app.router.add_post("/api/inventory/delete", api_inventory_delete)
    app.router.add_post("/api/inventory/preview", api_inventory_preview)
    app.router.add_get("/api/webhooks", api_webhooks)
    app.router.add_post("/api/webhooks/save", api_webhook_save)
    app.router.add_post("/api/webhooks/delete", api_webhook_delete)
    app.router.add_post("/api/webhooks/test", api_webhook_test)
    app.router.add_get("/", index)
    app.router.add_get("/api/state", api_state)
    app.router.add_get("/api/search", api_search)
    app.router.add_get("/api/health", api_health)
    app.router.add_get("/api/history/{id}", api_history)
    app.router.add_post("/api/login", api_login)
    app.router.add_post("/api/logout", api_logout)
    app.router.add_post("/api/triage", api_triage)
    app.router.add_post("/api/refresh", api_refresh)
    app.router.add_post("/api/cve-check/ok", api_cve_check_ok)
    app.router.add_get("/ca.crt", ca_cert)
    app.router.add_static("/static/", HERE / "static")
    return app


def redirect_app():
    async def to_https(request):
        if request.path == "/ca.crt":
            return await ca_cert(request)
        host = request.host.split(":")[0]
        raise web.HTTPMovedPermanently(f"https://{host}:{HTTPS_PORT}{request.path_qs}")
    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", to_https)
    return app


async def main():
    db = db_open()
    db.execute("DELETE FROM sessions WHERE expires<?", (now(),))
    fetcher = Fetcher(db)
    runners = []
    app = web.AppRunner(make_app(db, fetcher), access_log=None)
    await app.setup()
    runners.append(app)
    if DEV:
        await web.TCPSite(app, BIND, HTTP_PORT).start()
        log(f"Heads Up {VERSION} (dev) on http://{BIND}:{HTTP_PORT}")
    else:
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(TLS_CERT, CREDS / "tls-key")
        await web.TCPSite(app, BIND, HTTPS_PORT, ssl_context=ctx).start()
        plain = web.AppRunner(redirect_app(), access_log=None)
        await plain.setup()
        runners.append(plain)
        await web.TCPSite(plain, BIND, HTTP_PORT).start()
        log(f"Heads Up {VERSION} on https://{BIND}:{HTTPS_PORT} (+ http :{HTTP_PORT})")
    if os.environ.get("HU_NO_FETCH") != "1":
        asyncio.get_running_loop().create_task(fetcher.run_forever())
    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
