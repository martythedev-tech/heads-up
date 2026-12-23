"""Every new CVE record, matched against What we run: a source for any product.

The vendor sources (Fortinet, Microsoft, Proxmox, ...) are written one by one. A
product added to What we run without one used to be covered only once it was being
exploited (CISA, VulnCheck) or Cloudflare wrote about it: Proxmox VE's root holes
of 2026-12-22 were on the list of products but never on the page. This source needs
no code per product. The CVE Program publishes every record, with the vendor and
product named, as small zip files on GitHub: one per hour holding everything
changed since midnight UTC, and one per finished day.

All records from the last KEEP_DAYS (minus LEFT_OUT) are kept (trimmed), whether or not they match,
so a product added today shows its recent CVEs at once, and nothing about What we
run is ever sent anywhere: the matching happens here.

Matching (matches()) is stricter than the word match other sources use, because
the whole CVE list is noisy: "PHP" is the PHP Group's PHP, not "chrome-php" or
"PHP HR"; "Windows" is not "LINE client for Windows". A word counts when it is the
product, or the vendor (then all the vendor's products count: Proxmox -> spiceterm).

A vendor's CVEs published on the same day are one entry: a Chrome or macOS release
with 200 CVEs is one update to install. Records that arrive after someone marked
that entry Patched start a new one, so they can't hide behind the mark.
"""
import asyncio
import functools
import io
import json
import re
import time
import zipfile
from datetime import datetime, timedelta, timezone

from aiohttp import ClientTimeout

import cverecord as CR
import ssvc as SSVC
from dbutil import batch

RELEASES = "https://github.com/CVEProject/cvelistV5/releases/download"
KEEP_DAYS = 30
DAYS_PER_RUN = 6        # finished days read per run, newest first (a new install catches up over a few hours)
RUN_SECONDS = 120       # then the rest waits for the next run: the other sources wait for this one
TRY_SECONDS = 40        # GitHub sends 11 MB in 3 s, but now and then one transfer crawls: try again instead
MAX_ZIP = 80 << 20
MAX_UNPACKED = 600 << 20
CVE_FILE = re.compile(r"(?:^|/)(CVE-\d{4}-\d{4,})\.json$")
SCHEMA = """
CREATE TABLE IF NOT EXISTS cvelist (
  cve TEXT PRIMARY KEY, published TEXT, updated TEXT, title TEXT, descr TEXT,
  cvss REAL, severity TEXT, affected TEXT, ssvc TEXT, link TEXT, seen REAL);
CREATE TABLE IF NOT EXISTS cvelist_product (
  vendor TEXT, product TEXT, cve TEXT, PRIMARY KEY(vendor, product, cve)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS cvelist_product_cve ON cvelist_product(cve);
"""
# Products whose own source (or distribution) covers them better than hundreds of bare records
# do: Microsoft's monthly updates, and the Linux kernel (over 100 records a day, unscored;
# what matters is the distribution's kernel notice).
LEFT_OUT = {("microsoft", None), ("linux", "linux")}

# words that can follow a vendor's name ("Proxmox Server Solutions GmbH", "PHP Group", "n8n-io")...
COMPANY = set("ab ag co com community company corp corporation dev developers foundation gmbh group hq inc io "
              "labs limited llc ltd org organization project s sa security server software solutions systems team "
              "technologies technology the".split())
# ... or a product's ("Nextcloud Server", "NGINX Open Source")
EDITION = set("ce client community core desktop ee edition engine enterprise open oss plus pro server source".split())


def migrate(db):
    db.executescript(SCHEMA)


@functools.lru_cache(maxsize=50000)     # the same few thousand names, for every entry, every time
def words(s):
    return tuple(re.findall(r"[^\W_]+", str(s or "").lower()))


def left_out(vendor, product):
    v, p = " ".join(words(vendor)), " ".join(words(product))
    return (v, None) in LEFT_OUT or (v.split(" ")[0] if v else "", None) in LEFT_OUT or (v, p) in LEFT_OUT


def matches(entry, vendor, product):
    """Is this record's product one of this What we run entry's?"""
    v, p = words(vendor), words(product)
    repo = words(str(product or "").rsplit("/", 1)[-1])     # GitHub's records: "owncast/owncast"
    for term in [entry.get("name"), *(entry.get("terms") or [])]:
        t = words(term)
        if not t:
            continue
        if v + p == t:
            return True
        if v[:len(t)] == t:
            if set(v[len(t):]) <= COMPANY:
                return True
            continue    # "chrome-php": a project about the product, whose package may carry its very name
        # the product, also with an edition word after it, or the vendor before it ("VMware VMware ESX")
        rest = p[len(v):] if v and p[:len(v)] == v else p
        if any(x[:len(t)] == t and set(x[len(t):]) <= EDITION for x in (p, rest, repo)):
            return True
    return False


# --- reading records ------------------------------------------------------------------

def score(record):
    """(score, severity): the CVE's own rating, else CISA's; CVSS 3.1 first, like nvd_score."""
    boxes = record.get("containers") or {}
    for box in [boxes.get("cna") or {}, *(boxes.get("adp") or [])]:
        for key in ("cvssV3_1", "cvssV4_0", "cvssV3_0", "cvssV2_0"):
            found = [m[key] for m in box.get("metrics") or [] if isinstance(m.get(key), dict)]
            found = [d for d in found if isinstance(d.get("baseScore"), (int, float))]
            if found:
                top = max(found, key=lambda d: d["baseScore"])
                return float(top["baseScore"]), top.get("baseSeverity")
    return None, None


def shorten(s, n):
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return s if len(s) <= n else s[: n - 1].rsplit(" ", 1)[0] + "…"


def parse(record):
    """One CVE record -> a row, or None for one that isn't published (reserved, rejected)."""
    meta = record.get("cveMetadata") or {}
    if meta.get("state") != "PUBLISHED":
        return None
    cna = (record.get("containers") or {}).get("cna") or {}
    descr = next((d.get("value") for d in cna.get("descriptions") or []
                  if str(d.get("lang") or "").lower().startswith("en")), "")
    refs = [r for r in cna.get("references") or [] if str(r.get("url") or "").startswith("https://")]
    advisory = next((r["url"] for r in refs if "vendor-advisory" in (r.get("tags") or [])), None)
    cvss, severity = score(record)
    found = SSVC.parse(record)
    return {"cve": meta["cveId"], "published": SSVC.published(record), "updated": str(meta.get("dateUpdated") or ""),
            "title": shorten(cna.get("title"), 200), "descr": shorten(descr, 400), "cvss": cvss, "severity": severity,
            "affected": CR.parse_affected(record), "ssvc": found,
            "link": advisory or f"https://www.cve.org/CVERecord?id={meta['cveId']}"}


def read_zip(blob, since):
    """A delta file -> (rows published since `since`, CVEs that were withdrawn)."""
    rows, gone = [], []
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        files = [i for i in z.infolist() if CVE_FILE.search(i.filename)]
        if sum(i.file_size for i in files) > MAX_UNPACKED:
            raise RuntimeError("the CVE list's file is far bigger than expected")
        for i in files:
            record = json.loads(z.read(i))
            row = parse(record)
            if row is None:
                gone.append(CVE_FILE.search(i.filename)[1])
            elif row["published"] >= since and not all(left_out(a["vendor"], a["product"]) for a in row["affected"]):
                rows.append(row)
    if not files:
        raise RuntimeError("the CVE list's file has no records Heads Up can read")
    return rows, gone


def store(db, rows, gone=()):
    """Save new and changed records; returns how many changed."""
    have = {r[0]: r[1] for r in db.execute("SELECT cve, updated FROM cvelist")}
    seen = {r[0]: r[1] for r in db.execute("SELECT cve, seen FROM cvelist")}
    t = time.time()
    new = [r for r in rows if r["updated"] > have.get(r["cve"], "") or r["cve"] not in have]
    for i in range(0, len(new), 500):       # short transactions: the server's disk is slow
        with batch(db):
            for r in new[i:i + 500]:
                db.execute("INSERT OR REPLACE INTO cvelist VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (r["cve"], r["published"], r["updated"], r["title"], r["descr"], r["cvss"], r["severity"],
                            json.dumps(r["affected"]), json.dumps(r["ssvc"]) if r["ssvc"] else None, r["link"],
                            seen.get(r["cve"], t)))
                db.execute("DELETE FROM cvelist_product WHERE cve=?", (r["cve"],))
                db.executemany("INSERT OR IGNORE INTO cvelist_product VALUES(?,?,?)",
                               [(a["vendor"], a["product"], r["cve"]) for a in r["affected"]])
    withdrawn = [c for c in gone if c in have]
    if withdrawn:
        with batch(db):
            db.executemany("DELETE FROM cvelist WHERE cve=?", [(c,) for c in withdrawn])
            db.executemany("DELETE FROM cvelist_product WHERE cve=?", [(c,) for c in withdrawn])
    return len(new)


def prune(db, since):
    with batch(db):
        db.execute("DELETE FROM cvelist_product WHERE cve IN (SELECT cve FROM cvelist WHERE published < ?)", (since,))
        db.execute("DELETE FROM cvelist WHERE published < ?", (since,))


async def download(session, tag, name):
    """-> the file's bytes, or None when it isn't there (yet)."""
    try:
        return await _download(session, tag, name)
    except TimeoutError:
        return await _download(session, tag, name)


async def _download(session, tag, name):
    async with session.get(f"{RELEASES}/{tag}/{name}", timeout=ClientTimeout(total=TRY_SECONDS)) as r:
        if r.status == 404:
            return None
        if r.status != 200:
            raise RuntimeError(f"CVE list: HTTP {r.status}")
        if (r.content_length or 0) > MAX_ZIP:
            raise RuntimeError("the CVE list's file is far bigger than expected")
        return await r.read()


def days_read(db):
    row = db.execute("SELECT value FROM meta WHERE key='cvelist_days'").fetchone()
    return set(json.loads(row[0])) if row else set()


async def refresh(db, session, log=print, now=None):
    """Read today's records and any finished days not read yet.
    -> (records kept, True when this run was catching up on older days)"""
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(days=KEEP_DAYS)).date().isoformat()
    started, done = time.monotonic(), days_read(db)
    first_run, today_ok, catching_up = not done, False, False

    async def take(tag, name):
        blob = await download(session, tag, name)
        if blob is None:
            return False
        rows, gone = await asyncio.to_thread(read_zip, blob, since)
        store(db, rows, gone)
        return True

    # Today: each hourly file holds the whole day so far, so only the newest one matters.
    for back in range(4):
        t = now - timedelta(hours=back)
        if t.date() != now.date():
            break
        d, h = t.date().isoformat(), f"{t.hour:02d}00Z"
        if await take(f"cve_{d}_{h}", f"{d}_delta_CVEs_at_{h}.zip"):
            today_ok = True
            break
    # Finished days: read once each, newest first.
    wanted = [(now.date() - timedelta(days=n)).isoformat() for n in range(1, KEEP_DAYS + 1)]
    missing, read, error = [d for d in wanted if d not in done], 0, None
    for d in missing:
        if read >= DAYS_PER_RUN or time.monotonic() - started > RUN_SECONDS:
            break
        try:
            found = await take(f"cve_{d}_at_end_of_day", f"{d}_delta_CVEs_at_end_of_day.zip")
        except Exception as e:
            error = e
            log(f"[cvelist] {d}: {str(e) or type(e).__name__}")
            break       # GitHub is having trouble; the day stays on the to-do list
        if not found and d >= wanted[1]:
            continue    # the last day's file can appear a little after midnight
        read += found
        done.add(d)     # an older day without a file never gets one: don't ask forever
        catching_up = catching_up or d < wanted[1]
        db.execute("INSERT OR REPLACE INTO meta VALUES('cvelist_days', ?)",
                   (json.dumps(sorted(x for x in done if x >= since)),))
    prune(db, since)
    if not today_ok and not read and (error or now.hour >= 4):
        raise RuntimeError(f"CVE list: {error or 'no file from the last hours'}")
    return db.execute("SELECT COUNT(*) FROM cvelist").fetchone()[0], first_run or catching_up


# --- entries for the page --------------------------------------------------------------

def fixes_of(affected):
    """The versions a record says are fixed, for one product: its ranges' upper ends."""
    out = {str(v["lessThan"]).strip() for a in affected for v in a.get("versions") or []
           if (v.get("status") or "").lower() == "affected" and v.get("lessThan") not in (None, "", "*")}
    return sorted((f for f in out if re.match(r"^\d", f) and len(f) <= 40), key=lambda f: [int(x) for x in re.findall(r"\d+", f)])


def pairs(db):
    return [(r[0], r[1]) for r in db.execute("SELECT DISTINCT vendor, product FROM cvelist_product")]


def items(db, entries):
    """The records for products on What we run, as dashboard items."""
    mine = {}       # (vendor, product) -> entry names
    if entries:
        for v, p in pairs(db):
            names = [e["name"] for e in entries if matches(e, v, p)]
            names = [] if names and left_out(v, p) else names
            if names:
                mine[(v, p)] = names
    # entries someone closed by hand, and when
    closed = {r["item_id"]: r["at"] for r in db.execute(
        "SELECT item_id, at FROM triage WHERE item_id LIKE 'cr:%' AND state IN ('patched', 'not_affected')")}
    groups = {}
    cves = sorted({r[0] for v, p in mine for r in db.execute(
        "SELECT cve FROM cvelist_product WHERE vendor=? AND product=?", (v, p))})
    for i in range(0, len(cves), 500):
        chunk = cves[i:i + 500]
        for r in db.execute(f"SELECT * FROM cvelist WHERE cve IN ({','.join('?' * len(chunk))})", chunk):
            own = [a for a in json.loads(r["affected"]) if (a["vendor"], a["product"]) in mine]
            vendor = min(a["vendor"] for a in own)
            base = f"cr:{'-'.join(words(vendor))[:60]}:{r['published']}"
            gid, n = base, 1
            while gid in closed and r["seen"] > closed[gid]:
                n += 1
                gid = f"{base}.{n}"
            groups.setdefault(gid, {"vendor": vendor, "rows": []})["rows"].append((r, own))
    out = []
    for gid, g in groups.items():
        rows = sorted(g["rows"], key=lambda x: (-(x[0]["cvss"] or 0), x[0]["cve"]))
        top, n = rows[0][0], len(rows)
        per = {}        # product -> its affected entries, over all the CVEs
        for _, own in rows:
            for a in own:
                per.setdefault(a["product"], []).append(a)
        products = sorted(per, key=lambda p: (-len(per[p]), p.lower()))
        by_product = {p: fixes_of(per[p]) for p in products}
        fixes = by_product[products[0]] if len(products) == 1 else \
            [f"{p} {' / '.join(by_product[p])}" for p in products if by_product[p]]
        label = products[0] if len(products) == 1 else g["vendor"]
        if n == 1:
            first = top["title"] or shorten(top["descr"], 110)
            title = first if label.lower() in first.lower() else f"{label}: {first}"
            summary = top["descr"]
        else:
            what = f" in {', '.join(products[:3])}{' and more' if len(products) > 3 else ''}" if len(products) > 1 else ""
            title = f"{label}: {n} vulnerabilities{what}"
            summary = "Worst first: " + "; ".join((r["title"] or shorten(r["descr"], 110)).rstrip(".") for r, _ in rows[:4]) \
                + (f"; and {n - 4} more." if n > 4 else ".")
        out.append({
            "id": gid, "source": "cverec", "title": title,
            "link": top["link"], "published": top["published"], "updated": top["published"], "category": "",
            "headline": f"{n} CVE record{'s' if n > 1 else ''}", "summary": summary,
            "cves": [r["cve"] for r, _ in rows], "tags": products[:20],
            "fingerprint": ",".join(sorted(r["cve"] for r, _ in rows)),
            "extra": {"vendor": g["vendor"], "product": label, "products": products, "fixes": fixes,
                      "matched": sorted({m for _, own in rows for a in own for m in mine[(a["vendor"], a["product"])]}),
                      "count": n, "matchedBy": {r["cve"]: sorted({m for a in own for m in mine[(a["vendor"], a["product"])]})
                                                for r, own in rows}},
        })
    return sorted(out, key=lambda i: (i["published"], i["id"]), reverse=True)


def cve_info(db, cve_ids):
    """CVE -> {cvss, severity, published, affected, ssvc} from its record."""
    out, ids = {}, list(cve_ids)
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        for r in db.execute(f"SELECT * FROM cvelist WHERE cve IN ({','.join('?' * len(chunk))})", chunk):
            out[r["cve"]] = {"cvss": r["cvss"], "severity": r["severity"], "published": r["published"],
                             "affected": json.loads(r["affected"]), "ssvc": json.loads(r["ssvc"]) if r["ssvc"] else None}
    return out


def fixed_by(db, package, version):
    """CVEs whose record says exactly this package is fixed in exactly this version."""
    return [r["cve"] for r in db.execute(
        "SELECT c.cve, c.affected, p.vendor, p.product FROM cvelist_product p JOIN cvelist c USING(cve) WHERE p.product=?",
        (package,)) if any(a["product"] == package and version in fixes_of([a]) for a in json.loads(r["affected"]))]
