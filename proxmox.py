"""Proxmox VE security advisories (PSAs), from Proxmox's forum thread.

Proxmox announces every fix as a post in one forum thread, and most never get a
CVE, so the CVE records (cvelist.py) alone would miss them. The forum's RSS feed
only lists the threads, not the posts, so the thread's last pages are read:

  Subject: PSA-2026-00136-1: Command injection via inconsistent parsing of subnet identifier
  Advisory date: 2026-12-21
  Packages: libpve-network-api-perl
  Details: ...
  Fixed in:
  - libpve-network-api-perl >= 1.6.16
  References: ... CVE-2026-...

Advisories published together are one entry: they are one `apt full-upgrade`.
Proxmox gives no severity. The CVE record does when there is one, found by its
number or by naming the same package and fixed version (PSA-2026-00136-1 doesn't
name its CVE). Without one, wording that means taking over the host (SERIOUS)
counts as serious for people who run Proxmox.

An advisory posted after its day's entry was already marked Patched starts a new
entry, so it can't hide behind that mark.
"""
import html
import json
import re
from datetime import date, timedelta

import cvelist as CL
from dbutil import batch

THREAD = "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/"
SITE = "https://forum.proxmox.com"
ITEM_DAYS = 45
MAX_PAGES = 3
SCHEMA = """
CREATE TABLE IF NOT EXISTS proxmox (
  id TEXT PRIMARY KEY, title TEXT, published TEXT, link TEXT, packages TEXT,
  details TEXT, fixes TEXT, cves TEXT, batch TEXT);
"""
SUBJECT = re.compile(r"^Subject:\s*(PSA-\d{4}-\d{5}-\d+):?\s*(.+)$", re.M)
FIELD = re.compile(r"^(Advisory date|Packages?|Details|Fixed in|References)\s*:\s*", re.M | re.I)
FIX = re.compile(r"([a-z0-9][a-z0-9+.-]+)\s*>=\s*([0-9][\w.+~:-]*)", re.I)
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
SERIOUS = re.compile(r"code execution|command injection|privilege escalation|arbitrary (?:host )?file(?:/\w+)? write|"
                     r"authentication bypass|(?:as|to) root\b|symlink attack|container escape", re.I)


def migrate(db):
    db.executescript(SCHEMA)


def text(fragment):
    t = re.sub(r"(?i)<br\s*/?>\s*", "\n", fragment)
    t = re.sub(r"(?i)</(p|li|h\d|div)>", "\n", t)
    t = html.unescape(re.sub(r"<[^>]+>", "", t)).replace("\u200b", "").replace("\xa0", " ")
    return re.sub(r"[ \t]+", " ", t).strip()


def parse_post(body, link):
    """One post's text -> its advisories (normally one)."""
    out, starts = [], list(SUBJECT.finditer(body))
    for m, nxt in zip(starts, [*starts[1:], None]):
        part = body[m.end():nxt.start() if nxt else len(body)]
        marks, fields = list(FIELD.finditer(part)), {}
        for f, after in zip(marks, [*marks[1:], None]):
            fields.setdefault(f[1].lower().rstrip("s"), part[f.end():after.start() if after else len(part)].strip())
        day = re.match(r"\d{4}-\d{2}-\d{2}", fields.get("advisory date", ""))
        if not day:
            continue
        fixes = [{"package": p, "version": v.rstrip(".")} for p, v in FIX.findall(fields.get("fixed in", ""))]
        out.append({"id": m[1], "title": m[2].strip(), "published": day[0], "link": link,
                    "packages": [p.strip() for p in fields.get("package", "").split(",") if p.strip()],
                    "details": CL.shorten(fields.get("detail"), 700), "fixes": fixes,
                    "cves": sorted(set(CVE.findall(fields.get("reference", "") + " " + m[2])))})
    return out


def parse_page(markup):
    """A thread page -> (its advisories, its page number, the last page's number)."""
    out = []
    for block in re.split(r'(?=data-lb-id="post-\d+")', markup)[1:]:
        post = re.match(r'data-lb-id="post-(\d+)"', block)[1]
        body = re.search(r'<div class="bbWrapper">(.*?)</article>', block, re.S)
        if body:
            out += parse_post(text(body[1]), f"{THREAD}post-{post}")
    current = re.search(r'pageNav-page--current[^>]*>\s*<a[^>]*>(\d+)</a>', markup)
    pages = [int(n) for n in re.findall(r'class="pageNav-page[^"]*"\s*>\s*<a[^>]*>(\d+)</a>', markup)]
    return out, int(current[1]) if current else 1, max(pages, default=1)


async def get(session, url):
    async with session.get(url) as r:
        if r.status != 200:
            raise RuntimeError(f"Proxmox advisories: HTTP {r.status}")
        return await r.text()


async def fetch(session, known=()):
    """The newest advisories: the last page, and earlier ones until a known advisory shows up."""
    found, n, _ = parse_page(await get(session, f"{THREAD}page-9999"))   # the forum answers with the last page
    if not found:
        raise RuntimeError("Proxmox advisories: the thread has no advisories Heads Up can read (format changed?)")
    for page in range(n - 1, max(n - MAX_PAGES, 0), -1):
        if any(a["id"] in known for a in found):
            break
        found = parse_page(await get(session, f"{THREAD}page-{page}" if page > 1 else THREAD))[0] + found
    return found


def store(db, found):
    """Save advisories; a new one joins its day's entry unless that was already dealt with."""
    old = {r["id"]: r["batch"] for r in db.execute("SELECT id, batch FROM proxmox")}
    closed = {r[0] for r in db.execute(
        "SELECT item_id FROM triage WHERE item_id LIKE 'px:%' AND state IN ('patched', 'not_affected')")}
    with batch(db):
        for a in found:
            b = old.get(a["id"])
            if b is None:
                b, n = a["published"], 1
                while f"px:{b}" in closed:
                    n += 1
                    b = f"{a['published']}.{n}"
            db.execute("INSERT OR REPLACE INTO proxmox VALUES(?,?,?,?,?,?,?,?,?)",
                       (a["id"], a["title"], a["published"], a["link"], json.dumps(a["packages"]), a["details"],
                        json.dumps(a["fixes"]), json.dumps(a["cves"]), b))


async def refresh(db, session):
    known = {r[0] for r in db.execute("SELECT id FROM proxmox")}
    store(db, await fetch(session, known))
    return db.execute("SELECT COUNT(*) FROM proxmox").fetchone()[0]


def version_key(v):
    return [int(x) for x in re.findall(r"\d+", v)]


def advisories(db, since=""):
    """Stored advisories, newest first; only the latest revision of each (PSA-...-2 replaces -1)."""
    latest = {}
    for r in db.execute("SELECT * FROM proxmox WHERE published >= ?", (since,)):
        base, _, rev = r["id"].rpartition("-")
        if base not in latest or int(rev) > latest[base][0]:
            latest[base] = (int(rev), r)
    out = []
    for _, r in latest.values():
        fixes = json.loads(r["fixes"])
        cves = set(json.loads(r["cves"]))
        for f in fixes:
            cves.update(CL.fixed_by(db, f["package"], f["version"]))
        out.append({"id": r["id"], "title": r["title"], "published": r["published"], "link": r["link"],
                    "packages": json.loads(r["packages"]), "details": r["details"], "fixes": fixes,
                    "cves": sorted(cves), "batch": r["batch"],
                    "serious": bool(SERIOUS.search(f"{r['title']} {r['details']}"))})
    return sorted(out, key=lambda a: a["id"], reverse=True)


def items(db, today=None):
    """One dashboard item per batch of advisories."""
    groups = {}
    for a in advisories(db, ((today or date.today()) - timedelta(days=ITEM_DAYS)).isoformat()):
        groups.setdefault(a["batch"], []).append(a)
    out = []
    for b, group in groups.items():
        group.sort(key=lambda a: (not a["cves"], not a["serious"], a["id"]))
        need = {}
        for a in group:
            for f in a["fixes"]:
                if f["package"] not in need or version_key(f["version"]) > version_key(need[f["package"]]):
                    need[f["package"]] = f["version"]
        n = len(group)
        # a CVE can be named by two advisories (an incomplete fix); once is enough
        cves = list(dict.fromkeys(c for a in group for c in a["cves"]))
        title = f"Proxmox VE: {group[0]['title']}" + (f", and {n - 1} more fix{'es' if n > 2 else ''}" if n > 1 else "")
        out.append({
            "id": f"px:{b}", "source": "proxmox", "title": title, "link": group[0]["link"] if n == 1 else f"{THREAD}latest",
            "published": group[0]["published"], "updated": group[0]["published"], "category": "",
            "headline": f"{n} advisor{'y' if n == 1 else 'ies'}",
            "summary": group[0]["details"] if n == 1 else "; ".join(a["title"] for a in group) + ".",
            "cves": cves, "tags": ["Proxmox VE"], "fingerprint": ",".join(sorted(a["id"] for a in group)),
            "extra": {"id": b, "published": group[0]["published"], "advisories": group,
                      "fixes": [{"package": p, "version": v} for p, v in need.items()],
                      "serious": any(a["serious"] for a in group)},
        })
    return sorted(out, key=lambda i: i["id"], reverse=True)
