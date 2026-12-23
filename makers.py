"""Security advisories from the makers themselves, for the products on What we run.

Many projects publish on GitHub ("Security advisories" on the repository), and most of
those never get a CVE: 24 of n8n's last 30 and 29 of Traefik's had none in December 2026,
so the CVE records (cvelist.py) can't show them. They also name the affected and the fixed
versions, which are compared with the versions you run.

CATALOG lists the products known out of the box. Any other one needs no code: put its
GitHub repository on its What we run entry. Every catalog product is read whether you run
it or not, so GitHub can't tell what's on your list; a repository you add yourself is read
because you asked for it.

SmarterMail doesn't use GitHub: its release notes mark security fixes, mostly without a
CVE. A build includes everything before it, so your build number decides.

A product's advisories of one day are one entry. One that arrives after its entry was
closed by hand starts a new entry, so it can't hide behind that mark.

Version checks are careful, because "fixed" closes an entry: a fix counts on its own
release line (2.50.19 fixes 2.50.x), packages that aren't the product itself (a Nextcloud
app, Docker Compose) are never compared, and anything unreadable stays open.
"""
import html
import json
import re
import time
from datetime import date, datetime, timedelta

from aiohttp import ClientTimeout

import inventory as INV
import versions as VS
from dbutil import batch

ITEM_DAYS = 45
API = "https://api.github.com/repos/{}/security-advisories?per_page=100&sort=published&direction=desc"
SMARTER = "https://www.smartertools.com/smartermail/release-notes/current"
LEVELS = ["low", "medium", "high", "critical"]
SCHEMA = """
CREATE TABLE IF NOT EXISTS maker (
  product TEXT, id TEXT, title TEXT, summary TEXT, severity TEXT, cvss REAL, published TEXT,
  link TEXT, cve TEXT, vulns TEXT, seen REAL, PRIMARY KEY(product, id));
"""

# names: what a What we run entry has to be called (or list as a word) to get these.
# own: the entry names whose version is this product's version (Docker's isn't runc's).
# packages: the advisory packages that are the product itself; None = all of them.
CATALOG = [
    {"key": "n8n", "name": "n8n", "repo": "n8n-io/n8n", "names": "n8n", "own": {"n8n"}, "packages": {"n8n"}},
    {"key": "traefik", "name": "Traefik", "repo": "traefik/traefik", "names": "Traefik", "own": {"traefik"}, "packages": {"traefik"}},
    {"key": "sftpgo", "name": "SFTPGo", "repo": "drakkan/sftpgo", "names": "SFTPGo", "own": {"sftpgo"}, "packages": {"sftpgo"}},
    {"key": "nextcloud", "name": "Nextcloud", "repo": "nextcloud/security-advisories", "names": "Nextcloud",
     "own": {"nextcloud", "nextcloudserver"}, "packages": {"server", "nextcloudserver"}},
    {"key": "docker", "name": "Docker Engine", "repo": "moby/moby", "names": "Docker | Moby",
     "own": {"docker", "dockerengine", "moby"}, "packages": {"dockerengine"}},
    {"key": "docker-cli", "name": "Docker CLI", "repo": "docker/cli", "names": "Docker", "own": set(), "packages": set()},
    {"key": "containerd", "name": "containerd", "repo": "containerd/containerd", "names": "containerd", "own": {"containerd"}, "packages": {"containerd"}},
    {"key": "runc", "name": "runc", "repo": "opencontainers/runc", "names": "runc", "own": {"runc"}, "packages": {"runc"}},
    {"key": "php", "name": "PHP", "repo": "php/php-src", "names": "PHP", "own": {"php"}, "packages": None},
    {"key": "owncast", "name": "Owncast", "repo": "owncast/owncast", "names": "Owncast", "own": {"owncast"}, "packages": None},
    {"key": "restreamer", "name": "Restreamer", "repo": "datarhei/restreamer", "names": "Restreamer", "own": {"restreamer"}, "packages": None},
    {"key": "smartermail", "name": "SmarterMail", "repo": None, "names": "SmarterMail", "own": {"smartermail"}, "packages": None},
]

# where to look something up by hand: (words, label, page)
PAGES = [
    ("Apple | macOS | iOS", "Apple security releases", "https://support.apple.com/en-us/100100"),
    ("Chrome | Chromium", "Chrome releases", "https://chromereleases.googleblog.com/"),
    ("nginx", "nginx security advisories", "https://nginx.org/en/security_advisories.html"),
    ("Docker", "Docker security announcements", "https://docs.docker.com/security/security-announcements/"),
    ("Microsoft | Windows | IIS | .NET Framework", "Microsoft update guide", "https://msrc.microsoft.com/update-guide/"),
    ("Fortinet | FortiGate | FortiOS | FortiClient | FortiAnalyzer | FortiManager | FortiWeb", "Fortinet PSIRT", "https://www.fortiguard.com/psirt"),
    ("VMware | vCenter | ESXi", "Broadcom VMware advisories", "https://support.broadcom.com/web/ecx/security-advisory?segment=VC"),
    ("Node.js | nodejs", "Node.js security releases", "https://nodejs.org/en/blog/vulnerability"),
    ("Proxmox", "Proxmox VE advisories", "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/latest"),
    ("TrueNAS", "TrueNAS security", "https://security.truenas.com/"),
    ("Ubuntu", "Ubuntu security notices", "https://ubuntu.com/security/notices"),
    ("Linux", "Linux kernel CVEs", "https://lore.kernel.org/linux-cve-announce/"),
]
REPO = re.compile(r"^(?:https?://)?(?:www\.)?(?:github\.com/)?([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?(?:/.*)?$")
VERSION = re.compile(r"v?(\d+(?:\.\d+)*)(-[0-9A-Za-z.-]+)?")
BOUND = re.compile(r"(<=|>=|<|>|=)?\s*v?(\d+(?:\.\d+)*)(-[0-9A-Za-z.-]+)?")


class RepoError(ValueError):
    pass


def migrate(db):
    db.executescript(SCHEMA)


def norm(s):
    return re.sub(r"[^a-z0-9]+", "", str(s or "").lower())


def clean_repo(text):
    """'https://github.com/gitea/gitea' or 'gitea/gitea' -> 'gitea/gitea' ('' for nothing)."""
    text = str(text or "").strip()
    if not text:
        return ""
    m = REPO.match(text)
    if not m or m[2] in (".", ".."):
        raise RepoError("The GitHub repository should look like owner/name, e.g. n8n-io/n8n")
    return f"{m[1]}/{m[2]}"


def own_repo(entry):
    """The product an entry's own repository stands for, or None (none given, or the catalog has it)."""
    try:
        repo = clean_repo(entry.get("repo"))
    except RepoError:       # half-typed in the form; saving says what's wrong
        return None
    if not repo or any((c["repo"] or "").lower() == repo.lower() for c in CATALOG):
        return None
    return {"key": repo.lower(), "name": entry["name"], "repo": repo, "own": {norm(entry["name"])},
            "packages": {norm(repo.split("/")[1]), norm(entry["name"])}}


def products_of(entry):
    """The products whose advisories belong to a What we run entry."""
    m = INV.Matcher([{"name": entry["name"], "terms": entry.get("terms") or [entry["name"]]}])
    repo = str(entry.get("repo") or "").lower()
    out = [c for c in CATALOG if m.match(c["names"]) or (repo and (c["repo"] or "").lower() == repo)]
    mine = own_repo(entry)
    return out + ([mine] if mine else [])


def page_of(product):
    return f"https://github.com/{product['repo']}/security/advisories" if product["repo"] else SMARTER


def links(entry):
    """Pages for looking an entry up by hand."""
    m = INV.Matcher([{"name": entry["name"], "terms": entry.get("terms") or [entry["name"]]}])
    return [{"label": label, "url": url} for words, label, url in PAGES if m.match(words)]


# --- reading -------------------------------------------------------------------------

def plain(text, n=400):
    """The first real paragraph of an advisory's markdown."""
    text = re.sub(r"```.*?```", " ", str(text or ""), flags=re.S)
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", re.sub(r"<[^>]+>", " ", text))
    for part in re.split(r"\r?\n\s*\r?\n", text):
        lines = [x for x in part.splitlines() if not re.match(r"\s*(#|\|)", x)]
        part = re.sub(r"\s+", " ", re.sub(r"[*`]+", "", " ".join(lines))).strip()
        if len(part) >= 40:
            return part if len(part) <= n else part[:n - 1].rsplit(" ", 1)[0] + "…"
    return ""


def parse_github(data):
    if not isinstance(data, list):
        raise RuntimeError("GitHub's answer isn't a list of advisories")
    out = []
    for a in data:
        if a.get("withdrawn_at") or not a.get("published_at") or not a.get("ghsa_id"):
            continue
        scores = [((a.get("cvss_severities") or {}).get(k) or {}).get("score") for k in ("cvss_v3", "cvss_v4")]
        scores.append((a.get("cvss") or {}).get("score"))
        out.append({
            "id": a["ghsa_id"], "title": re.sub(r"\s+", " ", a.get("summary") or a["ghsa_id"]).strip()[:200],
            "summary": plain(a.get("description")), "severity": a.get("severity") if a.get("severity") in LEVELS else None,
            "cvss": next((float(s) for s in scores if s), None), "published": a["published_at"][:10],
            "link": f"https://github.com/advisories/{a['ghsa_id']}" if not str(a.get("html_url") or "").startswith("https://github.com/")
            else a["html_url"],
            "cve": a.get("cve_id"),
            "vulns": [{"package": (v.get("package") or {}).get("name") or "", "range": v.get("vulnerable_version_range") or "",
                       "patched": v.get("patched_versions") or ""} for v in a.get("vulnerabilities") or []]})
    return out


SM_BUILD = re.compile(r'<h2 id="(\d+)">\s*Build \d+\s*<span[^>]*>\(([A-Z][a-z]{2} \d{1,2}, \d{4})\)</span>\s*</h2>(.*?)</article>', re.S)
SM_SERIOUS = re.compile(r"privilege.escalation|authentication bypass|code execution|deserialization|path traversal|elevated permissions", re.I)


def parse_smartermail(page):
    builds = SM_BUILD.findall(page or "")
    if not builds:
        raise RuntimeError("SmarterMail's release notes have no builds Heads Up can read")
    out = []
    for build, day, body in builds:
        notes = [re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", x))).strip()
                 for x in re.findall(r"<li\b[^>]*>(.*?)</li>", body, re.S)]
        critical = [n for n in notes if re.search(r"critical security fix", n, re.I)]
        fixes = [re.sub(r"^(IMPORTANT\s*:\s*)?(Security\s*:\s*|\[SECURITY\]\s*)", "", n) for n in notes
                 if re.match(r"(IMPORTANT\s*:\s*)?(Security\s*:|\[SECURITY\])", n)]
        fixes += [re.sub(r"^IMPORTANT\s*:\s*", "", n) for n in critical if not re.match(r"(IMPORTANT\s*:\s*)?Security\s*:", n)]
        if not fixes:
            continue
        text = " ".join(fixes)
        out.append({"id": f"build-{build}", "title": f"SmarterMail build {build}: {len(fixes)} security fix{'es' if len(fixes) != 1 else ''}",
                    "summary": text if len(text) <= 600 else text[:599].rsplit(" ", 1)[0] + "…",
                    "severity": "critical" if critical else "high" if SM_SERIOUS.search(text) else None, "cvss": None,
                    "published": datetime.strptime(day, "%b %d, %Y").date().isoformat(), "link": f"{SMARTER}#{build}",
                    "cve": None, "vulns": [{"package": "SmarterMail", "range": f"< {build}", "patched": build}]})
    return out


async def fetch(session, product):
    url = API.format(product["repo"]) if product["repo"] else SMARTER
    headers = {"Accept": "application/vnd.github+json"} if product["repo"] else {}
    async with session.get(url, headers=headers, timeout=ClientTimeout(total=30)) as r:
        if r.status == 404 and product["repo"]:
            raise RepoError(f"GitHub has no public repository {product['repo']}")
        if r.status != 200:
            raise RuntimeError(f"HTTP {r.status}")
        return parse_github(await r.json()) if product["repo"] else parse_smartermail(await r.text())


def read_at(db):
    row = db.execute("SELECT value FROM meta WHERE key='maker_read'").fetchone()
    return json.loads(row[0]) if row else {}


def store(db, key, rows):
    """Replace a product's advisories (withdrawn ones go), keeping when each was first seen."""
    seen = {r["id"]: r["seen"] for r in db.execute("SELECT id, seen FROM maker WHERE product=?", (key,))}
    if seen and not rows:
        raise RuntimeError("the list of advisories came back empty")
    with batch(db):
        db.execute("DELETE FROM maker WHERE product=?", (key,))
        db.executemany("INSERT OR REPLACE INTO maker VALUES(?,?,?,?,?,?,?,?,?,?,?)", [
            (key, r["id"], r["title"], r["summary"], r["severity"], r["cvss"], r["published"], r["link"], r["cve"],
             json.dumps(r["vulns"]), seen.get(r["id"], time.time())) for r in rows])
        db.execute("INSERT OR REPLACE INTO meta VALUES('maker_read', ?)", (json.dumps({**read_at(db), key: time.time()}),))


async def refresh(db, session, entries):
    """Read every product. -> (advisories stored, products read for the first time, problems)"""
    products = {p["key"]: p for p in [*CATALOG, *filter(None, map(own_repo, entries))]}
    before, new, problems = read_at(db), [], []
    for key, p in products.items():
        try:
            store(db, key, await fetch(session, p))
            if key not in before:
                new.append(key)
        except Exception as e:      # one product's trouble mustn't cost the others
            problems.append(f"{p['name']}: {str(e) or type(e).__name__}")
    with batch(db):     # repositories no longer on the list
        for (key,) in db.execute("SELECT DISTINCT product FROM maker").fetchall():
            if key not in products:
                db.execute("DELETE FROM maker WHERE product=?", (key,))
        db.execute("INSERT OR REPLACE INTO meta VALUES('maker_read', ?)",
                   (json.dumps({k: t for k, t in read_at(db).items() if k in products}),))
    return db.execute("SELECT COUNT(*) FROM maker").fetchone()[0], new, problems


# --- versions ------------------------------------------------------------------------

def intervals(text):
    """'>= 2.0.13, < 2.0.15, >= 2.3.6, < 2.3.9' -> [(lo, hi, hi included)], None = open end.
    None when it can't be read."""
    out, lo, pending, rest = [], None, False, BOUND.sub("", str(text or ""))
    if re.search(r"[A-Za-z0-9*]", rest):
        return None
    for op, ver, pre in BOUND.findall(str(text or "")):
        k = VS.key(ver)
        if op in (">=", ">"):
            if pending:
                out.append((lo, None, False))
            lo, pending = k, True       # a pre-release start (1.5.0-rc.1) includes the release
        elif op in ("<", "<="):
            # released versions only: up to 3.8.0-rc.1 is the same as before 3.8.0
            out.append((lo, k, op == "<=" and not pre))
            lo, pending = None, False
        else:
            if not pre:
                out.append((k, k, True))
    if pending:
        out.append((lo, None, False))
    return out or None


def pad(k, fill=0, n=6):
    return k + (fill,) * (n - len(k))


def inside(ver, ranges):
    """Is a version (or any version of a whole line like 2.11) in one of the ranges?"""
    k = VS.key(ver)
    first, last = pad(k), pad(k, 10 ** 9) if VS.whole_line(ver) else pad(k)
    return any((lo is None or last >= pad(lo)) and
               (hi is None or first < pad(hi) or (inc and first == pad(hi))) for lo, hi, inc in ranges)


def verdict(ver, vulns):
    """One version against one advisory -> (state, fix), or None when it can't be told."""
    if not vulns:
        return None
    ranges = []
    for v in vulns:
        got = intervals(v["range"])
        if got is None:
            return None
        # ">= 34.0.0, >= 35.0.0" patched in "34.0.6, 35.0.3" (Nextcloud): each ends at its own fix
        row = sorted(VS.key(m[0]) for m in VERSION.findall(v["patched"]) if not m[1])
        for lo, hi, inc in got:
            end = next((f for f in row if pad(f) > pad(lo)), None) if hi is None else None
            ranges.append((lo, end, False) if end else (lo, hi, inc))
    fixes = sorted({VS.key(m[0]) for v in vulns for m in VERSION.findall(v["patched"]) if not m[1]})
    dotted = lambda k: ".".join(map(str, k))
    k = VS.key(ver)
    # n8n writes "< 2.47.6", "< 2.48.3" and "< 3.2.2" for one bug: 2.50.6 came after the 2.x fix, so
    # the 3.x range isn't about it. A range that starts on your own major version always counts.
    same = [f for f in fixes if f[0] == k[0]]
    after = bool(same) and pad(k) >= pad(same[-1])
    hit = inside(ver, [r for r in ranges if not after or (r[0] and r[0][0] == k[0])])
    on_line = [f for f in fixes if len(f) >= 3 and f[:2] == k[:2]]
    if on_line:
        fix = on_line[-1]
        if VS.whole_line(ver):
            return ("line", dotted(fix)) if hit else ("notaffected", None)
        if pad(k) >= pad(fix):
            return "fixed", dotted(fix)
        return ("upgrade", dotted(fix)) if hit else ("notaffected", None)
    if not hit:
        return ("fixed", dotted(same[-1])) if after and inside(ver, ranges) else ("notaffected", None)
    later = [f for f in fixes if pad(f) > pad(k)]
    later = [f for f in later if f[0] == k[0]] or later
    return ("upgrade", dotted(later[0])) if later else ("recaffected", None)


def package(name):
    """'github.com/traefik/traefik/v3' -> 'traefik'"""
    return norm(re.sub(r"/v\d+$", "", str(name or "").strip()).rsplit("/", 1)[-1])


def check(entry, product_key, advisories):
    """An entry's versions against advisories -> versions.check notes; [] when they don't decide it."""
    p = next((p for p in products_of(entry) if p["key"] == product_key), None)
    own = {norm(entry["name"])} | {norm(t) for t in entry.get("terms") or []}
    if not p or not advisories or not (norm(entry["name"]) in p["own"] or own <= p["own"]):
        return []
    text = str(entry.get("version") or "")
    smarter = product_key == "smartermail"
    vers = re.findall(r"(?<!\d)(\d{4,5})(?!\d)", text)[-1:] if smarter else VS.parse(text)
    notes = []
    for ver in vers:
        found = []
        for a in advisories:
            if smarter:
                build = a["vulns"][0]["patched"]
                found.append(("fixed" if int(ver) >= int(build) else "upgrade", build))
            else:
                found.append(verdict(ver, [v for v in a["vulns"] if p["packages"] is None or package(v["package"]) in p["packages"]]))
        rank = {"recaffected": 5, "upgrade": 4, "line": 3, None: 2, "fixed": 1, "notaffected": 0}
        worst = max(found, key=lambda f: (rank[f[0] if f else None], VS.key(f[1]) if f and f[1] else ()))
        if worst is None:
            return []       # one that can't be told: no verdict for the whole entry
        notes.append({"product": entry["name"], "version": f"build {ver}" if smarter else ver, "state": worst[0],
                      "fix": f"build {worst[1]}" if smarter else worst[1], "upto": None, "vendor": p["name"], "maker": True})
    return notes


def still_open(entries, product_key, advisories):
    """The advisories at least one of the entries' versions isn't known to be fixed for."""
    def closed(a):
        found = [check(e, product_key, [a]) for e in entries]
        return bool(found) and all(n and all(x["state"] in VS.DONE_STATES for x in n) for n in found)
    return [a for a in advisories if not closed(a)]


# --- entries for the page --------------------------------------------------------------

def items(db, entries, today=None):
    """The last weeks' advisories of the products on What we run, one item per product and day."""
    since = ((today or date.today()) - timedelta(days=ITEM_DAYS)).isoformat()
    mine = {}       # product key -> (product, entry names)
    for e in entries or []:
        for p in products_of(e):
            mine.setdefault(p["key"], (p, []))[1].append(e["name"])
    if not mine:
        return []
    closed = {r["item_id"]: r["at"] for r in db.execute(
        "SELECT item_id, at FROM triage WHERE item_id LIKE 'mk:%' AND state IN ('patched', 'not_affected')")}
    # an advisory without a CVE whose CVE record points back to it
    record = {}
    for r in db.execute("SELECT cve, link FROM cvelist WHERE link LIKE '%GHSA-%'"):
        m = re.search(r"GHSA(?:-[0-9a-z]{4}){3}", r["link"])
        if m:
            record[m[0]] = r["cve"]
    groups = {}
    for key, (p, names) in mine.items():
        for r in db.execute("SELECT * FROM maker WHERE product=? AND published >= ? ORDER BY published, id", (key, since)):
            base = f"mk:{key}:{r['published']}"
            gid, n = base, 1
            while gid in closed and r["seen"] > closed[gid]:
                n += 1
                gid = f"{base}.{n}"
            cve = r["cve"] or record.get(r["id"])
            groups.setdefault(gid, (p, names, []))[2].append({
                "id": r["id"], "title": r["title"], "summary": r["summary"], "severity": r["severity"], "cvss": r["cvss"],
                "published": r["published"], "link": r["link"], "cve": cve, "vulns": json.loads(r["vulns"])})
    out = []
    for gid, (p, names, advs) in groups.items():
        advs.sort(key=worst_first)
        title, summary = describe(p["name"], advs)
        out.append({
            "id": gid, "source": "maker", "title": title, "summary": summary, "link": advs[0]["link"] if len(advs) == 1 else page_of(p),
            "published": advs[0]["published"], "updated": advs[0]["published"], "category": "",
            "headline": f"{len(advs)} from {p['name']}", "cves": list(dict.fromkeys(a["cve"] for a in advs if a["cve"])),
            "tags": [p["name"]], "fingerprint": json.dumps([[a["id"], a["severity"], [v["patched"] for v in a["vulns"]]] for a in
                                                            sorted(advs, key=lambda a: a["id"])]),
            "extra": {"key": p["key"], "product": p["name"], "page": page_of(p), "published": advs[0]["published"],
                      "matched": sorted(set(names)), "advisories": advs}})
    return sorted(out, key=lambda i: (i["published"], i["id"]), reverse=True)


def worst_first(a):
    return (-(LEVELS.index(a["severity"]) + 1 if a["severity"] else 0), -(a["cvss"] or 0), a["id"])


def describe(name, advs):
    """(title, summary) for a product's advisories."""
    if len(advs) == 1:
        t = advs[0]["title"]
        return (t if name.lower() in t.lower() else f"{name}: {t}"), advs[0]["summary"] or t
    return f"{name}: {len(advs)} security advisories", "Worst first: " + "; ".join(a["title"].rstrip(".") for a in advs[:4]) + (
        f"; and {len(advs) - 4} more." if len(advs) > 4 else ".")


def fixes(product_key, advs):
    """The fixed versions advisories name for the product itself, newest first."""
    p = next((c for c in CATALOG if c["key"] == product_key), None)
    pk = p["packages"] if p else None
    out = {VS.key(m[0]) for a in advs for v in a["vulns"] if pk is None or package(v["package"]) in pk
           for m in VERSION.findall(v["patched"]) if not m[1]}
    lines = {}
    for f in out:       # the newest fix of each line covers the others
        lines[f[:2]] = max(f, lines.get(f[:2], f))
    return [".".join(map(str, f)) for f in sorted(lines.values(), reverse=True)]
