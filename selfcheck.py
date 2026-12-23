"""Once a day: did the newest thing on each site make it into Heads Up?

A source can "work" (no error, the fetch succeeds) and still lose entries when a
site changes its format: Node.js added an attribute to <item> on 2026-12-19 and
the source read nothing for three days; Broadcom published VMSA-2026-0012 under a
number Heads Up had stopped looking at. This compares each site's newest entries,
read here with plain forgiving patterns rather than the sources' own parsers (so a
parser bug can't hide itself), with what Heads Up stored.

Only clear findings count. A site that doesn't answer is skipped (the source's own
health check covers that); an entry is only expected once its source has had time
to read it. Findings are reported as one "selfcheck" source error, which the
source-health alert ("source" webhook event) turns into a chat message.
"""
import calendar
import json
import re
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from aiohttp import ClientTimeout

ZERO_WIRE_RSS = "https://radar.cloudflare.com/zero-wire/rss"
KEV_JSON = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
USN_JSON = "https://ubuntu.com/security/notices.json"
PROXMOX_LAST_PAGE = "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/page-9999"
NODEJS_FEED = "https://nodejs.org/en/feed/vulnerability.xml"
TRUENAS_FEED = "https://security.truenas.com/index.xml"
FORTINET_FEED = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
# Broadcom's own repo has a folder for many (not all) VMSAs: one listed there that
# Heads Up doesn't have is a missed advisory
VMSA_GITHUB = "https://api.github.com/repos/vmware/vcf-security-and-compliance-guidelines/contents/security-advisories"
# the headings static/app.js cfBox() reads from a Cloudflare briefing (keep in step)
CF_SECTIONS = {"Recommended actions": ("Recommended actions", "Recommended action", "What to do now"),
               "Affected deployments": ("Affected deployments", "Who should investigate")}

HOUR = 3600
NEWEST = 5            # newest entries per feed that must be stored
MISSING_GRACE = 12 * HOUR   # a VMSA missing for this long (it has no date to go by)


def items(xml):
    """Raw RSS <item>s -> [{slug, link, date}], newest first, whatever attributes the tags carry."""
    out = []
    for block in re.findall(r"<item\b[^>]*>(.*?)</item>", xml or "", re.S):
        link = re.search(r"<link\b[^>]*>\s*(?:<!\[CDATA\[)?\s*([^<\s\]]+)", block)
        when = re.search(r"<pubDate\b[^>]*>([^<]+)</pubDate>", block)
        try:
            t = parsedate_to_datetime(when[1].strip()).timestamp() if when else None
        except (TypeError, ValueError):
            t = None
        if link:
            out.append({"slug": link[1].rstrip("/").rsplit("/", 1)[-1], "link": link[1], "t": t})
    return sorted(out, key=lambda x: x["t"] or 0, reverse=True)


def newest_missing(entries, stored, now, wait):
    """Slugs of the newest entries, old enough for the source to have read them, that aren't stored."""
    due = [e for e in entries if e["t"] and now - e["t"] >= wait][:NEWEST]
    return [e["slug"] for e in due if e["slug"] not in stored]


def has(db, sql, *args):
    return {r[0] for r in db.execute(sql, args)}


def patch_tuesday(year, month):
    """The second Tuesday of a month, as a UTC timestamp (Microsoft publishes ~17:00 UTC)."""
    days = [d for d in range(1, 15) if calendar.weekday(year, month, d) == calendar.TUESDAY]
    return datetime(year, month, days[1], 17, tzinfo=timezone.utc).timestamp()


# --- the checks: each returns a list of findings ---------------------------------------

def check_zero_wire(db, xml, now):
    raw = items(xml)
    stored = {i[3:] for i in has(db, "SELECT id FROM items WHERE source='zerowire' AND active=1")}
    out = []
    missing = newest_missing(raw, stored, now, 2 * HOUR)
    if missing:
        out.append(f"Cloudflare: {len(missing)} of the newest briefings aren't on the list ({', '.join(missing[:3])})")
    if not raw:
        out.append("Cloudflare: the feed has no entries Heads Up can read")
    bodies = [r[0] or "" for r in db.execute("SELECT body FROM items WHERE source='zerowire' AND active=1")]
    for name, names in CF_SECTIONS.items():
        lacking = sum(1 for b in bodies if not any(f"<h2>{n}</h2>" in b for n in names))
        if bodies and lacking == len(bodies):
            out.append(f"Cloudflare: no briefing has a \"{name}\" section any more (renamed?), so the page can't show it")
    return out


def check_kev(db, catalog, now):
    """Every catalog entry added before today is stored (CISA is read every 3 hours)."""
    today = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
    stored = has(db, "SELECT cve FROM kev")
    missing = [v["cveID"] for v in catalog.get("vulnerabilities") or []
               if v.get("cveID") and (v.get("dateAdded") or "") < today and v["cveID"] not in stored]
    return [f"CISA: {len(missing)} catalog entries aren't stored ({', '.join(missing[:3])})"] if missing else []


def check_ubuntu(db, page, releases, now):
    stored = {i[4:] for i in has(db, "SELECT id FROM items WHERE source='ubuntu'")}
    missing = []
    for n in (page.get("notices") or [])[:10]:
        rels = {r.get("codename") for r in n.get("releases") or []}
        if releases and not rels & set(releases):
            continue
        try:
            t = datetime.fromisoformat((n.get("published") or "").replace("Z", "+00:00"))
            t = (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            continue
        if now - t >= 3 * HOUR and n.get("id") not in stored:
            missing.append(n["id"])
    return [f"Ubuntu: {len(missing)} recent notices aren't on the list ({', '.join(missing[:3])})"] if missing else []


def check_nodejs(db, xml, now):
    raw = items(xml)
    if not raw:
        return ["Node.js: the feed has no entries Heads Up can read"]
    stored = has(db, "SELECT slug FROM nodejs_probe") | has(db, "SELECT slug FROM nodejs")
    missing = newest_missing(raw, stored, now, 6 * HOUR)
    return [f"Node.js: {len(missing)} of the newest posts weren't read ({', '.join(missing[:3])})"] if missing else []


def check_truenas(db, xml, now, keep_since):
    raw = [e for e in items(xml) if e["t"] and datetime.fromtimestamp(e["t"], timezone.utc).date().isoformat() >= keep_since]
    stored = has(db, "SELECT id FROM truenas")
    missing = newest_missing(raw, stored, now, 12 * HOUR)
    return [f"TrueNAS: {len(missing)} of the newest pages weren't read ({', '.join(missing[:3])})"] if missing else []


def check_fortinet(db, xml, now):
    stored = has(db, "SELECT id FROM fortinet")
    missing = newest_missing(items(xml), stored, now, 12 * HOUR)
    return [f"Fortinet: {len(missing)} of the newest advisories weren't read ({', '.join(missing[:3])})"] if missing else []


def check_msrc(db, now):
    t = datetime.fromtimestamp(now, timezone.utc)
    if now < patch_tuesday(t.year, t.month) + 12 * HOUR:   # this month's isn't due yet: check last month's
        y, m = (t.year, t.month - 1) if t.month > 1 else (t.year - 1, 12)
    else:
        y, m = t.year, t.month
    release = f"{y}-{calendar.month_abbr[m]}"
    if not db.execute("SELECT 1 FROM msrc WHERE release=? LIMIT 1", (release,)).fetchone():
        return [f"Microsoft: the {release} Patch Tuesday isn't stored"]
    return []


def check_vmsa(db, listing, now, seen):
    """seen: {vmsa id: first time found missing}, kept between runs (no dates to go by)."""
    year = datetime.fromtimestamp(now, timezone.utc).year
    listed = {x["name"].upper() for x in listing if isinstance(x, dict)
              and re.fullmatch(r"vmsa-(\d{4})-\d{4}", x.get("name", "")) and int(x["name"][5:9]) >= year - 1}
    stored = {(i or "").upper() for i in has(db, "SELECT id FROM vmsa")}
    known_this_year = [s for s in stored if s.startswith(f"VMSA-{year}") or s.startswith(f"VMSA-{year - 1}")]
    if not known_this_year:
        return []   # the source isn't set up yet (first run): nothing to compare
    oldest = min(known_this_year)
    missing = sorted(v for v in listed - stored if v > oldest)
    for v in list(seen):
        if v not in missing:
            del seen[v]
    late = []
    for v in missing:
        seen.setdefault(v, now)
        if now - seen[v] >= MISSING_GRACE:
            late.append(v)
    return [f"VMware: {', '.join(late)} published by Broadcom but not read"] if late else []


def check_proxmox(db, page, now):
    """The advisories the thread's last page names, whatever markup surrounds them."""
    listed = set(re.findall(r"PSA-\d{4}-\d{5}-\d+", page or ""))
    if not listed:
        return ["Proxmox: the advisory thread's last page names no advisories"]
    row = db.execute("SELECT ok_at FROM sources WHERE name='proxmox'").fetchone()
    if not row or not row[0]:
        return []   # not read yet
    # a mention isn't always its own post ("see also PSA-..."): only newer than the newest stored counts
    newest = max(has(db, "SELECT id FROM proxmox"), default="")
    missing = sorted(p for p in listed if p > newest)
    return [f"Proxmox: {len(missing)} of the newest advisories weren't read ({', '.join(missing[:3])})"] if missing else []


def check_cvelist(db, now):
    """CVE records are published every day of the year: none for two days means they aren't being read."""
    newest = db.execute("SELECT MAX(published) FROM cvelist").fetchone()[0]
    if not newest:
        return []   # not set up yet; the source's own error says so
    limit = datetime.fromtimestamp(now - 48 * HOUR, timezone.utc).date().isoformat()
    return [f"CVE records: the newest one stored is from {newest}"] if newest < limit else []


# --- running them ---------------------------------------------------------------------

async def _get(session, url, as_json=False, **params):
    async with session.get(url, params=params or None, timeout=ClientTimeout(total=60)) as r:
        if r.status != 200:
            raise RuntimeError(f"HTTP {r.status}")
        return await (r.json(content_type=None) if as_json else r.text(errors="replace"))


async def run(db, session, releases, keep_since, log=print, now=None):
    """-> the findings (empty when everything is in). Sites that don't answer are skipped."""
    now = now or time.time()
    row = db.execute("SELECT value FROM meta WHERE key='selfcheck_vmsa_seen'").fetchone()
    seen = json.loads(row[0]) if row else {}
    findings, skipped = [], []

    async def step(name, fn):
        try:
            findings.extend(await fn())
        except Exception as e:
            skipped.append(name)
            log(f"[selfcheck] {name} skipped: {str(e) or type(e).__name__}")

    async def zw():
        return check_zero_wire(db, await _get(session, ZERO_WIRE_RSS), now)

    async def kev():
        return check_kev(db, await _get(session, KEV_JSON, as_json=True), now)

    async def ubuntu():
        page = await _get(session, USN_JSON, as_json=True, limit="20", offset="0", order="newest")
        return check_ubuntu(db, page, releases, now)

    async def nodejs():
        return check_nodejs(db, await _get(session, NODEJS_FEED), now)

    async def truenas():
        return check_truenas(db, await _get(session, TRUENAS_FEED), now, keep_since)

    async def fortinet():
        return check_fortinet(db, await _get(session, FORTINET_FEED), now)

    async def msrc():
        return check_msrc(db, now)

    async def vmsa():
        return check_vmsa(db, await _get(session, VMSA_GITHUB, as_json=True), now, seen)

    async def proxmox():
        return check_proxmox(db, await _get(session, PROXMOX_LAST_PAGE), now)

    async def cvelist():
        return check_cvelist(db, now)

    for name, fn in (("cloudflare", zw), ("cisa", kev), ("ubuntu", ubuntu), ("nodejs", nodejs),
                     ("truenas", truenas), ("fortinet", fortinet), ("microsoft", msrc), ("vmware", vmsa),
                     ("proxmox", proxmox), ("cve records", cvelist)):
        await step(name, fn)
    db.execute("INSERT OR REPLACE INTO meta VALUES('selfcheck_vmsa_seen', ?)", (json.dumps(seen),))
    return findings, skipped
