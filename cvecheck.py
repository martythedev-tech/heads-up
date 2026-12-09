"""Old CVEs on new items: the trace a wrongly read CVE leaves.

Briefings, advisories and release notes are read as text, and a CVE they only
refer to ("an incomplete fix for CVE-...") can end up counted as theirs, with
that CVE's CISA listing and exploit flags. cvetext.py keeps the known
phrasings apart; this catches what it misses. A CVE whose record was published
weeks before the item that names it is listed for someone to look at. It is
not dropped: vendors do fix old CVEs late, so a person decides. "Looks right"
hides it from the list for good.
"""
import json
from datetime import date

# Sources whose CVEs come from reading their text (Ubuntu, Microsoft, CISA and
# VulnCheck list CVEs as data; Ubuntu and TrueNAS also fix old CVEs as a rule)
SOURCES = {"zerowire": "Cloudflare Zero Wire", "nodejs": "Node.js", "vmsa": "VMware (Broadcom)",
           "fortinet": "Fortinet"}
# The bug this was made for was 29 days apart (phpAfterShell naming php2shell's CVEs);
# real ones that far apart are rare: a late briefing, a CVE reused for an incomplete fix.
GAP_DAYS = 21
META_KEY = "cve_check_ok"


def _day(s):
    try:
        return date.fromisoformat(str(s or "")[:10])
    except ValueError:
        return None


def key(item_id, cve):
    return f"{item_id}|{cve}"


def find(items, ok=()):
    """items: build_state's items (cves carry "published"). -> the CVEs to look at, newest item first."""
    out, ok = [], set(ok)
    for it in items:
        if it["source"] not in SOURCES:
            continue
        when = _day(it.get("published"))
        if not when:
            continue
        for c in it.get("cves") or []:
            pub = _day(c.get("published"))
            if pub and (when - pub).days > GAP_DAYS and key(it["id"], c["id"]) not in ok:
                out.append({"key": key(it["id"], c["id"]), "item": it["id"], "title": it.get("title"),
                            "link": it.get("link"), "source": SOURCES[it["source"]], "published": str(when),
                            "cve": c["id"], "cvePublished": str(pub), "days": (when - pub).days,
                            "kev": bool(c.get("kev"))})
    return sorted(out, key=lambda x: (x["published"], x["cve"]), reverse=True)


def migrate(db):
    # users.py makes it too, but build_state can run on a database without accounts
    db.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")


def ok_keys(db):
    row = db.execute("SELECT value FROM meta WHERE key=?", (META_KEY,)).fetchone()
    return set(json.loads(row[0])) if row else set()


def mark_ok(db, k):
    keys = ok_keys(db) | {k}
    db.execute("INSERT OR REPLACE INTO meta VALUES(?, ?)", (META_KEY, json.dumps(sorted(keys))))
