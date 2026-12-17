"""Ubuntu notices: linking to other sources' items, and hiding old notices only after a full fetch."""
import asyncio
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import helpers
import app  # noqa: E402

UBUNTU = [{"name": "Ubuntu", "terms": ["Ubuntu"], "version": ""}]
OLD = (datetime.now(timezone.utc).date() - timedelta(days=30)).isoformat()


def fresh():
    db = app.db_open()
    for t in ("items", "cve", "kev", "triage", "inventory"):
        db.execute(f"DELETE FROM {t}")
    return db


def add_item(db, item_id, source, cves, title, tags=(), extra=None, category="", day=OLD):
    db.execute("INSERT INTO items(id, source, title, link, published, updated, category, headline, summary, body, cves, tags, extra, fingerprint, first_seen, changed_at, active)"
               " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
               (item_id, source, title, "https://x/" + item_id, day, day, category, "", "s", "", json.dumps(cves),
                json.dumps(list(tags)), json.dumps(extra or {}), item_id, 0, 0))
    for c in cves:
        db.execute("INSERT OR IGNORE INTO cve(id) VALUES(?)", (c,))


def kev_with_usn(db):
    # an exploited KEV entry from a month ago, and an Ubuntu notice for the same CVE
    add_item(db, "kev:CVE-2026-90436", "kev", ["CVE-2026-90436"], "Apache Axis", ["Apache"])
    db.execute("INSERT INTO kev(cve, vendor, product, name, added, due, ransomware, description) VALUES(?,?,?,?,?,?,?,?)",
               ("CVE-2026-90436", "Apache", "Axis", "Axis flaw", OLD, OLD, "Unknown", "x"))
    add_item(db, "usn:USN-9802-1", "ubuntu", ["CVE-2026-90436"], "Axis vulnerabilities",
             extra={"releases": ["noble"], "packages": ["axis"]})


def test_linked_ubuntu_notice_doesnt_make_it_yours():
    db = fresh()
    kev_with_usn(db)
    v = next(x for x in app.build_state(db, UBUNTU)["vulns"] if x["id"] == "kev:CVE-2026-90436")
    assert v["ours"] == [] and v["group"] == "aware", (v["ours"], v["group"])


def test_ubuntu_notice_on_its_own_still_matches_ubuntu():
    db = fresh()
    add_item(db, "usn:USN-1-1", "ubuntu", ["CVE-2026-1"], "OpenSSL vulnerabilities", category="high",
             day=datetime.now(timezone.utc).date().isoformat(),
             extra={"releases": ["noble"], "packages": ["openssl"]})
    db.execute("UPDATE cve SET ubuntu_priority='high' WHERE id='CVE-2026-1'")
    v = next(x for x in app.build_state(db, UBUNTU)["vulns"] if x["id"] == "usn:USN-1-1")
    assert v["ours"] == ["Ubuntu"], v["ours"]


def test_product_on_the_list_still_matches_through_its_own_source():
    db = fresh()
    kev_with_usn(db)
    inv = UBUNTU + [{"name": "Axis", "terms": ["Axis"], "version": ""}]
    v = next(x for x in app.build_state(db, inv)["vulns"] if x["id"] == "kev:CVE-2026-90436")
    assert v["ours"] == ["Axis"] and v["group"] == "act", (v["ours"], v["group"])


# --- fetching: a short answer must not hide older notices --------------------

def notice(n, day):
    return {"id": f"USN-{n}-1", "title": f"Pkg{n} vulnerabilities", "published": day + "T10:00:00",
            "releases": [{"codename": "noble"}], "cves_ids": [f"CVE-2026-{n}"], "release_packages": {}}


def fetch(pages):
    db = sqlite3.connect(":memory:", isolation_level=None)
    db.row_factory = sqlite3.Row
    db.executescript(app.SCHEMA)
    db.execute("INSERT INTO items(id, source, cves, active) VALUES('usn:USN-1-1','ubuntu','[]',1)")
    f = app.Fetcher(db)
    answers = iter(pages)

    async def get(*a, **k):
        return {"notices": next(answers, [])}

    async def fast_sleep(_):
        pass

    f.get = get
    real = app.asyncio.sleep
    app.asyncio.sleep = fast_sleep
    try:
        asyncio.run(f.ubuntu())
    finally:
        app.asyncio.sleep = real
    return db.execute("SELECT active FROM items WHERE id='usn:USN-1-1'").fetchone()[0]


def test_empty_page_mid_walk_keeps_older_notices():
    today = datetime.now(timezone.utc).date().isoformat()
    assert fetch([[notice(n, today) for n in range(100, 120)], []]) == 1


def test_full_walk_retires_notices_gone_from_the_feed():
    today = datetime.now(timezone.utc).date().isoformat()
    assert fetch([[notice(100, today), notice(101, OLD)]]) == 0


helpers.run_tests(globals())
