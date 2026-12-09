"""Zero Wire articles that name an older article's CVEs."""
import json

import helpers
import app  # noqa: E402


def fresh():
    db = app.db_open()
    for t in ("items", "cve", "kev", "triage", "inventory"):
        db.execute(f"DELETE FROM {t}")
    return db


def add(db, item_id, source, cves, published):
    db.execute("INSERT INTO items(id, source, title, link, published, updated, category, headline, summary, body, cves, tags, extra, fingerprint, first_seen, changed_at, active)"
               " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
               (item_id, source, item_id, "https://x/" + item_id, published, published, "", "", "s", "", json.dumps(cves),
                "[]", "{}", item_id, 0, 0))
    for c in cves:
        db.execute("INSERT OR IGNORE INTO cve(id) VALUES(?)", (c,))


def test_the_older_article_keeps_a_cve_a_newer_one_only_names():
    # php2shell (Nov 3) covers 109618; phpAfterShell (Nov 19) names it: "CISA does list
    # CVE-2026-109618 ... from the October php2shell release". The newer article came first in the
    # list, so it took the CISA listing and showed as exploited.
    db = fresh()
    add(db, "zw:phpaftershell", "zerowire", ["CVE-2026-126714", "CVE-2026-109618"], "2026-11-19")
    add(db, "zw:php2shell", "zerowire", ["CVE-2026-109618", "CVE-2026-109619"], "2026-11-03")
    add(db, "kev:CVE-2026-109618", "kev", ["CVE-2026-109618"], "2026-10-26")
    db.execute("INSERT INTO kev(cve, vendor, product, name, added, description) VALUES('CVE-2026-109618','PHP','PHP','x','2026-10-26','y')")
    vulns = {v["id"]: v for v in app.build_state(db)["vulns"]}
    new, old = vulns["zw:phpaftershell"], vulns["zw:php2shell"]
    assert new["cveCount"] == 1 and not new["exploited"] and new["kevIds"] == []
    assert old["cveCount"] == 2 and old["kevIds"] == ["kev:CVE-2026-109618"] and old["exploited"]
    assert "kev:CVE-2026-109618" not in vulns, "the KEV entry joins php2shell, not a row of its own"


def test_an_article_whose_cves_are_all_older_keeps_them():
    db = fresh()
    add(db, "zw:update", "zerowire", ["CVE-2026-1001"], "2026-11-20")
    add(db, "zw:first", "zerowire", ["CVE-2026-1001"], "2026-11-01")
    vulns = {v["id"]: v for v in app.build_state(db)["vulns"]}
    assert vulns["zw:update"]["cveCount"] == 1 and vulns["zw:first"]["cveCount"] == 1


helpers.run_tests(globals())
