"""VulnCheck entries that arrive without names still get a readable title."""
import json

import helpers
import app  # noqa: E402
import vulncheck as VC  # noqa: E402


def row(db, cve, vendor, product, name, reports):
    db.execute("INSERT INTO vckev VALUES(?,?,?,?,?,?,?,?,?,?,?)",
               (cve, vendor, product, name, "", "2026-12-16", None, "Unknown", json.dumps(reports), "[]", 0))


def fresh():
    db = app.db_open()
    for t in ("items", "cve", "kev", "vckev", "triage", "inventory"):
        db.execute(f"DELETE FROM {t}")
    return db


def built(db, inv=None):
    for it in VC.items(db, "2026-01-01", set()):
        app.upsert_item(db, it)
    return {v["id"]: v for v in app.build_state(db, inv)["vulns"]}


def test_unnamed_entry_is_named_after_its_report_site():
    db = fresh()
    row(db, "CVE-2026-154269", "", "", "", [{"url": "https://www.drupal.org/sa-core-2026-020", "date": "2026-12-16"}])
    row(db, "CVE-2026-138269", "", "", "", [{"url": "https://help.whmcs.com/m/1/l/2", "date": "2026-12-15"}])
    row(db, "CVE-2026-9", "", "", "", [{"url": "https://www.cve.org/CVERecord?id=CVE-2026-9", "date": "2026-12-15"}])
    vs = built(db)
    assert vs["vc:CVE-2026-154269"]["title"] == "drupal.org (product not named yet)", vs["vc:CVE-2026-154269"]["title"]
    assert vs["vc:CVE-2026-138269"]["title"] == "whmcs.com (product not named yet)"
    assert vs["vc:CVE-2026-9"]["title"] == "Product not named yet"


def test_unnamed_drupal_entry_still_matches_drupal_on_what_we_run():
    db = fresh()
    row(db, "CVE-2026-154269", "", "", "", [{"url": "https://www.drupal.org/sa-core-2026-020", "date": "2026-12-16"}])
    v = built(db, [{"name": "Drupal", "terms": ["Drupal"], "version": ""}])["vc:CVE-2026-154269"]
    assert v["ours"] == ["Drupal"], v["ours"]


def test_names_with_stray_spaces_and_missing_names_read_cleanly():
    db = fresh()
    row(db, "CVE-2026-73689", "ICT Innovations", "ICTBroadcast", "  Improper Neutralization of Special Elements", [])
    row(db, "CVE-2026-5", "Acme", "Widget", "", [])
    vs = built(db)
    assert vs["vc:CVE-2026-73689"]["title"] == "ICT Innovations ICTBroadcast: Improper Neutralization of Special Elements", vs["vc:CVE-2026-73689"]["title"]
    assert vs["vc:CVE-2026-5"]["title"] == "Acme Widget", vs["vc:CVE-2026-5"]["title"]


def test_named_entries_keep_their_fingerprint():
    db = fresh()
    row(db, "CVE-2026-5", "Acme", "Widget", "flaw", [])
    it = VC.items(db, "2026-01-01", set())[0]
    assert it["fingerprint"] == "2026-12-16|0|Unknown", it["fingerprint"]


helpers.run_tests(globals())
