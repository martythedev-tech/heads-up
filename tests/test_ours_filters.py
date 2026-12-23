"""What we run beyond the list: webhook "Only what we run", the Ubuntu release, Patch Tuesday
WE RUN tags, OSV's Ubuntu fix status, and Zero Wire CVE ownership in what the page gets."""
import asyncio
import json

import helpers
import app  # noqa: E402
import vulns as V  # noqa: E402
import webhooks as W  # noqa: E402

KEY = "11" * 32


def fresh():
    db = app.db_open()
    db.executescript(W.SCHEMA)
    for t in ("webhooks", "deliveries", "inventory"):
        db.execute(f"DELETE FROM {t}")
    return db


def hooks_with(db, ours_only):
    h = W.Webhooks(db, KEY, "https://hu.example")
    h.save({"name": "chat", "kind": "json", "url": "https://chat.example/hook", "events": ["act", "soon"],
            "oursOnly": ours_only}, "admin")
    sent = []

    async def post(row, event, title, body):
        sent.append(title)
        return True, "HTTP 200"

    h.post = post
    W.payload = lambda *a, **k: {}   # these tests are about which alerts go out, not their text
    return h, sent


EVENTS = [("act", {"id": "a", "title": "PHP bug", "ours": ["PHP"]}, None),
          ("act", {"id": "b", "title": "ICTBroadcast bug", "ours": []}, None),
          ("soon", {"id": "c", "title": "Oracle bug", "ours": []}, None)]


def test_only_what_we_run_sends_only_our_products():
    db = fresh()
    db.execute("INSERT INTO inventory(id, name, terms, version, note, by, at) VALUES('x', 'PHP', '[\"PHP\"]', '', '', 'admin', 0)")
    h, sent = hooks_with(db, True)
    asyncio.run(h.send(EVENTS))
    assert sent == ["PHP bug"], sent
    assert h.list()[0]["oursOnly"] is True


def test_without_the_option_everything_is_sent():
    db = fresh()
    db.execute("INSERT INTO inventory(id, name, terms, version, note, by, at) VALUES('x', 'PHP', '[\"PHP\"]', '', '', 'admin', 0)")
    h, sent = hooks_with(db, False)
    asyncio.run(h.send(EVENTS))
    assert sent == ["PHP bug", "ICTBroadcast bug", "Oracle bug"], sent


def test_only_what_we_run_with_an_empty_list_still_sends():
    db = fresh()
    h, sent = hooks_with(db, True)
    asyncio.run(h.send(EVENTS))
    assert len(sent) == 3, sent


def test_existing_webhooks_table_gets_the_new_column():
    import sqlite3
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(W.SCHEMA)            # a table from before the option existed
    assert "ours_only" not in [c[1] for c in db.execute("PRAGMA table_info(webhooks)")]
    W.Webhooks(db, KEY, "https://hu.example")
    assert "ours_only" in [c[1] for c in db.execute("PRAGMA table_info(webhooks)")]


UBUNTU = {"name": "Ubuntu", "terms": ["Ubuntu"], "version": "24.04"}


def notice(*releases):
    return {"source": "ubuntu", "extra": {"releases": list(releases)}}


def test_ubuntu_notice_counts_only_for_the_release_you_run():
    assert V.covers_your_release(UBUNTU, notice("noble", "jammy"))
    assert not V.covers_your_release(UBUNTU, notice("jammy"))


def test_ubuntu_without_a_known_version_counts_every_notice():
    assert V.covers_your_release({**UBUNTU, "version": ""}, notice("jammy"))
    assert V.covers_your_release({**UBUNTU, "version": "23.04"}, notice("jammy"))   # not in the table
    assert V.covers_your_release({"name": "OpenSSL", "terms": ["OpenSSL"], "version": "3.0.13"}, notice("jammy"))


def test_osv_status_reads_pro_and_plain_releases_like_the_tracker():
    rec = {"affected": [
        {"package": {"ecosystem": "Ubuntu:Pro:24.04:LTS", "name": "axis"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.4"}]}]},
        {"package": {"ecosystem": "Ubuntu:22.04:LTS", "name": "axis"}, "ranges": [{"events": [{"introduced": "0"}]}]},
        {"package": {"ecosystem": "Ubuntu:Pro:22.04:LTS", "name": "axis"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.4"}]}]},
        {"package": {"ecosystem": "Ubuntu:26.04:LTS", "name": "axis"}, "ranges": [{"events": [{"introduced": "0"}]}]},
        {"package": {"ecosystem": "Ubuntu:Pro:16.04:LTS", "name": "axis"}, "ranges": [{"events": [{"fixed": "1"}]}]},
        {"package": {"ecosystem": "Ubuntu:26.10", "name": "axis"}, "ranges": [{"events": [{"introduced": "0"}]}]}]}
    got = app.osv_ubuntu_status(rec, ["resolute", "noble", "jammy"])
    assert got == [{"package": "axis", "releases": {"noble": "released", "jammy": "released", "resolute": "needed"}}], got


def test_patch_these_first_marks_our_products_and_puts_them_first():
    months = [{"release": "2026-Dec", "first": [
        {"cve": "1", "title": "Exchange RCE", "product": "Microsoft Exchange Server"},
        {"cve": "2", "title": "Windows Kerberos EoP", "product": "Windows Kerberos"},
        {"cve": "3", "title": "IIS RCE", "product": "Microsoft Internet Information Services"}]}]
    entries = [{"name": "Microsoft Windows", "terms": ["Windows"], "version": "2026-11"},
               {"name": "IIS", "terms": ["Internet Information Services"], "version": "2026-12"}]
    first = app.mark_ours_patch_tuesday(months, entries)[0]["first"]
    assert [r["cve"] for r in first] == ["2", "3", "1"], first
    assert first[0]["ours"] == ["Microsoft Windows"] and not first[0]["patched"]   # patched through November only
    assert first[1]["patched"] and first[2]["ours"] == []


def test_a_later_zero_wire_article_sends_only_the_cves_it_owns():
    db = app.db_open()
    for t in ("items", "cve", "kev", "inventory"):
        db.execute(f"DELETE FROM {t}")
    for iid, published, cves in (("zw:old", "2026-10-01", ["CVE-1", "CVE-2"]), ("zw:new", "2026-11-19", ["CVE-2", "CVE-3"])):
        db.execute("INSERT INTO items(id, source, title, link, published, updated, category, headline, summary, body,"
                   " cves, tags, extra, fingerprint, first_seen, changed_at, active) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
                   (iid, "zerowire", iid, "https://x/" + iid, published, published, "", "", "s", "", json.dumps(cves),
                    "[]", "{}", iid, 0, 0))
        for c in cves:
            db.execute("INSERT OR IGNORE INTO cve(id) VALUES(?)", (c,))
    vulns = {v["id"]: v for v in app.build_state(db)["vulns"]}
    assert vulns["zw:new"]["cveIds"] == ["CVE-3"], vulns["zw:new"]["cveIds"]
    assert vulns["zw:old"]["cveIds"] == ["CVE-1", "CVE-2"]


helpers.run_tests(globals())
