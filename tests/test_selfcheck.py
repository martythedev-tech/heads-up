"""The daily feed check (selfcheck.py): it must catch what went wrong in December 2026
(Node.js feed read as empty, VMSA-2026-0012 never read, Cloudflare's renamed heading)
and stay quiet otherwise."""
import asyncio
import json
import sqlite3
import time
from datetime import datetime, timezone

import helpers
import app  # noqa: E402
import health as H  # noqa: E402
import selfcheck as SC  # noqa: E402

FEED = (helpers.FIXTURES / "nodejs-feed-2026-12.xml").read_text()   # <item xmlns:dc=...>
NOW = datetime(2026, 12, 22, 18, tzinfo=timezone.utc).timestamp()


def db():
    d = sqlite3.connect(":memory:", isolation_level=None)
    d.row_factory = sqlite3.Row
    d.executescript(app.SCHEMA)
    d.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
    for m in (app.INV, app.TN, app.FN, app.VMSA, app.NJ, app.MS, app.PX, app.CL):
        m.migrate(d)
    return d


def test_reads_items_whatever_their_attributes():
    got = SC.items(FEED)
    assert [e["slug"] for e in got] == ["december-2026-json-parse-vulnerability", "december-2026-security-releases",
                                        "november-2026-security-releases"]
    assert SC.items('<item><link><![CDATA[ https://x/y/abc/ ]]></link></item>')[0]["slug"] == "abc"


def test_nodejs_feed_read_as_empty_is_caught():
    d = db()
    assert SC.check_nodejs(d, FEED, NOW)  # nothing stored: the posts weren't read
    for slug in ("december-2026-json-parse-vulnerability", "december-2026-security-releases", "november-2026-security-releases"):
        d.execute("INSERT INTO nodejs_probe VALUES(?, 'release', '', 0)", (slug,))
    assert SC.check_nodejs(d, FEED, NOW) == []
    assert SC.check_nodejs(d, '<rss><channel><entry/></channel></rss>', NOW) == \
        ["Node.js: the feed has no entries Heads Up can read"]


def test_a_brand_new_post_is_not_expected_yet():
    d = db()
    just_now = FEED.replace("Thu, 17 Dec 2026 00:00:00 GMT", "Tue, 22 Dec 2026 17:00:00 GMT")
    for slug in ("december-2026-security-releases", "november-2026-security-releases"):
        d.execute("INSERT INTO nodejs_probe VALUES(?, 'release', '', 0)", (slug,))
    assert SC.check_nodejs(d, just_now, NOW) == []


def test_missed_vmsa_is_reported_after_the_grace_period():
    d = db()
    for v in ("VMSA-2026-0011", "VMSA-2026-0013"):
        d.execute("INSERT INTO vmsa(num, id) VALUES(?, ?)", (int(v[-4:]), v))
    listing = [{"name": n} for n in ("vmsa-2025-0004", "vmsa-2026-0011", "vmsa-2026-0012", "README.md")]
    seen = {}
    assert SC.check_vmsa(d, listing, NOW, seen) == [] and "VMSA-2026-0012" in seen   # just noticed
    assert SC.check_vmsa(d, listing, NOW + 13 * 3600, seen) == ["VMware: VMSA-2026-0012 published by Broadcom but not read"]
    d.execute("INSERT INTO vmsa(num, id) VALUES(39937, 'VMSA-2026-0012')")
    assert SC.check_vmsa(d, listing, NOW + 14 * 3600, seen) == [] and seen == {}
    # older than anything Heads Up has (before the source existed): not expected
    assert "VMSA-2025-0004" not in seen


def test_renamed_cloudflare_heading_is_caught():
    d = db()
    rss = '<rss><item><link>https://radar.cloudflare.com/zero-wire/x/</link><pubDate>Fri, 18 Dec 2026 10:00:00 GMT</pubDate></item></rss>'
    d.execute("INSERT INTO items(id, source, body, active) VALUES('zw:x', 'zerowire', "
              "'<h2>Affected deployments</h2><p>a</p><h2>Things to do</h2><p>b</p>', 1)")
    assert SC.check_zero_wire(d, rss, NOW) == [
        'Cloudflare: no briefing has a "Recommended actions" section any more (renamed?), so the page can\'t show it']
    d.execute("UPDATE items SET body='<h2>Affected deployments</h2><h2>Recommended actions</h2>'")
    assert SC.check_zero_wire(d, rss, NOW) == []
    assert SC.check_zero_wire(d, rss.replace("/x/", "/y/"), NOW)[0].startswith("Cloudflare: 1 of the newest briefings")


def test_cisa_ubuntu_and_microsoft():
    d = db()
    cat = {"vulnerabilities": [{"cveID": "CVE-2026-1", "dateAdded": "2026-12-18"},
                               {"cveID": "CVE-2026-2", "dateAdded": "2026-12-22"}]}   # today: not yet
    assert SC.check_kev(d, cat, NOW) == ["CISA: 1 catalog entries aren't stored (CVE-2026-1)"]
    d.execute("INSERT INTO kev(cve) VALUES('CVE-2026-1')")
    assert SC.check_kev(d, cat, NOW) == []

    page = {"notices": [{"id": "USN-1-1", "published": "2026-12-22T09:00:00", "releases": [{"codename": "noble"}]},
                        {"id": "USN-2-1", "published": "2026-12-22T09:00:00", "releases": [{"codename": "focal"}]},
                        {"id": "USN-3-1", "published": "2026-12-22T17:30:00", "releases": [{"codename": "noble"}]}]}
    assert SC.check_ubuntu(d, page, ["noble"], NOW) == ["Ubuntu: 1 recent notices aren't on the list (USN-1-1)"]

    assert datetime.fromtimestamp(SC.patch_tuesday(2026, 12), timezone.utc).day == 8
    assert SC.check_msrc(d, NOW) == ["Microsoft: the 2026-Dec Patch Tuesday isn't stored"]
    early = datetime(2026, 12, 8, 20, tzinfo=timezone.utc).timestamp()       # not due yet: November's
    assert SC.check_msrc(d, early) == ["Microsoft: the 2026-Nov Patch Tuesday isn't stored"]
    d.execute("INSERT INTO msrc(cve, release) VALUES('CVE-2026-9', '2026-Dec')")
    assert SC.check_msrc(d, NOW) == []


def test_proxmox_and_cve_records():
    d = db()
    page = "<h3>Subject: PSA-2026-00144-1: x</h3> see also PSA-2026-00120-1"
    assert SC.check_proxmox(d, page, NOW) == []                  # not read yet
    d.execute("INSERT INTO sources(name, ok_at) VALUES('proxmox', ?)", (NOW,))
    d.execute("INSERT INTO proxmox(id) VALUES('PSA-2026-00142-1')")
    assert SC.check_proxmox(d, page, NOW) == ["Proxmox: 1 of the newest advisories weren't read (PSA-2026-00144-1)"]
    d.execute("INSERT INTO proxmox(id) VALUES('PSA-2026-00144-1')")
    assert SC.check_proxmox(d, page, NOW) == []
    assert SC.check_proxmox(d, "<html>Just a moment</html>", NOW) == ["Proxmox: the advisory thread's last page names no advisories"]

    assert SC.check_cvelist(d, NOW) == []
    d.execute("INSERT INTO cvelist(cve, published) VALUES('CVE-2026-1', '2026-12-18')")
    assert SC.check_cvelist(d, NOW) == ["CVE records: the newest one stored is from 2026-12-18"]
    d.execute("INSERT INTO cvelist(cve, published) VALUES('CVE-2026-2', '2026-12-22')")
    assert SC.check_cvelist(d, NOW) == []


def test_a_site_that_does_not_answer_is_skipped_not_reported():
    d = db()

    class Down:
        def get(self, *a, **k):
            raise OSError("no route")
    findings, skipped = asyncio.run(SC.run(d, Down(), ["noble"], "2024-01-01", log=lambda *a: None, now=NOW))
    # Microsoft needs no fetch (it checks what's stored), the rest are skipped
    # and so do the CVE records (none stored yet: nothing to say)
    assert len(skipped) == 8 and findings == ["Microsoft: the 2026-Dec Patch Tuesday isn't stored"]


def test_alert_wording():
    title, body = H.message({"selfcheck": "Node.js: the feed has no entries Heads Up can read"}, {})
    assert title == "Heads Up: a source may be missing alerts" and "Node.js: the feed" in body
    title, _ = H.message({}, {"selfcheck": "x"})
    assert title == "Heads Up: the daily feed check finds everything again"
    title, body = H.message({"selfcheck": "a", "kev": "CISA: failing (x)"}, {})
    assert title == "Heads Up: a source may be missing alerts" and "CISA stopped working" in body


def test_health_alerts_an_hour_after_a_finding():
    d = db()
    d.execute("INSERT INTO meta VALUES('source_health', ?)", (json.dumps({"failing": {}, "down": {}}),))
    t = time.time()
    d.execute("INSERT INTO sources(name, ok_at, err_at, error) VALUES('selfcheck', ?, ?, 'VMware: X not read')", (t - 100, t))
    assert H.update(d, t) == ({}, {})
    newly, _ = H.update(d, t + 3601)
    assert newly == {"selfcheck": "VMware: X not read"}


helpers.run_tests(globals())
