"""CVEs an item only refers to, and the old-CVE check that catches what slips through."""
import asyncio
import json

import helpers
import app  # noqa: E402
import cvecheck as CC  # noqa: E402
import cvetext as T  # noqa: E402
import ssvc as SSVC  # noqa: E402

# real record (trimmed): CVE-2024-3400, published 2024-04-12
REC = json.loads((helpers.FIXTURES / "cve-2024-3400-record.json").read_text())


class FakeResponse:
    def __init__(self, status, body):
        self.status, self.body = status, body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def json(self, content_type=None):
        return self.body


class FakeSession:
    def __init__(self, records):
        self.records, self.asked = records, []

    def get(self, url, **kw):
        cve = url.rsplit("/", 1)[-1]
        self.asked.append(cve)
        return FakeResponse(200, self.records[cve]) if cve in self.records else FakeResponse(404, None)

# Invented text, phrased the way the real briefings and advisories phrase it.
BRIEFING = """
<h2>Details</h2>
<p>On November 19, Example released 8.4.28 with fixes for seven critical flaws.
CVE-2026-200001 is a use-after-free that Example describes as an incomplete fix for CVE-2026-100001;
it needs a front end that reuses connections.
Example does list CVE-2026-100002 and CVE-2026-100003 from the October example2shell release.
Two of today's fixes, for CVE-2026-200002 and CVE-2026-200003, close gaps left by the fix for CVE-2026-100001.</p>
<h2>Recommended actions</h2>
<ul><li>Upgrade now (CVE-2026-200001, CVE-2026-200004).</li></ul>
<h2>Cloudflare coverage</h2>
<ul><li>Example Remote Code Execution Attack (CVE-2026-100002, CVE-2026-100003, CVE-2026-200004) #6</li>
<li>Two rules for the SOAP flaws CVE-2026-200005 and CVE-2026-200006, which Example fixed in the same releases.</li></ul>
<h2>Evidence and sources</h2>
<ul><li>Zero Wire: example2shell. Earlier briefing on CVE-2026-100002, CVE-2026-100003 and CVE-2026-100004, last reviewed November 9.</li></ul>
"""


def test_references_to_older_cves_are_kept_apart():
    own, mentioned = T.split(BRIEFING)
    assert own == ["CVE-2026-200001", "CVE-2026-200002", "CVE-2026-200003", "CVE-2026-200004",
                   "CVE-2026-200005", "CVE-2026-200006"], own
    assert sorted(mentioned) == ["CVE-2026-100001", "CVE-2026-100002", "CVE-2026-100003", "CVE-2026-100004"], mentioned


def test_a_cve_named_as_its_own_anywhere_is_its_own():
    text = "<p>This release fixes CVE-2026-1001.</p><p>See also CVE-2026-1001 and CVE-2026-1002.</p>"
    assert T.split(text) == (["CVE-2026-1001"], ["CVE-2026-1002"])
    # nothing about the wording: everything is its own, as before
    assert T.own("Fixes CVE-2026-4001 and CVE-2026-4002 (CVSS 9.8). Version 8.2.36 is fixed; e.g. CVE-2026-4003 too.") == \
        ["CVE-2026-4001", "CVE-2026-4002", "CVE-2026-4003"]


def feed(body):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/" xmlns:dc="http://purl.org/dc/elements/1.1/">
<channel><item><title>Example November release</title><link>https://example.invalid/zero-wire/example-nov</link>
<guid>example-nov</guid><pubDate>Thu, 19 Nov 2026 00:00:00 GMT</pubDate><category>Needs attention</category>
<description>Patch.</description><content:encoded><![CDATA[<p><strong>Patch now</strong>. Last checked <time datetime="2026-11-19">Nov 19</time></p>{body}]]></content:encoded>
</item></channel></rss>"""


def fresh():
    db = app.db_open()
    for t in ("items", "cve", "kev", "triage", "ssvc_cve"):
        db.execute(f"DELETE FROM {t}")
    db.execute("DELETE FROM meta WHERE key=?", (CC.META_KEY,))
    return db


def zero_wire(db, body):
    f = app.Fetcher(db)

    async def get(*a, **k):
        return feed(body)

    f.get = get
    asyncio.run(f.zero_wire())


def test_a_briefing_does_not_take_an_older_cves_cisa_listing():
    # When the older briefing has left the feed, nothing else owns the old CVEs: the newer one
    # must not pick up their CISA listing just by naming them.
    db = fresh()
    zero_wire(db, BRIEFING)
    db.execute("INSERT INTO kev(cve, added) VALUES('CVE-2026-100002', '2026-10-26')")
    row = db.execute("SELECT cves, extra FROM items WHERE id='zw:example-nov'").fetchone()
    assert "CVE-2026-100002" not in json.loads(row["cves"])
    assert json.loads(row["extra"])["mentioned"] == ["CVE-2026-100001", "CVE-2026-100002", "CVE-2026-100003", "CVE-2026-100004"]
    st = app.build_state(db)
    v = next(x for x in st["vulns"] if x["id"] == "zw:example-nov")
    assert v["kevIds"] == [] and not v["exploited"], v
    assert not any(c.get("kev") for i in st["items"] for c in i["cves"])


def add(db, item_id, source, cves, published):
    db.execute("INSERT INTO items(id, source, title, link, published, updated, category, headline, summary, body, cves, tags, extra, fingerprint, first_seen, changed_at, active)"
               " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
               (item_id, source, item_id, "https://x/" + item_id, published, published, "", "", "s", "", json.dumps(cves),
                "[]", "{}", item_id, 0, 0))
    for c in cves:
        db.execute("INSERT OR IGNORE INTO cve(id) VALUES(?)", (c,))


def dated(db, cve, day):
    db.execute("INSERT OR REPLACE INTO ssvc_cve(cve, ssvc, looked, published) VALUES(?, NULL, 9e9, ?)", (cve, day))


def test_old_cve_on_a_new_item_is_listed_until_marked_right():
    db = fresh()
    add(db, "zw:dec", "zerowire", ["CVE-2026-300001", "CVE-2025-1111"], "2026-12-09")
    add(db, "usn:9999-1", "ubuntu", ["CVE-2021-2222"], "2026-12-01")         # Ubuntu fixes old CVEs as a rule
    dated(db, "CVE-2026-300001", "2026-12-08")
    dated(db, "CVE-2025-1111", "2025-03-01")
    dated(db, "CVE-2021-2222", "2021-05-01")
    checks = app.build_state(db)["cveChecks"]
    assert [(c["item"], c["cve"]) for c in checks] == [("zw:dec", "CVE-2025-1111")], checks
    assert checks[0]["cvePublished"] == "2025-03-01" and checks[0]["source"] == "Cloudflare Zero Wire"
    CC.mark_ok(db, checks[0]["key"])
    assert app.build_state(db)["cveChecks"] == []


def test_the_check_needs_the_records_publish_date():
    db = fresh()
    asyncio.run(SSVC.lookup(db, FakeSession({"CVE-2024-3400": REC}), ["CVE-2024-3400", "CVE-2026-7"], []))
    assert SSVC.published_dates(db, ["CVE-2024-3400", "CVE-2026-7"]) == {"CVE-2024-3400": "2024-04-12"}
    assert db.execute("SELECT published FROM ssvc_cve WHERE cve='CVE-2026-7'").fetchone()[0] == ""  # no record: not asked again
    # rows from before the date was kept are read again, even when their rating is fresh
    db.execute("UPDATE ssvc_cve SET published=NULL WHERE cve='CVE-2024-3400'")
    s = FakeSession({"CVE-2024-3400": REC})
    asyncio.run(SSVC.lookup(db, s, ["CVE-2024-3400", "CVE-2026-7"], []))
    assert s.asked == ["CVE-2024-3400"], s.asked


helpers.run_tests(globals())
