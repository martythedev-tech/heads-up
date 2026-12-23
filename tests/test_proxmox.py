"""Proxmox VE advisories, from posts of the real forum thread."""
import asyncio
from datetime import date

import helpers
import app
import proxmox as PX
import vulns as V

PAGE = (helpers.FIXTURES / "proxmox_thread.html").read_text()
TODAY = date(2026, 12, 23)
MINE = [{"name": "Proxmox", "terms": ["Proxmox"], "version": "9.3.1"}]
OTHER = [{"name": "FortiGate", "terms": ["FortiGate"], "version": ""}]


def db():
    d = app.db_open()
    for t in ("proxmox", "triage", "items", "cve", "cvelist", "cvelist_product", "inventory"):
        d.execute(f"DELETE FROM {t}")
    return d


def state(d, entries):
    for it in PX.items(d, TODAY):
        app.upsert_item(d, it)
        d.executemany("INSERT OR IGNORE INTO cve(id) VALUES(?)", [(c,) for c in it["cves"]])
    return {v["id"]: v for v in app.build_state(d, entries)["vulns"]}


def test_reads_real_posts():
    found, page, last = PX.parse_page(PAGE)
    a = {x["id"]: x for x in found}
    assert list(a) == ["PSA-2026-00136-1", "PSA-2026-00140-1", "PSA-2026-00144-1"] and page == last == 7
    console = a["PSA-2026-00144-1"]
    assert console["title"] == "spiceterm and vncterm code execution vulnerabilities" and console["published"] == "2026-12-22"
    assert console["packages"] == ["spiceterm", "vncterm"]
    assert console["fixes"] == [{"package": "spiceterm", "version": "3.4.3"}, {"package": "vncterm", "version": "1.9.3"}]
    assert console["cves"] == ["CVE-2026-157310", "CVE-2026-157311", "CVE-2026-157312", "CVE-2026-157313", "CVE-2026-157866"]
    assert console["link"].endswith("/post-878896") and "root user on the host" in console["details"]
    assert a["PSA-2026-00136-1"]["fixes"] == [{"package": "libpve-network-api-perl", "version": "1.6.16"}]
    assert {"package": "proxmox-backup-server", "version": "4.2.16-3"} in a["PSA-2026-00140-1"]["fixes"]


def test_a_changed_page_is_an_error_not_silence():
    class Page:
        status = 200
        async def text(self): return "<html>new design</html>"
        async def __aenter__(self): return self
        async def __aexit__(self, *a): pass

    class Session:
        def get(self, url): return Page()
    try:
        asyncio.run(PX.fetch(Session()))
        assert False
    except RuntimeError as e:
        assert "format changed" in str(e)


def test_one_entry_per_day_serious_without_a_score():
    d = db()
    PX.store(d, PX.parse_page(PAGE)[0])
    got = state(d, MINE)
    assert set(got) == {"px:2026-12-21", "px:2026-12-22"}
    v = got["px:2026-12-22"]
    assert v["group"] == "soon" and v["ours"] == ["Proxmox"] and v["cvss"] is None
    assert v["title"] == "Proxmox VE: spiceterm and vncterm code execution vulnerabilities, and 1 more fix"
    assert "spiceterm 3.4.3" in V.why_text(v)
    assert state(d, OTHER)["px:2026-12-22"]["group"] == "aware"     # not on What we run


def test_cve_found_by_package_and_fixed_version():
    d = db()
    PX.store(d, PX.parse_page(PAGE)[0])
    import cvelist as CL
    CL.store(d, [{"cve": "CVE-2026-158251", "published": "2026-12-22", "updated": "x", "title": "t", "descr": "", "cvss": 9.1,
                  "severity": "CRITICAL", "ssvc": None, "link": "https://x", "affected": [
                      {"vendor": "Proxmox Server Solutions GmbH", "product": "libpve-network-api-perl", "defaultStatus": "unaffected",
                       "versions": [{"version": "0", "lessThan": "1.6.16", "status": "affected"}]}]}])
    got = state(d, MINE)
    assert got["px:2026-12-21"]["cvss"] == 9.1 and got["px:2026-12-21"]["cveIds"] == ["CVE-2026-158251"]
    assert not [i for i in got if i.startswith("cr:")]      # the advisory has it: no second entry


def test_a_later_advisory_is_not_hidden_by_patched():
    d = db()
    a, b, c = PX.parse_page(PAGE)[0]
    PX.store(d, [b])
    d.execute("INSERT INTO triage VALUES('px:2026-12-22', 'patched', '', 'x', 1)")
    PX.store(d, [b, c])
    assert {i["id"]: len(i["extra"]["advisories"]) for i in PX.items(d, TODAY)} == {"px:2026-12-22": 1, "px:2026-12-22.2": 1}
    PX.store(d, [b, c])     # and it stays there
    assert len(PX.items(d, TODAY)) == 2


def test_a_newer_revision_replaces_the_old_one():
    d = db()
    c = PX.parse_page(PAGE)[0][2]
    PX.store(d, [c, {**c, "id": "PSA-2026-00144-2", "fixes": [{"package": "spiceterm", "version": "3.4.10"}]}])
    items = PX.items(d, TODAY)
    assert [a["id"] for a in items[0]["extra"]["advisories"]] == ["PSA-2026-00144-2"]
    assert PX.version_key("3.4.10") > PX.version_key("3.4.3")


helpers.run_tests(globals())
