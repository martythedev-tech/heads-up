"""The CVE records source: reading the files, matching products, and what ends up on the page."""
import asyncio
import io
import json
import time
import zipfile
from datetime import datetime, timezone

import helpers
import app
import coverage as COV
import cvelist as CL
import inventory as INV

NOW = datetime(2026, 12, 23, 14, 30, tzinfo=timezone.utc)


def entry(name, *terms, version=""):
    return {"name": name, "terms": list(terms) or [name], "version": version}


def record(cve, vendor, product, fix="2.0.0", cvss=8.1, published="2026-12-22", state="PUBLISHED", updated="1"):
    return {"cveMetadata": {"cveId": cve, "state": state, "datePublished": published + "T10:00:00Z", "dateUpdated": f"{published}T1{updated}:00:00Z"},
            "containers": {"cna": {"title": f"{product} bug", "descriptions": [{"lang": "en", "value": "A bug."}],
                                   "metrics": [{"cvssV3_1": {"baseScore": cvss, "baseSeverity": "HIGH"}}] if cvss else [],
                                   "affected": [{"vendor": vendor, "product": product, "defaultStatus": "unaffected",
                                                 "versions": [{"version": "0", "status": "affected", **({"lessThan": fix} if fix else {})}]}]}}}


def zipped(*records):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for r in records:
            z.writestr(f"deltaCves/{r['cveMetadata']['cveId']}.json", json.dumps(r))
    return b.getvalue()


def db(*names):
    d = app.db_open()
    for t in ("cvelist", "cvelist_product", "triage", "items", "cve", "kev", "inventory", "meta", "vmsa"):
        d.execute(f"DELETE FROM {t}")
    for n in names:
        INV.save(d, {"name": n[0], "terms": n[1], "version": n[2] if len(n) > 2 else ""}, "t")
    return d


def load(d, *records):
    rows, gone = CL.read_zip(zipped(*records), "2026-11-23")
    CL.store(d, rows, gone)


def page(d):
    f = app.Fetcher(d)
    f.sync_cve_records()
    return {v["id"]: v for v in app.build_state(d)["vulns"]}


def test_matching():
    yes = [("Proxmox", "Proxmox Server Solutions GmbH", "spiceterm"), ("PHP", "PHP Group", "PHP"), ("n8n", "n8n-io", "n8n"),
           ("NextCloud", "Nextcloud", "Nextcloud Server"), ("nginx", "F5", "NGINX Open Source"), ("Chrome", "Google", "Chrome"),
           ("VMware ESX", "VMware", "VMware ESX"), ("VMware ESX", "VMware", "ESX"), ("Node.js", "nodejs", "Node.js"),
           ("restreamer", "datarhei", "restreamer"), ("SmarterMail", "SmarterTools", "SmarterMail"),
           ("sftpgo", "drakkan", "sftpgo"), ("owncast", "owncast", "owncast/owncast"), ("sftpgo", "n/a", "drakkan/sftpgo")]
    no = [("PHP", "chrome-php", "chrome"), ("Chrome", "chrome-php", "chrome"), ("Chrome", "chrome-php", "chrome-php/chrome"), ("PHP", "PHPCRM", "PHP HR"),
          ("PHP", "oretnom23", "php-travel-agency-system"), ("Windows", "LY Corporation", "LINE client for Windows"),
          ("Linux", "Red Hat", "Red Hat Enterprise Linux 10"), ("ESXi", "Dell", "iDRAC Service Module Installer for VMware ESXi"),
          ("Docker", "", ""), ("nginx", "F5", "BIG-IP")]
    for t, v, p in yes:
        assert CL.matches(entry(t), v, p), (t, v, p)
    for t, v, p in no:
        assert not CL.matches(entry(t), v, p), (t, v, p)


def test_a_product_without_its_own_source_shows_up():
    d = db(("Proxmox", "Proxmox"))
    load(d, record("CVE-2026-157312", "Proxmox Server Solutions GmbH", "spiceterm", "3.4.3", 9.9),
         record("CVE-2026-10001", "Someone", "Something else"))
    got = page(d)
    v = got["cr:proxmox-server-solutions-gmbh:2026-12-22"]
    assert len(got) == 1 and v["group"] == "soon" and v["ours"] == ["Proxmox"] and v["cvss"] == 9.9
    assert "3.4.3" in app.V.why_text(v)


def test_a_vendors_day_is_one_entry():
    d = db(("Chrome", "Chrome"))
    load(d, *[record(f"CVE-2026-{10000 + n}", "Google", "Chrome", "159.0.1", 5 + n / 100) for n in range(100, 140)])
    v, = page(d).values()
    assert v["cveCount"] == 40 and v["title"] == "Chrome: 40 vulnerabilities"


def test_kernel_and_microsoft_records_are_left_out():
    d = db(("Linux", "Linux"), ("Windows", "Windows, Microsoft Windows"))
    load(d, record("CVE-2026-10001", "Linux", "Linux"), record("CVE-2026-10002", "Microsoft", "Windows"), record("CVE-2026-10003", "A", "B"))
    assert [r[0] for r in d.execute("SELECT cve FROM cvelist")] == ["CVE-2026-10003"] and page(d) == {}


def test_a_cve_another_source_has_stays_there_and_becomes_ours():
    # VulnCheck called the exploited ESXi bug "cloud_foundation": the record says it's ESX
    d = db(("ESXi", "VMware ESX, ESXi"), ("vCenter", "vCenter"))
    app.upsert_item(d, {"id": "vc:CVE-2026-10009", "source": "vulncheck", "title": "VMware cloud_foundation", "link": "https://x",
                        "published": "2026-12-20", "updated": "2026-12-20", "cves": ["CVE-2026-10009"], "tags": ["VMware"], "fingerprint": "1"})
    d.execute("INSERT INTO cve(id) VALUES('CVE-2026-10009')")
    load(d, record("CVE-2026-10009", "VMware", "VMware ESX", "8.0.3", 9.8), record("CVE-2026-10010", "VMware", "vCenter", "8.0.3", 9.8))
    got = page(d)
    assert got["vc:CVE-2026-10009"]["ours"] == ["ESXi"]         # not vCenter, which only shares the day
    assert got["cr:vmware:2026-12-22"]["cveIds"] == ["CVE-2026-10010"]


def test_records_after_patched_start_a_new_entry():
    d = db(("Proxmox", "Proxmox"))
    load(d, record("CVE-2026-10001", "Proxmox", "a"))
    d.execute("INSERT INTO triage VALUES('cr:proxmox:2026-12-22', 'patched', '', 'x', ?)", (time.time() + 0.01,))
    time.sleep(0.05)
    load(d, record("CVE-2026-10001", "Proxmox", "a", updated="2"), record("CVE-2026-10002", "Proxmox", "b"))
    got = page(d)
    assert got["cr:proxmox:2026-12-22"]["group"] == "done" and got["cr:proxmox:2026-12-22"]["cveIds"] == ["CVE-2026-10001"]
    assert got["cr:proxmox:2026-12-22.2"]["group"] == "soon"


def test_fixed_in_the_version_you_run():
    d = db(("n8n", "n8n", "2.50.6"))
    load(d, record("CVE-2026-10001", "n8n-io", "n8n", "2.49.0"))
    v, = page(d).values()
    assert v["group"] == "done" and v["autoDone"]


def test_rejected_and_changed_records():
    d = db(("Proxmox", "Proxmox"))
    load(d, record("CVE-2026-10001", "Proxmox", "a", cvss=None), record("CVE-2026-10002", "Proxmox", "a"))
    load(d, record("CVE-2026-10001", "Proxmox", "a", cvss=9.0, updated="2"), record("CVE-2026-10002", "Proxmox", "a", state="REJECTED"))
    v, = page(d).values()
    assert v["cveIds"] == ["CVE-2026-10001"] and v["cvss"] == 9.0


def test_adding_a_product_shows_its_recent_records_at_once():
    d = db()
    load(d, record("CVE-2026-10001", "Proxmox", "a"))
    assert page(d) == {}
    got = app.inventory_preview(d, entry("Proxmox"))
    assert got["count"] == 1 and got["examples"][0]["group"] == "soon"


class Github:
    """Serves the given files; everything else is a 404."""
    def __init__(self, files, fail=()):
        self.files, self.fail, self.asked = files, fail, []

    def get(self, url, **k):
        name = url.rsplit("/", 1)[-1]
        self.asked.append(name)
        me = self

        class R:
            status = 500 if name in me.fail else 200 if name in me.files else 404
            content_length = None
            async def read(self): return me.files[name]
            async def __aenter__(self): return self
            async def __aexit__(self, *a): pass
        return R()


def test_reads_today_and_catches_up_once():
    d = db()
    files = {"2026-12-23_delta_CVEs_at_1300Z.zip": zipped(record("CVE-2026-10001", "A", "a", published="2026-12-23"))}
    files.update({f"2026-12-{n:02d}_delta_CVEs_at_end_of_day.zip": zipped(record(f"CVE-2026-{10000 + n}", "A", "a", published=f"2026-12-{n:02d}"))
                  for n in range(10, 23)})
    g = Github(files)
    n, catching_up = asyncio.run(CL.refresh(d, g, now=NOW))
    assert g.asked[:2] == ["2026-12-23_delta_CVEs_at_1400Z.zip", "2026-12-23_delta_CVEs_at_1300Z.zip"]
    assert n == 1 + CL.DAYS_PER_RUN and catching_up
    for _ in range(3):
        n, catching_up = asyncio.run(CL.refresh(d, g, now=NOW))
    assert n == 14 and not catching_up
    g.asked.clear()
    asyncio.run(CL.refresh(d, g, now=NOW))
    assert len(g.asked) == 2        # only today's


def test_github_trouble():
    d = db()
    day = "2026-12-22_delta_CVEs_at_end_of_day.zip"
    today = {"2026-12-23_delta_CVEs_at_1400Z.zip": zipped(record("CVE-2026-10001", "A", "a"))}
    asyncio.run(CL.refresh(d, Github(today, fail=[day]), log=lambda *a: None, now=NOW))
    assert "2026-12-22" not in CL.days_read(d)      # asked again next time
    for session in (Github({}, fail=[day]), Github({"2026-12-23_delta_CVEs_at_1400Z.zip": b"half a file"})):
        try:
            asyncio.run(CL.refresh(d, session, log=lambda *a: None, now=NOW))
            assert False
        except (RuntimeError, zipfile.BadZipFile):
            pass


def test_a_crawling_download_is_tried_again():
    d = db()
    g = Github({"2026-12-23_delta_CVEs_at_1400Z.zip": zipped(record("CVE-2026-10001", "A", "a"))})
    real, calls = CL._download, []

    async def slow_once(session, tag, name):
        calls.append(name)
        if len(calls) == 1:
            raise TimeoutError
        return await real(session, tag, name)
    CL._download = slow_once
    try:
        n, _ = asyncio.run(CL.refresh(d, g, log=lambda *a: None, now=NOW))
    finally:
        CL._download = real
    assert n == 1 and calls[0] == calls[1]


def test_coverage():
    d = db()
    load(d, record("CVE-2026-10001", "traefik", "traefik"))
    d.execute("INSERT INTO kev(cve, vendor, product) VALUES('CVE-2023-1', 'SmarterTools', 'SmarterMail')")
    traefik, mail, typo, linux = COV.coverage(d, [entry("Traefik"), entry("SmarterMail"), entry("Restreemer"), entry("Linux")])
    assert traefik["known"] and traefik["records"] == [{"product": "traefik", "count": 1}]
    assert mail["known"] and mail["records"] == []
    assert not typo["known"] and linux["leftOut"]


helpers.run_tests(globals())
