"""Makers' own advisories, from real GitHub answers and SmarterMail's real release notes."""
import asyncio
import json
from datetime import date

import helpers
import app
import coverage as COV
import inventory as INV
import makers as MK

GH = json.loads((helpers.FIXTURES / "github_advisories.json").read_text())
NOTES = (helpers.FIXTURES / "smartermail_notes.html").read_text()
TODAY = date(2026, 12, 23)


def entry(name, version="", terms=None, repo=""):
    return {"name": name, "terms": terms or [name], "version": version, "repo": repo}


def db(*products):
    d = app.db_open()
    for t in ("maker", "triage", "items", "cve", "cvelist", "cvelist_product", "inventory", "kev", "vckev"):
        d.execute(f"DELETE FROM {t}")
    d.execute("DELETE FROM meta WHERE key='maker_read'")
    for p in products:
        MK.store(d, p, MK.parse_smartermail(NOTES) if p == "smartermail" else MK.parse_github(GH[p]))
    return d


def vulns(d, *entries):
    real = MK.date
    MK.date = type("D", (), {"today": staticmethod(lambda: TODAY)})
    try:
        return {v["id"]: v for v in app.build_state(d, list(entries))["vulns"] if v["id"].startswith("mk:")}
    finally:
        MK.date = real


def why(v):
    return "".join(t for t, _ in v["why"])


def test_reads_github():
    a = {x["title"]: x for x in MK.parse_github(GH["n8n"])}["Onfleet Node Allows Members to Execute Code in the Main Process"]
    assert (a["severity"], a["cvss"], a["cve"], a["published"]) == ("high", 8.7, None, "2026-12-23")
    assert a["summary"].startswith("The Onfleet node did not check") and a["link"].endswith("GHSA-74cg-w924-5fhq")
    for bad in ({"message": "rate limit"}, None):
        try:
            MK.parse_github(bad)
        except RuntimeError:
            continue
        raise AssertionError("not a list")


def test_ranges():
    assert MK.intervals(">= 2.0.13, < 2.0.15, >= 2.3.6, < 2.3.9") == [((2, 0, 13), (2, 0, 15), False), ((2, 3, 6), (2, 3, 9), False)]
    assert MK.intervals(">= 2.4.0 <= 2.7.6") == [((2, 4, 0), (2, 7, 6), True)]
    assert MK.intervals(">= 33.0.0, >= 34.0.0") == [((33, 0, 0), None, False), ((34, 0, 0), None, False)]
    assert MK.intervals(">=v19.03.0, <v29.2.0") == [((19, 3, 0), (29, 2, 0), False)]
    assert MK.intervals(">= 1.5.0-rc.1, <= 1.5.3") == [((1, 5, 0), (1, 5, 3), True)]
    assert MK.intervals(">= v3.8.0-rc.1, <= v3.8.0-rc.3") == [((3, 8, 0), (3, 8, 0), False)]      # no released version
    for unreadable in ("", "all versions", "2.x", "< 2.5 and later"):
        assert MK.intervals(unreadable) is None, unreadable


def test_versions_against_real_advisories():
    def got(product, name, version, i=0):
        n = MK.check(entry(name, version), product, [MK.parse_github(GH[product])[i]])
        return (n[0]["state"], n[0]["fix"]) if n else None
    assert got("n8n", "n8n", "2.50.6") == ("upgrade", "2.50.19")
    assert got("n8n", "n8n", "2.50.19") == ("fixed", "2.50.19")
    assert got("n8n", "n8n", "3.8.0") == ("upgrade", "3.8.1")
    assert got("n8n", "n8n", "4.0.0") == ("fixed", "3.8.1") or got("n8n", "n8n", "4.0.0") == ("notaffected", None)
    assert got("sftpgo", "SFTPGo", "2.7.6") == ("upgrade", "2.8.0")
    assert got("sftpgo", "SFTPGo", "2.8.0") == ("fixed", "2.8.0")
    assert got("nextcloud", "Nextcloud", "34.0.6") == ("fixed", "34.0.6")
    assert got("nextcloud", "Nextcloud", "34.0.5") == ("upgrade", "34.0.6")
    assert got("nextcloud", "Nextcloud", "36.0.0") == ("notaffected", None)
    assert got("containerd", "containerd", "2.3.8") == ("upgrade", "2.3.9")
    assert got("containerd", "containerd", "2.4.4") == ("fixed", "2.4.4")
    assert got("php", "PHP", "8.3.37") == ("upgrade", "8.3.38")


def test_a_version_after_its_lines_fix():
    n8n = lambda *fixes: [{"package": "n8n", "range": f"< {f}", "patched": f">= {f}"} for f in fixes]
    nov = n8n("1.123.96", "2.47.6", "2.48.3", "3.2.2")         # a real one, 2026-11-13
    assert MK.verdict("2.50.6", nov) == ("fixed", "2.48.3")
    assert MK.verdict("2.48.2", nov) == ("upgrade", "2.48.3") and MK.verdict("2.40.0", nov) == ("upgrade", "2.47.6")
    assert MK.verdict("3.1.0", nov) == ("upgrade", "3.2.2") and MK.verdict("1.100.0", nov) == ("upgrade", "1.123.96")
    # a range that starts on your major version still counts, also above another line's fix
    own = [{"package": "x", "range": ">= 2.0.0, < 2.0.15", "patched": "2.0.15"}, {"package": "x", "range": ">= 2.3.0", "patched": ""}]
    assert MK.verdict("2.3.5", own) == ("recaffected", None) and MK.verdict("2.1.0", own) == ("notaffected", None)


def test_what_cant_be_compared_gets_no_verdict():
    nc = MK.parse_github(GH["nextcloud"])
    app_only = next(a for a in nc if a["vulns"][0]["package"] == "Collectives")
    assert MK.check(entry("Nextcloud", "34.0.6"), "nextcloud", [app_only]) == []        # an app's version isn't the server's
    assert MK.check(entry("Nextcloud", "34.0.6"), "nextcloud", [nc[0], app_only]) == []  # one unknown: no "fixed" for the entry
    docker = entry("Docker", "29.10.1", ["Docker", "containerd", "runc", "Moby"])
    assert MK.check(docker, "docker", [MK.parse_github(GH["docker"])[0]])[0]["state"] == "fixed"
    assert MK.check(docker, "runc", MK.parse_github(GH["runc"])[:1]) == []              # Docker's version isn't runc's
    assert MK.check(entry("n8n", ""), "n8n", MK.parse_github(GH["n8n"])) == []


def test_a_release_line():
    t = MK.parse_github(GH["traefik"])
    v3 = [a for a in t if all("/v3" in v["package"] for v in a["vulns"])]
    both = [a for a in t if a not in v3]
    e = entry("Traefik", "2.11")
    assert len(v3) == 2 and [MK.check(e, "traefik", [a])[0]["state"] for a in v3] == ["notaffected"] * 2
    n = MK.check(e, "traefik", both)[0]
    assert (n["state"], n["fix"]) == ("line", "2.11.67")
    assert MK.check(entry("Traefik", "2.11.67"), "traefik", t)[0]["state"] == "fixed"


def test_entries_on_the_page():
    d = db("n8n", "traefik", "sftpgo")
    v = vulns(d, entry("n8n", "2.50.6"), entry("Traefik", "2.11"))
    n = v["mk:n8n:2026-12-23"]
    assert n["group"] == "soon" and n["cvss"] == 8.7 and n["ours"] == ["n8n"] and "7 security advisories" in n["title"]
    assert "upgrade to 2.50.19" in why(n) and "n8n" in n["reportedBy"]
    t = v["mk:traefik:2026-12-18"]
    assert len(t["maker"]["openIds"]) == 1 and "2 more from that day are fixed in your version or don't affect it" in why(t)
    assert "2.11.67 or later" in why(t) and t["group"] == "soon"
    assert not any(k.startswith("mk:sftpgo") for k in v)            # not on the list
    done = vulns(d, entry("n8n", "2.50.19"))["mk:n8n:2026-12-23"]
    assert done["group"] == "done" and done["autoDone"]
    nov = vulns(d, entry("n8n", ""))["mk:n8n:2026-12-23"]
    assert nov["group"] == "soon" and "Fixed in 3.8.1, 3.7.5, 2.50.19, 1.123.112." in why(nov)


def test_undecided_isnt_closed_by_the_cve_record():
    d = db("n8n")
    rows = MK.parse_github(GH["n8n"])
    rows[0]["cve"] = "CVE-2026-900001"
    rows[1]["vulns"] = [{"package": "n8n", "range": "some versions", "patched": ""}]
    MK.store(d, "n8n", rows)
    d.execute("INSERT INTO cvelist(cve, published, updated, title, descr, affected, link, seen) VALUES(?,?,?,?,?,?,?,1)",
              ("CVE-2026-900001", "2026-12-23", "x", "t", "d", json.dumps([{"vendor": "n8n-io", "product": "n8n", "defaultStatus": None,
               "versions": [{"version": "0", "lessThan": "2.0.0", "status": "affected"}]}]), "https://x"))
    d.execute("INSERT INTO cvelist_product VALUES('n8n-io', 'n8n', 'CVE-2026-900001')")
    v = app.build_state(d, [entry("n8n", "2.50.19")])["vulns"]
    assert [(x["id"], x["group"]) for x in v] == [("mk:n8n:2026-12-23", "aware")]    # open (a Medium is left), and no second entry for the record


def test_a_record_pointing_back_joins():
    d = db("n8n")
    d.execute("INSERT INTO cvelist(cve, published, updated, title, descr, affected, link, seen) VALUES(?,?,?,?,?,?,?,1)",
              ("CVE-2026-900002", "2026-12-23", "x", "t", "d", json.dumps([{"vendor": "n8n-io", "product": "n8n", "versions": []}]),
               "https://github.com/n8n-io/n8n/security/advisories/GHSA-74cg-w924-5fhq"))
    d.execute("INSERT INTO cvelist_product VALUES('n8n-io', 'n8n', 'CVE-2026-900002')")
    v = app.build_state(d, [entry("n8n", "2.50.6")])["vulns"]
    assert [x["id"] for x in v] == ["mk:n8n:2026-12-23"] and v[0]["cveIds"] == ["CVE-2026-900002"]


def test_smartermail():
    b = {x["id"]: x for x in MK.parse_smartermail(NOTES)}
    assert b["build-9847"]["published"] == "2026-12-17" and "2 security fixes" in b["build-9847"]["title"]
    assert b["build-9518"]["severity"] == "critical" and "Critical security fixes" in b["build-9518"]["summary"]
    d = db("smartermail")
    v = vulns(d, entry("SmarterMail", "Build 9840"))
    assert v["mk:smartermail:2026-12-17"]["group"] != "done" and "upgrade to build 9847" in why(v["mk:smartermail:2026-12-17"])
    assert v["mk:smartermail:2026-12-10"]["group"] == "done"
    assert vulns(d, entry("SmarterMail", "100.0.9847"))["mk:smartermail:2026-12-17"]["group"] == "done"
    try:
        MK.parse_smartermail("<html>new design</html>")
    except RuntimeError:
        return
    raise AssertionError("a page without builds is an error")


def test_late_advisories_arent_hidden():
    d = db()
    rows = MK.parse_github(GH["n8n"])
    MK.store(d, "n8n", rows[:3])
    d.execute("UPDATE maker SET seen=5")
    d.execute("INSERT INTO triage VALUES('mk:n8n:2026-12-23', 'patched', '', 'x', 10)")
    MK.store(d, "n8n", rows)
    got = {i["id"]: len(i["extra"]["advisories"]) for i in MK.items(d, [entry("n8n")], TODAY)}
    assert got == {"mk:n8n:2026-12-23": 3, "mk:n8n:2026-12-23.2": 4}


def test_an_empty_answer_keeps_what_we_have():
    d = db("n8n")
    try:
        MK.store(d, "n8n", [])
    except RuntimeError:
        assert d.execute("SELECT COUNT(*) FROM maker").fetchone()[0] == 7
        return
    raise AssertionError("should complain")


def test_repositories():
    assert MK.clean_repo("https://github.com/go-gitea/gitea/security/advisories") == "go-gitea/gitea" == MK.clean_repo("go-gitea/gitea.git")
    assert MK.clean_repo(" ") == ""
    for bad in ("gitea", "https://evil.example/a/b", "../../x", "a/..", "a b/c"):
        try:
            MK.clean_repo(bad)
        except MK.RepoError:
            continue
        raise AssertionError(bad)
    assert MK.products_of(entry("Gitea", repo="nonsense")) == []       # half-typed in the form
    assert [p["key"] for p in MK.products_of(entry("Gitea", repo="https://github.com/go-gitea/gitea"))] == ["go-gitea/gitea"]
    assert MK.own_repo(entry("n8n", repo="N8N-io/n8n")) is None        # built in
    e = entry("Gitea", "1.25.1", repo="go-gitea/gitea")
    assert [p["key"] for p in MK.products_of(e)] == ["go-gitea/gitea"]
    adv = [{"vulns": [{"package": "code.gitea.io/gitea", "range": "< 1.25.4", "patched": "1.25.4"}]}]
    assert MK.check(e, "go-gitea/gitea", adv)[0]["fix"] == "1.25.4"


def test_the_list_keeps_the_repository():
    d = db()
    i = INV.save(d, {"name": "Gitea", "repo": "go-gitea/gitea"}, "t")
    INV.save(d, {"id": i, "name": "Gitea", "version": "1.2.3"}, "t")       # a page from before the update
    assert INV.entries(d)[0]["repo"] == "go-gitea/gitea"
    INV.save(d, {"id": i, "name": "Gitea", "repo": ""}, "t")
    assert INV.entries(d)[0]["repo"] == ""


def test_one_failure_doesnt_cost_the_others():
    d, real = db(), MK.fetch

    async def fake(session, p):
        if p["key"] == "traefik":
            raise RuntimeError("HTTP 403")
        return MK.parse_github(GH.get(p["key"], []))
    MK.fetch = fake
    try:
        n, new, problems = asyncio.run(MK.refresh(d, None, []))
        assert problems == ["Traefik: HTTP 403"] and "n8n" in new and "traefik" not in new and n > 20
        assert asyncio.run(MK.refresh(d, None, []))[1] == []
    finally:
        MK.fetch = real


def test_coverage():
    d = db("n8n")
    c, o = COV.coverage(d, [entry("n8n"), entry("Owncast")])
    assert c["known"] and c["makers"] == [{"name": "n8n", "count": 7, "read": True, "url": "https://github.com/n8n-io/n8n/security/advisories"}]
    assert o["makers"][0]["read"] is False
    assert COV.coverage(d, [entry("Apple")])[0]["links"][0]["url"].startswith("https://support.apple.com")


helpers.run_tests(globals())
