"""Affected versions from CVE records, for products on What we run with a version (cverecord.py)."""
import json
import time

import helpers
import app  # noqa: E402
import cverecord as CR  # noqa: E402
import ssvc as SSVC  # noqa: E402

# the real CNA block of CVE-2026-126385 (n8n OAuth2 callback flaw)
N8N_RECORD = {"cveMetadata": {"datePublished": "2026-12-08T00:00:00Z"}, "containers": {"cna": {"affected": [
    {"vendor": "n8n-io", "product": "n8n", "versions": [
        {"version": "2.46.0", "status": "affected", "versionType": "semver", "lessThan": "2.46.1"},
        {"version": "2.46.1", "status": "unaffected", "versionType": "semver"}]},
    {"vendor": "n8n-io", "product": "n8n", "versions": [
        {"version": "0", "status": "affected", "versionType": "semver", "lessThan": "2.45.5"},
        {"version": "2.45.5", "status": "unaffected", "versionType": "semver"}]},
    {"vendor": "n8n-io", "product": "n8n", "versions": [
        {"version": "3.0.0", "status": "affected", "versionType": "semver", "lessThan": "3.0.1"},
        {"version": "3.0.1", "status": "unaffected", "versionType": "semver"}]}]}}}
N8N = CR.parse_affected(N8N_RECORD)
CVE = "CVE-2026-126385"


def entry(version, name="n8n", terms=("n8n",)):
    return {"name": name, "terms": list(terms), "version": version}


def state(version, records=None, cves=(CVE,), e=None):
    n = CR.check(e or entry(version), records if records is not None else {CVE: N8N}, list(cves))
    return n and (n["state"], n["fix"])


def test_n8n_2_50_6_is_outside_every_affected_range():
    assert state("2.50.6") == ("notaffected", None)


def test_affected_versions_get_the_right_fix():
    assert state("2.40.0") == ("upgrade", "2.45.5")
    assert state("2.46.0") == ("upgrade", "2.46.1")
    assert state("3.0.0") == ("upgrade", "3.0.1")
    assert state("2.45.5") == ("notaffected", None)


def test_no_verdict_without_a_full_version():
    assert state("2.x") is None and state("2.50") is None and state("") is None


def test_no_verdict_when_a_cve_is_unread_or_silent_about_the_product():
    assert state("2.50.6", records={}) is None
    other = CR.parse_affected({"containers": {"cna": {"affected": [
        {"vendor": "x", "product": "Something else", "versions": [{"version": "0", "lessThan": "1.0", "status": "affected"}]}]}}})
    assert state("2.50.6", records={CVE: N8N, "CVE-2026-2": other}, cves=(CVE, "CVE-2026-2")) is None


def test_product_must_be_yours_not_just_share_a_word():
    plugin = CR.parse_affected({"containers": {"cna": {"affected": [
        {"vendor": "someone", "product": "PHP Everywhere", "versions": [{"version": "0", "lessThan": "3.0.0", "status": "affected"}]}]}}})
    assert CR.check(entry("8.3.10", "PHP", ["PHP"]), {CVE: plugin}, [CVE]) is None


def test_ranges_that_arent_plain_numbers_decide_nothing():
    odd = CR.parse_affected({"containers": {"cna": {"affected": [
        {"vendor": "n8n-io", "product": "n8n", "versions": [{"version": "2.46.x", "lessThan": "2.46.1", "status": "affected"}]}]}}})
    assert state("2.50.6", records={CVE: odd}) is None


def test_default_status_affected_decides_nothing():
    rec = CR.parse_affected({"containers": {"cna": {"affected": [
        {"vendor": "n8n-io", "product": "n8n", "defaultStatus": "affected",
         "versions": [{"version": "3.0.1", "status": "unaffected"}]}]}}})
    assert state("2.50.6", records={CVE: rec}) is None


def test_and_later_and_less_than_or_equal():
    rec = CR.parse_affected({"containers": {"cna": {"affected": [
        {"vendor": "n8n-io", "product": "n8n", "versions": [
            {"version": "2.48.0", "lessThan": "*", "status": "affected"},
            {"version": "1.0.0", "lessThanOrEqual": "1.9.9", "status": "affected"}]}]}}})
    assert state("2.50.6", records={CVE: rec}) == ("recaffected", None)
    assert state("1.9.9", records={CVE: rec}) == ("recaffected", None)
    assert state("2.0.0", records={CVE: rec}) == ("notaffected", None)


# --- end to end: the n8n VulnCheck item --------------------------------------

def fresh():
    db = app.db_open()
    for t in ("items", "cve", "kev", "vckev", "triage", "inventory", "ssvc_cve"):
        db.execute(f"DELETE FROM {t}")
    return db


def add_vc(db):
    recent = (app.datetime.now(app.timezone.utc).date() - app.timedelta(days=5)).isoformat()
    db.execute("INSERT INTO items(id, source, title, link, published, updated, category, headline, summary, body, cves, tags, extra, fingerprint, first_seen, changed_at, active)"
               " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1)",
               (f"vc:{CVE}", "vulncheck", "n8n", "https://x", recent, recent, "", "Missing Authentication", "s", "",
                json.dumps([CVE]), json.dumps(["n8n"]), "{}", "x", 0, 0))
    db.execute("INSERT INTO cve(id, cvss) VALUES(?, 7.7)", (CVE,))
    db.execute("INSERT INTO vckev VALUES(?,?,?,?,?,?,?,?,?,?,?)",
               (CVE, "n8n", "n8n", "Missing Authentication", "", recent, None, "Unknown", "[]", "[]", 0))


def vuln(db, version):
    inv = [entry(version)]
    return next(v for v in app.build_state(db, inv)["vulns"] if v["id"] == f"vc:{CVE}")


def why(v):
    return "".join(t for t, _ in v["why"])


def test_n8n_item_goes_to_done_once_the_record_is_read():
    db = fresh()
    add_vc(db)
    assert vuln(db, "2.50.6")["group"] == "act"       # record not read yet: no verdict
    db.execute("INSERT INTO ssvc_cve(cve, ssvc, looked, published, affected) VALUES(?,?,?,?,?)",
               (CVE, None, time.time(), "2026-12-08", json.dumps(N8N)))
    v = vuln(db, "2.50.6")
    assert v["group"] == "done", (v["group"], why(v))
    assert "outside the versions the CVE record lists as affected" in why(v), why(v)
    v = vuln(db, "2.40.0")
    assert v["group"] == "act" and "upgrade to 2.45.5" in why(v), (v["group"], why(v))


def test_ssvc_rereads_records_read_before_affected_was_kept():
    db = fresh()
    db.execute("INSERT INTO ssvc_cve(cve, ssvc, looked, published, affected) VALUES('CVE-2026-1', NULL, ?, '2026-01-01', NULL)", (time.time(),))
    db.execute("INSERT INTO ssvc_cve(cve, ssvc, looked, published, affected) VALUES('CVE-2026-2', NULL, ?, '2026-01-01', '[]')", (time.time(),))
    assert SSVC.candidates(db, ["CVE-2026-1", "CVE-2026-2"], []) == ["CVE-2026-1"]


helpers.run_tests(globals())
