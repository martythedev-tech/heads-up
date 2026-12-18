"""What we run: checks on what was typed (invcheck.py)."""
import json
from datetime import date

import helpers
import app  # noqa: E402
import invcheck as IC  # noqa: E402

TODAY = date(2026, 12, 18)


def fresh():
    db = app.db_open()
    for t in ("items", "msrc", "fortinet", "truenas", "ssvc_cve", "inventory"):
        db.execute(f"DELETE FROM {t}")
    db.execute("DELETE FROM meta WHERE key='nodejs_schedule'")
    IC._cache.update(key=None, ctx=None)
    return db


def item(db, iid, source, title, tags=(), extra=None, active=1):
    db.execute("INSERT INTO items(id, source, title, cves, tags, extra, first_seen, changed_at, active)"
               " VALUES(?,?,?,?,?,?,?,?,?)",
               (iid, source, title, "[]", json.dumps(list(tags)), json.dumps(extra or {}), 1.0, 1.0, active))


def seeded():
    db = fresh()
    item(db, "ms:1", "msrc", "Windows Kernel EoP", ["Windows Kernel"])
    item(db, "ms:2", "msrc", "Windows SMB RCE", ["Windows SMB"])
    item(db, "kev:1", "kev", "Microsoft Windows: Use After Free", ["Microsoft"])
    db.execute("INSERT INTO msrc(cve, release, released) VALUES('CVE-1', '2026-Nov', '2026-11-10')")
    db.execute("INSERT INTO msrc(cve, release, released) VALUES('CVE-2', '2026-Dec', '2026-12-09')")
    item(db, "fn:1", "fortinet", "FortiOS heap overflow", ["FortiOS"], {"products": ["FortiOS"]})
    db.execute("INSERT INTO fortinet(id, fixes, ranges) VALUES('FG-IR-1', ?, '[]')",
               (json.dumps(["FortiOS 7.4: Upgrade to 7.4.13 or above", "FortiOS 7.6: Upgrade to 7.6.9 or above"]),))
    item(db, "usn:1", "ubuntu", "OpenSSL vulnerabilities", [], {"packages": ["openssl"]})
    item(db, "kev:2", "kev", "Nextcloud: Server-Side Request Forgery", ["Nextcloud"])
    db.execute("INSERT OR REPLACE INTO meta VALUES('nodejs_schedule', ?)", (json.dumps({"v22": {}, "v24": {}, "v26": {}}),))
    item(db, "kev:3", "kev", "n8n: Missing Authorization", ["n8n-io"])
    db.execute("INSERT INTO ssvc_cve(cve, affected) VALUES('CVE-9', ?)", (json.dumps(
        [{"vendor": "n8n-io", "product": "n8n", "versions": []},
         {"vendor": "Apple", "product": "macOS", "versions": []},
         {"vendor": "Apple", "product": "iOS and iPadOS", "versions": []}]),))
    ctx = IC.context(db)
    ctx["today"] = TODAY
    return db, ctx


def levels(found):
    return [f["level"] for f in found]


def run(ctx, name, terms, version, others=()):
    return IC.check({"name": name, "terms": terms, "version": version}, ctx, others)


def problems(found):
    """Errors and warnings only (an entry matching nothing in the test feed also gets a note)."""
    return [f for f in found if f["level"] != "note"]


def test_windows_with_a_version_number_instead_of_a_month_is_an_error():
    _, ctx = seeded()
    found = run(ctx, "Microsoft Windows", ["Windows"], "11")
    assert levels(found) == ["error"], found
    assert "month you're patched through" in found[0]["text"]


def test_a_month_that_hasnt_happened_and_a_month_13_are_errors():
    _, ctx = seeded()
    assert "hasn't happened yet" in run(ctx, "Microsoft Windows", ["Windows"], "2027-03")[0]["text"]
    assert "isn't a month" in run(ctx, "Microsoft Windows", ["Windows"], "2026-13, 2026-12")[0]["text"]


def test_an_out_of_date_patch_month_is_a_warning_and_the_current_one_is_fine():
    _, ctx = seeded()
    found = run(ctx, "Microsoft Windows", ["Windows"], "2026-11")
    assert levels(found) == ["warning"] and "December 2026" in found[0]["text"], found
    assert run(ctx, "Microsoft Windows", ["Windows"], "2026-12") == []
    assert run(ctx, "Microsoft Windows", ["Windows"], "December 2026") == []


def test_ubuntu_point_typo_is_an_error_with_a_suggestion():
    _, ctx = seeded()
    found = run(ctx, "Ubuntu", ["Ubuntu"], "24.0.4")
    assert levels(found)[0] == "error" and "did you mean 24.04" in found[0]["text"], found
    assert "error" not in levels(run(ctx, "Ubuntu", ["Ubuntu"], "24.04, 22.04.5"))
    assert "noble" in run(ctx, "Ubuntu", ["Ubuntu"], "24.04")[-1]["text"]
    assert levels(run(ctx, "Ubuntu", ["Ubuntu"], "23.04")) == ["warning"]


def test_fortinet_version_newer_than_any_advisory_names_is_a_warning():
    _, ctx = seeded()
    found = run(ctx, "FortiGate", ["FortiGate", "FortiOS"], "7.4.31")
    assert levels(found) == ["warning"] and "newest: 7.4.13" in found[0]["text"], found
    assert run(ctx, "FortiGate", ["FortiGate", "FortiOS"], "7.4.13") == []
    assert run(ctx, "FortiGate", ["FortiGate", "FortiOS"], "7.4.x") == []
    assert "never mention a 7.5 line" in run(ctx, "FortiGate", ["FortiOS"], "7.5.2")[0]["text"]


def test_fortinet_version_that_cant_be_read_is_an_error():
    _, ctx = seeded()
    assert levels(run(ctx, "FortiGate", ["FortiOS"], "latest")) == ["error"]


def test_node_line_that_doesnt_exist_is_an_error():
    _, ctx = seeded()
    assert "no Node.js 42" in problems(run(ctx, "Node.js", ["Node.js"], "42.1.0"))[0]["text"]
    assert problems(run(ctx, "Node.js", ["Node.js"], "24.22.3")) == []


def test_vmware_version_that_cant_be_read_is_an_error():
    _, ctx = seeded()
    assert levels(problems(run(ctx, "VMware vCenter", ["vCenter"], "eight"))) == ["error"]
    assert problems(run(ctx, "VMware vCenter", ["vCenter"], "8.0 U3m")) == []


def test_a_version_nothing_compares_says_so_and_names_the_cve_record_products():
    _, ctx = seeded()
    found = run(ctx, "Apple", ["Apple"], "27.3")
    assert levels(found) == ["note", "note", "note"], found  # also: nothing in the feeds names "Apple"
    assert "isn't compared with anything" in found[1]["text"]
    assert "macOS" in found[2]["text"] and "iOS and iPadOS" in found[2]["text"]


def test_cve_record_product_wants_three_numbers():
    _, ctx = seeded()
    assert run(ctx, "n8n", ["n8n"], "2.50.6") == []
    assert levels(run(ctx, "n8n", ["n8n"], "2.50")) == ["note"]


def test_a_typo_that_matches_nothing_gets_a_did_you_mean():
    _, ctx = seeded()
    found = run(ctx, "NextCloud", ["Nextclod"], "")
    assert levels(found) == ["warning"] and "Nextcloud" in found[0]["text"], found


def test_extra_words_that_match_nothing_are_fine_when_another_word_matches():
    _, ctx = seeded()
    assert run(ctx, "FortiGate", ["FortiGate", "FortiOS"], "") == []


def test_the_same_word_on_two_entries_is_a_warning_but_not_against_itself():
    _, ctx = seeded()
    others = [{"id": "a", "name": "Windows servers", "terms": ["Windows"]}]
    assert "also a word of “Windows servers”" in run(ctx, "Microsoft Windows", ["Windows"], "", others)[0]["text"]
    assert IC.check({"id": "a", "name": "Windows servers", "terms": ["Windows"], "version": ""}, ctx, others) == []


def test_saving_refuses_errors_but_not_warnings():
    db, _ = seeded()

    assert IC.errors(app.draft_findings(db, {"name": "Microsoft Windows", "terms": "Windows", "version": "11"}))
    assert not IC.errors(app.draft_findings(db, {"name": "FortiGate", "terms": "FortiGate, FortiOS", "version": "7.4.31"}))


def test_problem_count_counts_entries_with_warnings_or_errors_not_notes():
    db, _ = seeded()
    checks = {"a": [{"level": "note", "text": ""}], "b": [{"level": "warning", "text": ""}],
              "c": [{"level": "error", "text": ""}, {"level": "warning", "text": ""}], "d": []}
    assert IC.problems(checks) == 2


helpers.run_tests(globals())
