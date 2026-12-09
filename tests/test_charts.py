"""Charts tab numbers."""
import helpers
import app  # noqa: E402
import charts as C  # noqa: E402


def vuln(i, group, ours=(), triage=None):
    return {"id": f"v{i}", "title": f"Item {i}", "group": group, "cvss": 9.0, "epss": 0.1, "exploited": True,
            "usnPrimary": False, "ubuntuPriority": None, "ours": list(ours), "triage": triage}


def test_waiting_for_a_look_also_counts_what_we_run():
    vulns = [vuln(1, "act", ["IIS"]), vuln(2, "act"), vuln(3, "soon"), vuln(4, "soon", ["Linux"]),
             vuln(5, "act", ["Linux"], triage={"state": "investigating", "at": 0}), vuln(6, "aware", ["Linux"]),
             vuln(7, "done", ["Linux"])]
    p = C.build(app.db_open(), vulns, [])["progress"]
    assert p["untriagedUrgent"] == 4, p          # every product
    assert p["untriagedUrgentOurs"] == 2, p      # IIS + Linux; triaged, awareness and done don't count


helpers.run_tests(globals())
