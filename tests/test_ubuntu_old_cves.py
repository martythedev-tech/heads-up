"""Heads Up: CVEs OSV doesn't know that are over a month old skip the Ubuntu tracker
(it hung on them every round) and are only rechecked weekly. Runs the real ubuntu_one()
and enrich() against a fake OSV + tracker."""
import asyncio
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import helpers
import app  # noqa: E402

OLD = "CVE-2025-54249"     # Adobe AEM: published long ago, not in Ubuntu
NEW = "CVE-2026-150691"    # PHP: new, still "needs-triage" -> only the tracker knows
UNDATED = "CVE-2026-77777"  # no CVE record read yet
IN_NOTICE = "CVE-2024-11111"  # old, but a Ubuntu notice names it: OSV is lagging


def day(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).date().isoformat()


class Resp:
    def __init__(self, status, body=None):
        self.status, self.body = status, body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def json(self, content_type=None):
        return self.body


class Session:
    """OSV: 404 for everything. Tracker: answers, and records who asked."""
    def __init__(self):
        self.tracker = []

    def get(self, url, **k):
        if "osv.dev" in url:
            return Resp(404)
        cve = url.rsplit("/", 1)[-1].removesuffix(".json")
        self.tracker.append(cve)
        return Resp(200, {"priority": "medium", "packages": [
            {"name": "php8.3", "statuses": [{"release_codename": "noble", "status": "needs-triage"}]}]})


def make():
    db = sqlite3.connect(":memory:", isolation_level=None)
    db.row_factory = sqlite3.Row
    db.executescript(app.SCHEMA)
    app.INV.migrate(db)
    app.SSVC.migrate(db)
    for c, pub in ((OLD, day(400)), (NEW, day(5)), (IN_NOTICE, day(700))):
        db.execute("INSERT OR REPLACE INTO ssvc_cve(cve, ssvc, looked, published, affected) VALUES(?,?,?,?,?)",
                   (c, None, app.now(), pub, "[]"))
    for c in (OLD, NEW, UNDATED, IN_NOTICE):
        db.execute("INSERT INTO cve(id) VALUES(?)", (c,))
    f = app.Fetcher(db)
    f.session = Session()
    return f, db


def ask(f, c, in_notice=False):
    return asyncio.run(f.ubuntu_one(c, in_notice=in_notice))


def prio(db, c):
    return db.execute("SELECT ubuntu_priority FROM cve WHERE id=?", (c,)).fetchone()[0]


def test_old_cve_osv_does_not_know_skips_the_tracker():
    f, db = make()
    assert ask(f, OLD) is True
    assert f.session.tracker == []
    assert prio(db, OLD) == "not-in-ubuntu"


def test_new_cve_still_asks_the_tracker():
    f, db = make()
    assert ask(f, NEW) is True
    assert f.session.tracker == [NEW]
    assert prio(db, NEW) == "medium"


def test_unknown_publish_date_asks_the_tracker():
    f, db = make()
    ask(f, UNDATED)
    assert f.session.tracker == [UNDATED]


def test_old_cve_in_a_ubuntu_notice_asks_the_tracker():
    f, db = make()
    ask(f, IN_NOTICE, in_notice=True)
    assert f.session.tracker == [IN_NOTICE]


def test_is_old():
    assert app.is_old(day(31)) and not app.is_old(day(29))
    assert not app.is_old(None) and not app.is_old("") and not app.is_old("soon")


def test_enrich_rechecks_old_not_in_ubuntu_weekly_not_every_6_hours():
    f, db = make()
    db.execute("INSERT INTO items(id, source, cves, active) VALUES('k1','kev',?,1)", (json.dumps([OLD, NEW]),))
    seven_hours_ago = app.now() - 7 * 3600
    db.execute("UPDATE cve SET ubuntu_priority='not-in-ubuntu', ubuntu_at=? WHERE id IN (?,?)",
               (seven_hours_ago, OLD, NEW))
    asked = []

    async def lookup(c, in_notice=False):
        asked.append(c)
        return True

    async def noop(*a, **k):
        return 0

    async def get(*a, **k):
        return {"data": []}
    f.ubuntu_one, f.nvd_one, f.get = lookup, noop, get
    f.osv_priority = noop
    app.X.refresh_series = noop
    app.X.refresh_poc = noop
    app.SSVC.lookup = noop
    real_sleep = asyncio.sleep

    async def fast_sleep(_):
        await real_sleep(0)
    app.asyncio.sleep = fast_sleep
    asyncio.run(f.enrich())
    assert asked == [NEW], asked  # the new one: every 6 h; the old one waits for the week
    db.execute("UPDATE cve SET ubuntu_at=? WHERE id=?", (app.now() - 8 * 86400, OLD))
    asked.clear()
    asyncio.run(f.enrich())
    assert OLD in asked, asked


helpers.run_tests(globals())
