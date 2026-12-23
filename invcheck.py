"""Checks for What we run entries: is what was typed something Heads Up can use?

Each entry gets a list of findings, {level, text}:
  error    the version can't be read the way this product's source needs it
           (Windows "11" instead of a patch month, a month that hasn't happened,
           Ubuntu "24.0.4"); saving is refused
  warning  probably a mistake, saving is allowed: a version newer than anything the
           vendor has published on that line, a Patch Tuesday month that's out of
           date, a word that looks like a typo of a product in the feeds, the same
           word on two entries. Saved entries with warnings or errors are counted
           on the What we run button.
  note     worth knowing, not a problem: the version is only kept as a note,
           a word nothing in the feeds has named yet, what CVE records call the product

Everything is read from data Heads Up already has (feeds, fix lines, CVE records,
Node.js schedule); nothing here goes to the network.
"""
import difflib
import json
import re
import time
from collections import Counter, defaultdict
from datetime import date

import cverecord as CR
import makers as MK
import inventory as INV
import nodejs as NJ
import versions as VS
import vmware as VM
import vulns as V

MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
LOOKS_LIKE_MONTH = re.compile(r"(?<![\d.])(20\d\d)-(\d{1,2})(?![\d.])")
DOTTED = re.compile(r"(?<![\d.])\d+(?:\.\d+)+(?![\d.])")
UBUNTU_RELEASE = re.compile(r"^(\d\d)\.(04|10)(?:\.\d+)?$")
CACHE_SECONDS = 600
_cache = {"key": None, "at": 0, "ctx": None}


def _key(v):
    return tuple(int(x) for x in re.findall(r"\d+", v))


def _label(month):
    return f"{VS.MONTH_NAMES[month[1] - 1]} {month[0]}"


def context(db):
    """Everything the checks compare with, read once (cached for a few minutes)."""
    stamp = (db.execute("SELECT COUNT(*), MAX(first_seen), MAX(changed_at) FROM items").fetchone()[:],
             db.execute("SELECT MAX(looked) FROM ssvc_cve").fetchone()[0] if _has(db, "ssvc_cve") else None)
    if _cache["key"] == stamp and time.time() - _cache["at"] < CACHE_SECONDS:
        return _cache["ctx"]
    items = []
    for r in db.execute("SELECT source, title, tags, extra FROM items"):
        it = {"source": r["source"], "title": r["title"], "tags": json.loads(r["tags"] or "[]"),
              "extra": json.loads(r["extra"] or "{}")}
        it["text"] = INV.product_text(it)
        items.append(it)
    # Fortinet: the highest version each product's advisories name, per release line
    fortinet = defaultdict(dict)
    if _has(db, "fortinet"):
        for fixes, ranges in db.execute("SELECT fixes, ranges FROM fortinet"):
            for f in VS.fortinet_fixes(json.loads(fixes or "[]")):
                if f["fixed"]:
                    _top(fortinet[f["product"].lower()], f["line"], f["fixed"])
            for r in json.loads(ranges or "[]"):
                if r.get("max") and r.get("product"):
                    _top(fortinet[r["product"].lower()], VS.line_of(r["max"]), r["max"])
    truenas = {}
    if _has(db, "truenas"):
        for (fixed_in,) in db.execute("SELECT fixed_in FROM truenas"):
            for v in VS.parse(fixed_in):
                if len(VS.key(v)) >= 3:
                    _top(truenas, VS.line_of(v), v)
    # the newest Patch Tuesday Microsoft has released ("2026-Dec")
    ms_latest = None
    if _has(db, "msrc"):
        for (rel,) in db.execute("SELECT DISTINCT release FROM msrc"):
            m = re.match(r"(20\d\d)-([A-Za-z]{3})", rel or "")
            if m and m[2].lower() in MONTHS:
                got = (int(m[1]), MONTHS.index(m[2].lower()) + 1)
                ms_latest = max(ms_latest or got, got)
    sched = NJ.schedule(db) if _has(db, "meta") else {}
    node_lines = {int(k[1:]) for k in sched if re.fullmatch(r"v\d+", k)}
    # products CVE records name, and how often
    products = Counter()
    if _has(db, "ssvc_cve") and "affected" in [c[1] for c in db.execute("PRAGMA table_info(ssvc_cve)")]:
        for (a,) in db.execute("SELECT affected FROM ssvc_cve WHERE affected IS NOT NULL AND affected != '[]'"):
            for x in json.loads(a):
                if x.get("product"):
                    products[(x.get("vendor") or "", x["product"])] += 1
    names = INV.suggestions(items, limit=2000) + [p for _, p in products]
    ctx = {"items": items, "fortinet": fortinet, "truenas": truenas, "msLatest": ms_latest,
           "nodeLines": node_lines, "products": products,
           "names": list(dict.fromkeys(n for n in names if n)), "today": date.today()}
    _cache.update(key=stamp, at=time.time(), ctx=ctx)
    return ctx


def _has(db, table):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None


def _top(per_line, line, ver):
    line = tuple(line)
    if line not in per_line or _key(ver) > _key(per_line[line]):
        per_line[line] = ver


def _vendor_of(it):
    """'ms' for a Microsoft item, 'other' for another vendor's, None when it can't be told."""
    src = it["source"]
    if src == "msrc":
        return "ms"
    if src in ("kev", "vulncheck"):
        return "ms" if (it.get("title") or "").lower().startswith("microsoft") else "other"
    if src in ("fortinet", "vmsa", "nodejs", "truenas", "ubuntu", "proxmox", "cverec", "maker"):
        return "other"
    return None   # Zero Wire articles: the title doesn't say whose product it is


def check(entry, ctx, others=()):
    """One entry ({name, terms, version}) -> [{level, text}]. others: the rest of the list."""
    out = []
    name = (entry.get("name") or "").strip()
    terms = [t for t in entry.get("terms") or [] if t] or [name]
    version = (entry.get("version") or "").strip()
    words = " ".join([name, *terms])
    matcher = INV.Matcher([{"name": name, "terms": terms}])
    matched = [it for it in ctx["items"] if matcher.match(it["text"])]
    vendors = Counter(_vendor_of(it) for it in matched)
    is_ms = vendors["ms"] > 0 and vendors["ms"] >= 0.8 * (vendors["ms"] + vendors["other"])
    lower_terms = {t.lower() for t in terms} | {name.lower()}
    fn_products = [p for p in ctx["fortinet"] if p in lower_terms]
    is_truenas = "truenas" in words.lower()
    is_ubuntu = bool(re.search(r"\bubuntu\b", words, re.I))
    vm_kind = VM.entry_kind({"name": name, "terms": terms})
    is_node = NJ.is_node({"name": name, "terms": terms})
    rec_names = {CR.norm(t) for t in [name, *terms] if CR.norm(t)}
    rec_products = [p for p in ctx["products"]
                    if CR.norm(p[1]) in rec_names or CR.norm(f"{p[0]} {p[1]}") in rec_names]

    makers = MK.products_of({"name": name, "terms": terms, "repo": entry.get("repo")})
    out += _terms(terms, matched or makers, ctx, others, entry.get("id"))
    if not version:
        return out

    # months: the Microsoft patch level
    months = []
    for y, m in LOOKS_LIKE_MONTH.findall(version):
        if not 1 <= int(m) <= 12:
            out.append(_e(f"“{y}-{m}” isn't a month. Use the year and month, e.g. {y}-12."))
        else:
            months.append((int(y), int(m)))
    months += [(int(y), VS.MONTH_NAMES.index(next(n for n in VS.MONTH_NAMES if n[:3].lower() == w[:3].lower())) + 1)
               for w, y in VS.MONTH_WORD.findall(version)]
    now = (ctx["today"].year, ctx["today"].month)
    for mo in months:
        if mo > now:
            out.append(_e(f"{_label(mo)} hasn't happened yet. Use the month of the last update you've installed."))
    if is_ms:
        if not months:
            out.append(_e("Microsoft products take the month you're patched through, e.g. "
                          f"{now[0]}-{now[1]:02d}, not a version number (Microsoft fixes by monthly updates). "
                          "Put other details in the note."))
        elif ctx["msLatest"] and max(months) < ctx["msLatest"] and max(months) <= now:
            out.append(_w(f"Microsoft has released the {_label(ctx['msLatest'])} updates. Once they're installed, "
                          f"change this to {ctx['msLatest'][0]}-{ctx['msLatest'][1]:02d}; until then items fixed "
                          "in them stay open, which is right."))
        return out
    if months and not vendors["ms"]:
        out.append(_n("A month only means something for Microsoft products; here it's kept as a note."))

    if is_ubuntu:
        for v in DOTTED.findall(version):
            if not UBUNTU_RELEASE.match(v):
                hint = _ubuntu_guess(v)
                out.append(_e(f"“{v}” isn't an Ubuntu release. Releases look like 24.04 or 22.04"
                              + (f"; did you mean {hint}?" if hint else ".")))
        names = V.ubuntu_codenames({"name": name, "terms": terms, "version": version})
        if names:
            out.append(_n(f"Ubuntu notices count for this entry only when they cover "
                          f"{', '.join(sorted(names))} (the release{'s' if len(names) > 1 else ''} you entered)."))
        elif not any(e["level"] == "error" for e in out):
            out.append(_w("Heads Up doesn't know this Ubuntu release, so notices aren't filtered by it "
                          "(it knows " + ", ".join(sorted(V.UBUNTU_CODENAMES)) + ")."))
        return out

    if vm_kind:
        if not VM.parse(version, vm_kind):
            ex = "8.0 U3m or 8.0.3.01200" if vm_kind == "vcenter" else "8.0 U3k build 25595708"
            out.append(_e(f"Can't read this VMware version. Use e.g. {ex}."))
        return out

    if is_node:
        vers = NJ.versions(version)
        if not vers:
            out.append(_e("Can't read a Node.js version. Use e.g. 24.22.2, or 24.x for a whole line."))
        for major, _ in vers:
            if ctx["nodeLines"] and major not in ctx["nodeLines"]:
                out.append(_e(f"There's no Node.js {major} in the Node.js release schedule."))
        return out

    if any(it["source"] == "proxmox" for it in matched):
        out.append(_n("Kept as a note: Proxmox fixes single packages, so the version alone doesn't say what's "
                      "patched. Mark its items Patched once every node is updated."))
        return out

    parsed = VS.parse(version)
    if fn_products or is_truenas:
        vendor = "Fortinet" if fn_products else "TrueNAS"
        if not parsed:
            out.append(_e(f"Can't read a version here. {vendor} needs e.g. 7.4.13, or 7.4.x for a mix."))
            return out
        lines = {}
        for p in fn_products:
            for line, top in ctx["fortinet"][p].items():
                _top(lines, line, top)
        if is_truenas:
            lines = dict(ctx["truenas"])
        for v in parsed:
            line = VS.line_of(v)
            label = ".".join(map(str, line))
            if lines and line not in lines:
                out.append(_w(f"{vendor}'s advisories never mention a {label} line. Check the version "
                              f"(lines seen: {', '.join('.'.join(map(str, x)) for x in sorted(lines)[-5:])})."))
            elif line in lines and not VS.whole_line(v) and VS.key(v) > _key(lines[line]):
                out.append(_w(f"{v} is newer than any {label} version {vendor}'s advisories name "
                              f"(newest: {lines[line]}). If that's right, fine; if it's a typo, "
                              "items could be closed as fixed when they aren't."))
        return out

    # the maker's own advisories compare it (makers.py)
    makers = [p for p in makers if CR.norm(name) in p["own"]]
    if any(p["key"] == "smartermail" for p in makers):
        if not re.search(r"(?<!\d)\d{4,5}(?!\d)", version):
            out.append(_w("SmarterMail's fixes are compared by build number: add it, e.g. Build 9847."))
        return out
    if makers and parsed:
        if any(VS.whole_line(v) for v in parsed):
            out.append(_n("A release line only says what to check for. Enter the full version (e.g. 2.50.6) "
                          "to have items close by themselves."))
        return out

    if rec_products:
        full = [v for v in parsed if len(_key(v)) >= 3]
        if not full:
            out.append(_n("CVE records compare full versions only (e.g. 2.50.6); "
                          "this is kept as a note until it has three numbers."))
        return out

    # nothing compares this version: say so, and point to what CVE records call it
    out.append(_n("Kept as a note: none of the sources publish fixed versions for this product, "
                  "so the version isn't compared with anything."))
    hint = _record_names(terms, ctx)
    if hint:
        out.append(_n(f"CVE records call it {hint}. Add one of those as a word "
                      "(or its own entry) to have the version compared."))
    return out


def _terms(terms, matched, ctx, others, eid):
    out = []
    # extra words that match nothing are normal when another word does ("FortiGate" next to
    # "FortiOS"); only an entry that matches nothing at all gets a look at its spelling
    for t in ([] if matched else terms):
        close = difflib.get_close_matches(t.lower(), [n.lower() for n in ctx["names"]], n=1, cutoff=0.8)
        original = next((n for n in ctx["names"] if close and n.lower() == close[0]), None)
        if original and original.lower() != t.lower():
            out.append(_w(f"Nothing in the feeds has named “{t}” yet. Did you mean “{original}”?"))
        else:
            out.append(_n(f"Nothing in the feeds has named “{t}” yet. That's fine for a product "
                          "with no recent vulnerabilities; check the spelling."))
    for o in others:
        if o.get("id") and o.get("id") == eid:
            continue
        shared = {t.lower() for t in terms} & {t.lower() for t in o.get("terms") or []}
        for t in sorted(shared):
            out.append(_w(f"“{t}” is also a word of “{o['name']}”, so its items count for both."))
    return out


def _record_names(terms, ctx):
    found = Counter()
    for (vendor, product), n in ctx["products"].items():
        for t in terms:
            p = re.compile(r"(?<![A-Za-z0-9])" + re.escape(t) + r"(?![A-Za-z0-9])", re.I)
            if p.search(vendor) or p.search(product):
                found[product] += n
    names = [p for p, _ in found.most_common(4)]
    return ", ".join(f"“{p}”" for p in names)


def _ubuntu_guess(v):
    digits = re.sub(r"\D", "", v)
    if len(digits) >= 4 and digits[2:4] in ("04", "10"):
        return f"{digits[:2]}.{digits[2:4]}"
    return None


def _e(text):
    return {"level": "error", "text": text}


def _w(text):
    return {"level": "warning", "text": text}


def _n(text):
    return {"level": "note", "text": text}


def all_checks(db, entries):
    """{entry id: findings} for the saved list."""
    ctx = context(db)
    return {e["id"]: check(e, ctx, entries) for e in entries}


def problems(checks):
    """How many entries have a warning or an error."""
    return sum(1 for f in checks.values() if any(x["level"] in ("error", "warning") for x in f))


def errors(findings):
    return [f["text"] for f in findings if f["level"] == "error"]
