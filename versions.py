"""Versions you run (What we run) against the fixed versions vendors publish.

Only sources that state fixes in a form that can be compared take part:
  Fortinet  one line per release line, e.g. "FortiOS 7.4: Upgrade to 7.4.9 or above",
            "... Upgrade to upcoming 7.6.9 or above" or "... Migrate to a fixed release"
  TrueNAS   the "Fixed in" field, e.g. "TrueNAS SCALE 25.10.8 and later (25.10 train)"

When the fix lines leave a product out (Fortinet's files sometimes do), the
affected version ranges in the same file decide: inside a range is affected,
above every range on that line is fixed, a line with no affected range isn't
affected.

VMware: vCenter and ESXi, from the affected ranges in the CVE records (vmware.py),
e.g. "8.0 up to 8.0 U3m" or "8.0 up to ESXi80U3k-25595708".

Node.js: the fixed version per major line from the security release (nodejs.py):
"24.22.2" against 24.22.3; a line the release leaves out is end-of-life (affected)
or not affected, by the release schedule; "24" or "24.x" means the whole line.

Microsoft: Windows and most Microsoft products patch by monthly cumulative
updates, so the "version" is the month you're patched through ("2026-11" or
"November 2026"). An item Microsoft fixed in that month or earlier is fixed.

A version is compared within its release line (the first two numbers: 7.4.8 is
on the 7.4 line). "7.4.x" or a bare "7.4" means "somewhere on the 7.4 line"
(several boxes or clients on different patch levels): it is never counted as
fixed, it says which version to check for instead. Anything that can't be decided stays open: a line with no
fix listed, wording that doesn't parse, or a product with no version entered.
"""
import re

import cverecord as CR
import nodejs as NJ
import vmware as VM

VER = re.compile(r"(?<![\d.])\d+(?:\.\d+)+(?:\.[xX*])?")
FN_LINE = re.compile(r"^(?P<product>.+?)\s+(?P<train>\d+\.\d+)(?:\.x)?\s*:\s*(?P<text>.+)$", re.I)
FN_UPGRADE = re.compile(r"Upgrade to (?P<upcoming>upcoming )?(?:version )?(?P<ver>\d+(?:\.\d+)+)", re.I)
FN_MIGRATE = re.compile(r"Migrate to a fixed release", re.I)


MONTH_NAMES = ["January", "February", "March", "April", "May", "June", "July", "August", "September",
               "October", "November", "December"]
MONTH_NUM = re.compile(r"(?<![\d.])(20\d\d)-(0?[1-9]|1[0-2])(?![\d.])")
MONTH_WORD = re.compile(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+(20\d\d)\b", re.I)


def parse_month(text):
    """'2026-11' or 'November 2026' -> (2026, 11): the Patch Tuesday you're patched through
    (the latest one named), or None."""
    t = str(text or "")
    found = [(int(y), int(m)) for y, m in MONTH_NUM.findall(t)]
    found += [(int(y), [n[:3].lower() for n in MONTH_NAMES].index(w[:3].lower()) + 1) for w, y in MONTH_WORD.findall(t)]
    return max(found) if found else None


def month_label(month):
    return f"{MONTH_NAMES[month[1] - 1]} {month[0]}"


def ms_fixes(infos):
    """The msFix of an item's CVEs -> [{product, month, label}]."""
    return [{"product": f.get("product") or "Microsoft", "month": tuple(f["month"]), "label": f["label"]}
            for f in infos if f and f.get("month")]


def parse(text):
    """'7.4.8, 7.6.x' -> ['7.4.8', '7.6.x'] (versions need at least two numbers)."""
    return list(dict.fromkeys(v[:-1] + "x" if v[-1] in "X*" else v for v in VER.findall(str(text or ""))))


def key(ver):
    return tuple(int(x) for x in ver.split(".") if x.isdigit())


def whole_line(ver):
    """'7.4.x' or '7.4': a release line, not an exact version."""
    return ver.endswith(".x") or len(key(ver)) < 3


def line_of(ver):
    return key(ver)[:2]


def fortinet_fixes(lines):
    """Fortinet fix lines -> [{product, line, fixed, upcoming, migrate}] (lines that don't parse are skipped)."""
    out = []
    for raw in lines or []:
        m = FN_LINE.match(raw.strip())
        if not m:
            continue
        up = FN_UPGRADE.search(m["text"])
        if up:
            out.append({"product": m["product"].strip(), "line": key(m["train"]), "fixed": up["ver"],
                        "upcoming": bool(up["upcoming"]), "migrate": False, "vendor": "Fortinet"})
        elif FN_MIGRATE.search(m["text"]):
            out.append({"product": m["product"].strip(), "line": key(m["train"]), "fixed": None,
                        "upcoming": False, "migrate": True, "vendor": "Fortinet"})
    return out


def truenas_fixes(fixed_in):
    """'TrueNAS SCALE 25.10.8 and later (25.10 train)' -> one fix per full version named."""
    return [{"product": "TrueNAS", "line": line_of(v), "fixed": v, "upcoming": False, "migrate": False, "vendor": "TrueNAS"}
            for v in parse(fixed_in) if len(key(v)) >= 3]


def fortinet_ranges(ranges):
    """Stored ranges (fortinet.parse_ranges) -> the same with keys ready for comparing."""
    out = []
    for r in ranges or []:
        try:
            out.append({**r, "line": tuple(r["line"]), "lo": key(r["min"]) if r.get("min") else None,
                        "hi": key(r["max"]) if r.get("max") else None})
        except (KeyError, ValueError, TypeError):
            continue
    return out


def from_ranges(product, ver, ranges):
    """Decide one version from Fortinet's affected ranges when no fix line names the product.
    -> (state, fix, upto) or None when there are no ranges for the product."""
    mine = [r for r in ranges if r["product"].lower() == product.lower()]
    if not mine:
        return None
    on_line = [r for r in mine if r["affected"] and r["line"] == line_of(ver)]
    if not on_line:
        return "notaffected", None, None
    if any(r["all"] for r in on_line):
        return "affectedline", None, None
    upto = max(on_line, key=lambda r: r["hi"])["max"]
    if whole_line(ver):
        return "rangeline", None, upto
    k = key(ver)
    if any(r["lo"] <= k <= r["hi"] for r in on_line):
        return "affected", None, upto
    if k > key(upto):
        return "fixed", None, upto
    return "notaffected", None, None


def check(entries, fixes, ranges=(), ms=(), vmw=(), node=None, rec=None, maker=None):
    """entries: the What we run entries this item matched, each {name, terms, version}.
    fixes: everything fortinet_fixes / truenas_fixes found for this item, all vendors together.
    ranges: Fortinet's affected version ranges (fortinet_ranges), used for a product
    the fix lines leave out.
    ms: the Microsoft releases that fixed the item's CVEs (ms_fixes), compared with a
    month in the entry's version box.
    vmw: VMware's vCenter/ESXi affected ranges for the item's CVEs (vmware.parse_ranges).
    node: the Node.js security release behind the item (nodejs.info), for Node.js entries.
    rec: (records, cve ids) — the CVE records' affected lists (cverecord.py), used for a
    product none of the above covers.

    maker: {entry name: notes} from the maker's own advisories (makers.check); an empty
    list means they cover the entry but can't decide it, so nothing else may either.

    Returns None when no entry with versions has data here, else
    {"fixed": bool (every matched entry is on a fixed or unaffected version), "notes": [...]},
    where each note is {product, version, state, fix, upto}; state is
      fixed / notaffected                     counts as done
      upgrade / upcoming / migrate / line     from a fix line (line = a whole line like 7.4.x)
      affected / affectedline / rangeline     from the ranges (no fix version known; Node.js: eol=True)
      due                                     Node.js: the release is announced, not out yet
      msfixed / msupdate                      Microsoft: patched through a month at or after the fix, or not
      unlisted                                a fix line exists for another line only
      nodata / noversion                      nothing to compare, or no version entered
    """
    notes, checked = [], False
    for e in entries:
        terms = {t.lower() for t in e.get("terms") or []} | {e["name"].lower()}
        mine = [f for f in fixes if f["product"].lower() in terms]
        mine_r = [r for r in ranges if r["product"].lower() in terms]
        versions = parse(e.get("version"))
        month = parse_month(e.get("version"))
        if ms and month:
            checked = True
            need = max(ms, key=lambda f: f["month"])
            notes.append({"product": e["name"], "version": f"patched through {month_label(month)}",
                          "state": "msfixed" if month >= need["month"] else "msupdate", "fix": need["label"],
                          "upto": None, "vendor": "Microsoft"})
            continue
        if node and NJ.is_node(e):
            nj = NJ.check(e, node)
            notes += nj
            checked = checked or any(n["state"] != "noversion" for n in nj)
            continue
        vm_note = VM.check(e, vmw) if vmw else None
        if vm_note:
            notes.append(vm_note)
            checked = checked or vm_note["state"] != "noversion"
            continue
        if not mine and not mine_r and e["name"] in (maker or {}):
            got = maker[e["name"]] or [{"product": e["name"], "version": None, "state": "nodata", "fix": None}]
            notes += got
            checked = checked or bool(maker[e["name"]])
            continue
        if not mine and not mine_r:
            note = CR.check(e, *rec) if rec else None
            if note:
                notes.append(note)
                checked = True
                continue
            notes.append({"product": e["name"], "version": None, "state": "nodata", "fix": None})
            continue
        if not versions:
            notes.append({"product": e["name"], "version": None, "state": "noversion", "fix": None})
            continue
        checked = True
        for ver in versions:
            f = next((f for f in mine if f["line"] == line_of(ver)), None)
            upto = None
            if f is None:
                # the fix lines don't cover this product or line: Fortinet's ranges can
                product = next((r["product"] for r in mine_r if r["affected"]), None) or \
                    (mine_r[0]["product"] if mine_r else mine[0]["product"])
                vendor = "Fortinet" if mine_r else mine[0]["vendor"]
                decided = from_ranges(product, ver, mine_r) if mine_r else None
                state, fix, upto = decided or ("unlisted", None, None)
            else:
                product, vendor = f["product"], f["vendor"]
                if f["migrate"]:
                    state, fix = "migrate", None
                elif whole_line(ver):
                    state, fix = ("upcoming" if f["upcoming"] else "line"), f["fixed"]
                elif key(ver) >= key(f["fixed"]):
                    state, fix = "fixed", f["fixed"]
                else:
                    state, fix = ("upcoming" if f["upcoming"] else "upgrade"), f["fixed"]
            notes.append({"product": product, "version": ver, "state": state, "fix": fix, "upto": upto,
                          "vendor": vendor})
    if not checked:
        return None
    return {"fixed": all(n["state"] in DONE_STATES for n in notes), "notes": notes}


DONE_STATES = ("fixed", "notaffected", "msfixed")


def _line(n):
    return n.get("line") or ".".join(map(str, line_of(n["version"])))


def why(result):
    """'why' segments ([text, bold]) for an item that is still open."""
    out = []
    for n in result["notes"]:
        if n["state"] in ("nodata", "noversion"):
            continue
        run = f" You run {n['product']} {n['version']}"
        st = n["state"]
        if st == "msfixed":
            out += [[f" {n['product']} {n['version']}: ", False], ["already fixed", True],
                    [f" (in the {n['fix']} update).", False]]
        elif st == "msupdate":
            out += [[f" {n['product']} {n['version']}: ", False], [f"install the {n['fix']} update", True],
                    [" or later.", False]]
        elif st == "fixed":
            basis = f"fix {n['fix']}" if n.get("fix") else f"affected up to {n['upto']}"
            out += [[run + ": ", False], ["already fixed", True], [f" ({basis}).", False]]
        elif st == "notaffected":
            who = n.get("vendor") or "Fortinet"
            out += [[run + ": ", False], ["not affected", True], [f" ({who} doesn't list it as affected).", False]]
        elif st == "upgrade":
            out += [[run + ": ", False], [f"upgrade to {n['fix']}", True], [".", False]]
        elif st == "line" and n.get("vendor") == "VMware":
            out += [[run + ": ", False], [f"check it's on {n['fix']} or later", True], [".", False]]
        elif st == "line":
            out += [[run + ": ", False], [f"make sure each one is on {n['fix']} or later", True], [".", False]]
        elif st == "rangeline":
            out += [[run + ": ", False], [f"make sure each one is newer than {n['upto']}", True], [".", False]]
        elif st == "upcoming":
            out += [[run + ": ", False], [f"upgrade to {n['fix']}", True], [" when it's released.", False]]
        elif st == "migrate":
            out += [[run + ": ", False], [f"no fix on the {_line(n)} line", True], [", move to a fixed release.", False]]
        elif st == "due":
            out += [[run + ": ", False], [f"upgrade when the {_line(n)}.x fix comes out", True],
                    [f" (due {n['fix']})." if n.get("fix") else ".", False]]
        elif st == "affectedline" and n.get("eol"):
            out += [[run + ": ", False], [f"Node.js {_line(n)} is past end-of-life", True],
                    [" and gets no fixes; move to a supported line.", False]]
        elif st == "affectedline":
            out += [[run + ": ", False], [f"the whole {_line(n)} line is affected", True],
                    [", move to a fixed release.", False]]
        elif st == "needline":
            out += [[run + ": ", False], ["add the release line", True],
                    [f" (e.g. 8.0 U3k build {n['version']}) so it can be compared.", False]]
        elif st == "recaffected":
            out += [[run + ": ", False], ["affected", True],
                    [f" (per the {'advisory' if n.get('maker') else 'CVE record'}, which lists no fixed version); check the vendor's advisory.", False]]
        elif st == "affected":
            out += [[run + ": ", False], ["affected", True],
                    [f" (up to {n['upto']}); Fortinet gives no fix version here, check the advisory.", False]]
        else:
            hint = (" (older lines are often past end of support; check the advisory)." if n.get("vendor") == "VMware"
                    else " (usually means it isn't affected; check the advisory).")
            out += [[run + f": {n['vendor']} lists no fix for the {_line(n)} line", False], [hint, False]]
    return out


def why_done(result):
    """'why' segments for an item closed because every version you run is fixed or not affected."""
    def basis(n):
        if n["state"] == "notaffected" and n.get("vendor") == "CVE record":
            return "outside the versions the CVE record lists as affected"
        if n["state"] == "notaffected":
            return "not listed as affected"
        if n["state"] == "msfixed":
            return f"fixed in the {n['fix']} update"
        return f"fix {n['fix']}" if n.get("fix") else f"affected up to {n['upto']}"
    # products with the same version and reason are named once: "IIS and Microsoft .NET Framework
    # patched through December 2026 (fixed in the December 2026 update)", not the phrase twice
    groups = {}
    for n in result["notes"]:
        if n["state"] in DONE_STATES:
            groups.setdefault((n["version"], basis(n)), []).append(n["product"])
    def names(ps):
        return ps[0] if len(ps) == 1 else ", ".join(ps[:-1]) + " and " + ps[-1]
    runs = "; ".join(f"{names(ps)} {ver} ({why})" for (ver, why), ps in groups.items())
    return [["Fixed in the version you run", True], [f": {runs}.", False]]
