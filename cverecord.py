"""Affected versions from the official CVE record, for any product on What we run with a version.

Fortinet, TrueNAS, Microsoft, VMware and Node.js have their own fix data (versions.py).
For everything else (n8n, Proxmox, Grafana...) the CVE record (cveawg.mitre.org, read
by ssvc.py anyway) usually lists the affected versions:

  {"vendor": "n8n-io", "product": "n8n", "versions": [
      {"version": "0", "lessThan": "2.45.5", "status": "affected"},
      {"version": "2.46.0", "lessThan": "2.46.1", "status": "affected"}]}

This is deliberately careful, because "not affected" closes an item:
  - the record's product must be your product, not merely contain a word of it
    ("n8n" is n8n; "PHP Everywhere" is not PHP);
  - every affected range has to be plain numbers, and the record must not say
    everything else is affected too (defaultStatus "affected");
  - your version needs at least major.minor.patch ("2.50.6"; not "2.x" or "7.4");
  - every CVE of the item with a record for your product has to agree; a CVE whose
    record doesn't name your product, or isn't read yet, means no verdict at all.
"""
import re

NUM = re.compile(r"^\d+(?:\.\d+)*$")
OPEN_LOW = ("0", "*", "", "n/a", "0.0", "0.0.0")


def parse_affected(record):
    """A CVE record -> its CNA's affected list, trimmed to what check() needs ([] if none)."""
    out = []
    for a in ((record or {}).get("containers") or {}).get("cna", {}).get("affected") or []:
        versions = [{k: v.get(k) for k in ("version", "lessThan", "lessThanOrEqual", "status") if v.get(k) is not None}
                    for v in a.get("versions") or []]
        out.append({"vendor": str(a.get("vendor") or ""), "product": str(a.get("product") or ""),
                    "defaultStatus": a.get("defaultStatus"), "versions": versions})
    return out


def norm(s):
    return re.sub(r"[^a-z0-9]+", "", str(s or "").lower())


def is_mine(entry, a):
    """The record's product is this What we run entry's product (exactly, by name or a term)."""
    names = {norm(t) for t in [entry.get("name"), *(entry.get("terms") or [])] if norm(t)}
    product = norm(a.get("product"))
    return bool(product) and (product in names or norm(f"{a.get('vendor')} {a.get('product')}") in names)


def key(v):
    return tuple(int(x) for x in v.split("."))


def cmp(a, b):
    """Compare version tuples of different lengths by padding with zeros."""
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


def verdict(mine, a):
    """(state, fix) for one record product: ("notaffected", None), ("upgrade", "2.45.5"),
    ("affected", None) when no fixed version is listed, or None when it can't be told."""
    if (a.get("defaultStatus") or "").lower() == "affected":
        return None
    ranges = [v for v in a.get("versions") or [] if (v.get("status") or "").lower() == "affected"]
    if not ranges:
        return None
    hit = None
    for v in ranges:
        low = str(v.get("version") or "").strip()
        lt, le = v.get("lessThan"), v.get("lessThanOrEqual")
        upper = str(lt if lt is not None else le if le is not None else "").strip()
        if upper == "*":
            upper = ""
        low_ok = low.lower() in OPEN_LOW or NUM.match(low)
        if not low_ok or (upper and not NUM.match(upper)):
            return None   # "2.46.x", "8.0 U3", git hashes...: don't guess
        lo = None if low.lower() in OPEN_LOW else key(low)
        if lt is None and le is None:
            inside = lo is not None and cmp(mine, lo) == 0          # one exact version
        else:
            above = lo is None or cmp(mine, lo) >= 0
            if not upper:
                below = True                                         # "and later"
            elif lt is not None:
                below = cmp(mine, key(upper)) < 0
            else:
                below = cmp(mine, key(upper)) <= 0
            inside = above and below
        if inside:
            fix = upper if (lt is not None and upper) else None
            # several ranges can hold you (per CVE): the highest fix wins
            if hit is None or (fix and (hit[1] is None or cmp(key(fix), key(hit[1])) > 0)):
                hit = ("upgrade" if fix else "affected", fix)
    return hit or ("notaffected", None)


def check(entry, records, item_cves):
    """One What we run entry against the CVE records of an item's CVEs -> a versions.check
    note, or None when the records don't decide it."""
    text = str(entry.get("version") or "").strip()
    m = re.search(r"(?<![\d.])(\d+\.\d+\.\d+(?:\.\d+)*)(?![\d.])", text)
    if not m:
        return None
    mine = key(m[1])
    results = []
    for cve in item_cves:
        rec = records.get(cve)
        if rec is None:
            return None       # not read yet
        own = [a for a in rec if is_mine(entry, a)]
        if not own:
            return None       # this CVE's record doesn't speak about your product
        for a in own:
            v = verdict(mine, a)
            if v is None:
                return None
            results.append(v)
    if not results:
        return None
    base = {"product": entry["name"], "version": m[1], "vendor": "CVE record", "upto": None}
    bad = [r for r in results if r[0] != "notaffected"]
    if not bad:
        return {**base, "state": "notaffected", "fix": None}
    fixes = [f for s, f in bad if f]
    if any(s == "affected" for s, _ in bad) or not fixes:
        return {**base, "state": "recaffected", "fix": None}
    return {**base, "state": "upgrade", "fix": max(fixes, key=key)}
