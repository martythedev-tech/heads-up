"""One entry per vulnerability, grouped by urgency.

The dashboard and the webhooks both use this, so what people see on the page
and what gets announced in chat always agree.

Groups:
  act    exploited (CISA) and either Cloudflare says it needs attention or
         CISA added it in the last 14 days
  soon   not exploited, but Cloudflare says it needs attention, CVSS >= 9,
         Ubuntu rates it critical, EPSS >= 0.5, or TrueNAS rated its impact
         High/Critical in the last 45 days, or Fortinet rated an advisory for
         your Fortinet products 9+ in the last 45 days
         (Fortinet or Broadcom saying "exploited in the wild" counts as
         exploited; for a product you don't run it stays in For awareness)
         A VMware advisory (VMSA) for VMware products not on What we run stays
         in For awareness when the list has entries; so does a Node.js security
         release when Node.js isn't on it, and Proxmox VE advisories when Proxmox isn't.
  aware  everything else (incl. exploited more than 14 days ago)
  done   marked Patched or Not affected

"What we run" (inventory.py) changes this for products you use:
  act    exploited, whatever its age or source (no "check whether you run it")
  soon   not exploited but serious: CVSS >= 7, Ubuntu high/critical, TrueNAS
         High/Critical, a Node.js release with high/critical issues, Proxmox advisories that mean
         taking over the host, or any Cloudflare briefing
  done   every version you run already has Fortinet's / TrueNAS's / VMware's / Node.js's fix, or the
         month you're patched through is at or after Microsoft's fix
         (versions.py), unless someone set a status by hand
"""
import re
from datetime import datetime, timedelta, timezone

import exploits as X
import truenas as TN
import fortinet as FN
import inventory as INV
import makers as MK
import versions as VS

GROUP_TITLES = {"act": "Act now", "soon": "Patch soon", "aware": "For awareness", "done": "Done"}
STATE_LABEL = {"untriaged": "Not checked yet", "investigating": "Investigating",
               "not_affected": "Not affected", "patched": "Patched"}
REL_NAME = {"resolute": "26.04", "noble": "24.04", "jammy": "22.04", "focal": "20.04",
            "stonking": "26.10", "questing": "25.10"}


def rel(r):
    return REL_NAME.get(r, r)


def cf_says(zw, after):
    """Cloudflare's advice as "why" segments, without a blank if it has none."""
    headline = zw.get("headline")
    if not headline:
        return [["Cloudflare flagged this" + after, False]]
    return [["Cloudflare says: ", False], [headline, True], [after, False]]


def kev_short(it):
    """'Ivanti Connect Secure Missing Authentication ... Vulnerability' -> 'Missing Authentication ...'"""
    n = str(it.get("headline") or "")
    vendor = (it.get("tags") or [""])[0] or ""
    title = it.get("title") or ""
    product = title[len(vendor) + 1:] if title.lower().startswith(vendor.lower() + " ") else title
    for _ in range(3):
        for w in (title, vendor, product):
            if w and n.lower().startswith(w.lower() + " "):
                n = n[len(w) + 1:]
    for suffix in (" Vulnerability", " Vulnerabilities"):
        if n.endswith(suffix):
            n = n[: -len(suffix)]
    return n


def short_date(iso):
    if not iso:
        return ""
    try:
        d = datetime.fromisoformat(iso[:10])
    except ValueError:
        return iso
    # a date from another year says which one ("Dec 23, 2025"), so it can't read as next week
    if d.year != datetime.now(timezone.utc).year:
        return f"{d.strftime('%b')} {d.day}, {d.year}"
    return f"{d.strftime('%b')} {d.day}"


def severity_text(cvss):
    if cvss is None:
        return None
    label = "Critical" if cvss >= 9 else "High" if cvss >= 7 else "Medium" if cvss >= 4 else "Low"
    return f"{label} · {cvss:.1f}"


def _max(xs):
    xs = [x for x in xs if x is not None]
    return max(xs) if xs else None


def build(items, releases, inventory=None):
    """items: the dicts api_state sends (cves enriched). Returns a list of vulnerabilities."""
    matcher = INV.Matcher(inventory or [])
    out, by_cve = [], {}

    def base(p):
        return {"id": p["id"], "primary": p, "zw": None, "kevs": [], "usns": [], "ms": [], "vcs": [], "tns": [], "fns": [], "vms": [], "njs": [], "pxs": [], "mks": [], "crs": [], "usnPrimary": False}

    def add(v):
        out.append(v)
        for c in v["primary"]["cves"]:
            by_cve.setdefault(c["id"], v)

    # A Zero Wire article's CVEs are every CVE in its text, and a later article can name an
    # earlier one's ("CISA does list CVE-2026-109618 ... from the October php2shell release").
    # The article that covered a CVE first keeps it; a later one that names it drops it, unless
    # that would leave it none. Otherwise the newer article took the older one's CISA listing.
    owned, own = set(), {}
    for it in sorted((i for i in items if i["source"] == "zerowire"),
                     key=lambda i: (i.get("published") or "9999", i.get("firstSeen") or 0)):
        mine = [c for c in it["cves"] if c["id"] not in owned]
        own[it["id"]] = {**it, "cves": mine} if mine and len(mine) < len(it["cves"]) else it
        owned.update(c["id"] for c in it["cves"])
    for it in items:
        if it["source"] == "zerowire":
            it = own[it["id"]]
            v = base(it)
            v["zw"] = it
            add(v)
    for it in items:
        if it["source"] == "kev":
            cve = it["cves"][0]["id"] if it["cves"] else None
            if cve in by_cve:
                by_cve[cve]["kevs"].append(it)
            else:
                v = base(it)
                v["kevs"] = [it]
                add(v)
    for it in items:
        if it["source"] == "vulncheck":
            cve = it["cves"][0]["id"] if it["cves"] else None
            if cve in by_cve:
                by_cve[cve]["vcs"].append(it)
            else:
                v = base(it)
                v["vcs"] = [it]
                add(v)
    for it in items:
        if it["source"] == "msrc":
            cve = it["cves"][0]["id"] if it["cves"] else None
            if cve in by_cve:
                by_cve[cve]["ms"].append(it)
            else:
                v = base(it)
                v["ms"] = [it]
                add(v)
    for it in items:
        if it["source"] == "fortinet":
            v = next((by_cve[c["id"]] for c in it["cves"] if c["id"] in by_cve), None)
            if v:
                v["fns"].append(it)
            else:
                v = base(it)
                v["fns"] = [it]
                add(v)
    for it in items:
        if it["source"] == "vmsa":
            # one VMSA covers many CVEs; join the first one already listed
            v = next((by_cve[c["id"]] for c in it["cves"] if c["id"] in by_cve), None)
            if v:
                v["vms"].append(it)
            else:
                v = base(it)
                v["vms"] = [it]
                add(v)
    for it in items:
        if it["source"] == "nodejs":
            # one release covers many CVEs; join the first one already listed, but never another
            # release (an incomplete fix can come back in the next one: two releases, two upgrades)
            v = next((by_cve[c["id"]] for c in it["cves"]
                      if c["id"] in by_cve and by_cve[c["id"]]["primary"]["source"] != "nodejs"), None)
            if v:
                v["njs"].append(it)
            else:
                v = base(it)
                v["njs"] = [it]
                add(v)
    for it in items:
        if it["source"] == "truenas":
            # one page can cover several CVEs (Samba, Lodash); join the first one already listed
            v = next((by_cve[c["id"]] for c in it["cves"] if c["id"] in by_cve), None)
            if v:
                v["tns"].append(it)
            else:
                v = base(it)
                v["tns"] = [it]
                add(v)
    for it in items:
        if it["source"] == "proxmox":
            # always its own entry: a batch of nine fixes must not disappear into the entry of
            # one library CVE it shares (that CVE's CISA listing still counts here too)
            v = base(it)
            v["pxs"] = [it]
            add(v)
    for it in items:
        if it["source"] == "maker":
            # a CVE another entry has already (CISA, Cloudflare...) stays there and gets the fix
            # versions; the other advisories, most without a CVE, are an entry of their own
            advs = it["extra"]["advisories"]
            for v in {id(v): v for v in (by_cve.get(a["cve"]) for a in advs) if v}.values():
                v["mks"].append(it)
            left = [a for a in advs if a["cve"] not in by_cve]
            if left:
                it = {**it, "extra": {**it["extra"], "advisories": left},
                      "cves": [c for c in it["cves"] if c["id"] not in by_cve]}
                v = base(it)
                v["mks"] = [it]
                add(v)
    # an advisory that joined another entry covers its other CVEs too
    in_advisory = {c["id"] for it in items if it["source"] in ("fortinet", "vmsa", "nodejs", "truenas", "proxmox", "maker")
                   for c in it["cves"]}
    for it in items:
        if it["source"] == "cverec":
            # The CVE records are the safety net: a CVE another source already has stays there
            # (the record only adds that it's your product); what's left is an entry of its own.
            for v in {id(v): v for v in (by_cve.get(c["id"]) for c in it["cves"]) if v}.values():
                v["crs"].append(it)
            left = [c for c in it["cves"] if c["id"] not in by_cve and c["id"] not in in_advisory]
            if left:
                it = {**it, "cves": left}
                v = base(it)
                v["crs"] = [it]
                add(v)
    for it in items:
        if it["source"] != "ubuntu":
            continue
        linked = {}
        for c in it["cves"]:
            v = by_cve.get(c["id"])
            if v:
                linked[v["id"]] = v
        for v in linked.values():
            v["usns"].append(it)
        if not linked and it.get("category") in ("critical", "high"):
            v = base(it)
            v["usns"] = [it]
            v["usnPrimary"] = True
            out.append(v)
    today = datetime.now(timezone.utc).date()
    entries = {e["name"]: e for e in inventory or []}
    for v in out:
        parts = [v["primary"], v["zw"], *v["kevs"], *v["usns"], *v["ms"], *v["vcs"], *v["tns"], *v["fns"], *v["vms"], *v["njs"], *v["pxs"], *v["mks"], *v["crs"]]
        via = {}   # product name -> the sources it matched through
        if matcher:
            for i in {id(i): i for i in parts if i}.values():
                # An Ubuntu notice attached to another source's item only says Ubuntu
                # ships a fix for the package (Axis, Puppet...), not that you run it.
                if i["source"] == "ubuntu" and not v["usnPrimary"]:
                    continue
                # CVE records were matched by vendor and product already (cvelist.matches); a day's
                # records can name several products, so only the ones of this entry's CVEs count
                names = ([n for n in dict.fromkeys(n for c in v["primary"]["cves"]
                                                   for n in i["extra"]["matchedBy"].get(c["id"], []))
                          if n in entries] if i["source"] == "cverec"
                         else [n for n in i["extra"]["matched"] if n in entries] if i["source"] == "maker"
                         else matcher.match(INV.product_text(i)))
                for name in names:
                    if i["source"] == "ubuntu" and not covers_your_release(entries.get(name), i):
                        continue
                    via.setdefault(name, set()).add(i["source"])
        v["ours"] = sorted(via)
        v["oursTrueNASOnly"] = bool(via) and all(s == {"truenas"} for s in via.values())
    return [describe(v, releases, today, entries) for v in out]


# Ubuntu releases by version, for "Ubuntu 24.04" on What we run (notices name codenames)
UBUNTU_CODENAMES = {"18.04": "bionic", "20.04": "focal", "22.04": "jammy", "23.10": "mantic",
                    "24.04": "noble", "24.10": "oracular", "25.04": "plucky", "25.10": "questing",
                    "26.04": "resolute"}


def ubuntu_codenames(entry):
    """The codenames of the Ubuntu releases an entry's version names ("24.04, 22.04.5" ->
    {noble, jammy}); empty when it isn't an Ubuntu entry, has no version, or names a release
    this table doesn't know (then every notice counts, as before)."""
    if not entry or not re.search(r"\bubuntu\b", " ".join([entry.get("name") or "", *(entry.get("terms") or [])]), re.I):
        return set()
    found = re.findall(r"(?<![\d.])(\d\d\.(?:04|10))(?:\.\d+)?(?![\d.])", str(entry.get("version") or ""))
    names = {UBUNTU_CODENAMES.get(v) for v in found}
    return set() if not found or None in names else names


def covers_your_release(entry, notice):
    """An Ubuntu notice counts for the Ubuntu entry only when it covers a release you run."""
    mine = ubuntu_codenames(entry)
    rels = set((notice.get("extra") or {}).get("releases") or [])
    return not mine or not rels or bool(mine & rels)


def describe(v, releases, today, entries=None):
    p = v["primary"]
    cves = p["cves"]
    kev_dates = sorted(c["kev"]["added"] for c in cves if c.get("kev") and c["kev"].get("added"))
    cvss = _max(c.get("cvss") for c in cves)
    epss = _max(c.get("epss") for c in cves)
    ms_info = [c["msrc"] for c in cves if c.get("msrc")]
    ms_exploited = sorted(m["releaseLabel"] for m in ms_info if m["exploited"])
    ms_disclosed = any(m["disclosed"] for m in ms_info)
    ms_dates = sorted(i["published"] for i in v["ms"] if i.get("extra", {}).get("exploited") and i.get("published"))
    vc_dates = sorted(c["vulncheck"]["added"] for c in cves if c.get("vulncheck") and c["vulncheck"].get("added"))
    # what TrueNAS said: pages attached to this entry, plus any page naming one of its CVEs
    tn_pages = {i["link"]: i["extra"] for i in v["tns"]}
    for c in cves:
        if c.get("truenas"):
            tn_pages.setdefault(c["truenas"]["link"], c["truenas"])
    tn = max(tn_pages.values(), key=lambda t: (TN.LEVELS.index(t["level"]) if t.get("level") in TN.LEVELS else -1,
                                               t.get("published") or ""), default=None)
    tn_urgent = bool(tn) and tn.get("level") in ("high", "critical") and TN.is_recent(tn.get("published"), today=today)
    # what Fortinet said: advisories attached here, plus any advisory/statement naming one of its CVEs
    fn_pages = {i["extra"]["id"]: i["extra"] for i in v["fns"]}
    for c in cves:
        if c.get("fortinet"):
            fn_pages.setdefault(c["fortinet"]["id"], c["fortinet"])
    fn = max(fn_pages.values(), key=lambda f: (bool(f.get("yours")), f.get("exploited"), f.get("cvss") or 0), default=None)
    fn_mine = bool(fn) and bool(fn.get("yours"))
    fn_dates = sorted(f["published"] for f in fn_pages.values() if f.get("exploited") and f.get("published"))
    fn_urgent = fn_mine and (fn.get("cvss") or 0) >= 9 and TN.is_recent(fn.get("published"), days=FN.SOON_DAYS, today=today)
    # what Broadcom said: VMSAs attached here, plus any VMSA naming one of its CVEs
    vm_pages = {i["extra"]["id"]: i["extra"] for i in v["vms"]}
    vm_cve = {}
    for c in cves:
        if c.get("vmsa"):
            vm_cve.setdefault(c["vmsa"]["id"], c["vmsa"])
            if c["vmsa"]["exploited"]:
                vm_cve[c["vmsa"]["id"]] = c["vmsa"]
    vm = max([*vm_pages.values(), *[x for k, x in vm_cve.items() if k not in vm_pages]],
             key=lambda x: (bool(x.get("exploited")), x.get("cvss") or 0), default=None)
    vm_dates = sorted({x["published"] for x in [*vm_pages.values(), *vm_cve.values()]
                       if x.get("exploited") and x.get("published")})
    # what the Node.js project said: releases attached here, plus the release that fixed one of its CVEs
    # (a release attached here wins over a newer one that merely repeats one of its CVEs)
    nj_pages = {i["extra"]["id"]: i["extra"] for i in v["njs"]}
    nj_cve = {c["nodejs"]["id"]: c["nodejs"] for c in cves if c.get("nodejs")}
    nj = max(nj_pages.values() or nj_cve.values(), key=lambda x: x.get("published") or "", default=None)
    px = v["pxs"][0]["extra"] if v["pxs"] else None
    cr = v["crs"][0]["extra"] if v["crs"] else None
    # what the maker said: the advisories that are this entry, or that name one of its CVEs
    ids = {c["id"] for c in cves}
    mk, mk_advs, mk_open, mk_notes = None, [], [], None
    for it in v["mks"]:
        found = [a for a in it["extra"]["advisories"] if it is p or a["cve"] in ids]
        if found and not mk_advs:
            mk, mk_advs = it["extra"], found
    if mk:
        runs = [(entries or {})[n] for n in v.get("ours") or [] if n in mk["matched"] and n in (entries or {})]
        mk_open = MK.still_open(runs, mk["key"], mk_advs) or mk_advs
        # attached to another source's entry they decide only when they cover all its CVEs
        if p["source"] == "maker" or ids <= {a["cve"] for a in mk_advs}:
            mk_notes = {e["name"]: MK.check(e, mk["key"], mk_advs) for e in runs}
            if p["source"] != "maker":
                mk_notes = {n: x for n, x in mk_notes.items() if x}
        mk = {**mk, "advisories": mk_advs, "openIds": [a["id"] for a in mk_open], "fixes": MK.fixes(mk["key"], mk_open)}
    mk_level = None
    if p["source"] == "maker":
        # the score of what's still open for you, not of advisories your version has the fix for
        scores = {c["id"]: c.get("cvss") for c in cves}
        cvss = _max(a["cvss"] if a["cvss"] is not None else scores.get(a["cve"]) for a in mk_open)
        mk_level = max((a["severity"] for a in mk_open if a["severity"]), key=MK.LEVELS.index, default=None)
    exploited = bool(kev_dates) or bool(ms_exploited) or bool(vc_dates) or bool(fn_dates) or bool(vm_dates)
    # CISA's KEV (or VulnCheck's copy of it) says ransomware gangs are known to use one of its CVEs
    ransomware = any((c.get(src) or {}).get("ransomware") == "Known" for c in cves for src in ("kev", "vulncheck"))
    ssvc = worst_ssvc([c["ssvc"] for c in cves if c.get("ssvc")])
    kev_last = kev_dates[-1] if kev_dates else (vc_dates[-1] if vc_dates else (ms_dates[-1] if ms_dates else
                                                                              (fn_dates[-1] if fn_dates else
                                                                               (vm_dates[-1] if vm_dates else None))))
    exploited_by = ("CISA" if kev_dates else "VulnCheck" if vc_dates else "Microsoft" if ms_exploited
                    else "Fortinet" if fn_dates else "Broadcom" if vm_dates else None)
    # exploited only according to Fortinet, in a Fortinet product you don't run
    fn_not_mine = exploited_by == "Fortinet" and not fn_mine
    # how many days VulnCheck listed it before CISA did
    vc_lead = None
    if kev_dates and vc_dates and vc_dates[0] < kev_dates[0]:
        vc_lead = (datetime.fromisoformat(kev_dates[0][:10]) - datetime.fromisoformat(vc_dates[0][:10])).days
    # public exploit code, strongest first
    n_msf = sum(len(c.get("msf") or []) for c in cves)
    n_edb = sum(len(c.get("edb") or []) for c in cves)
    n_poc = sum(len(c.get("poc") or []) for c in cves)
    exploit = "metasploit" if n_msf else "exploitdb" if n_edb else "poc" if n_poc else None
    # exploit-chance trend of the CVE most likely to be exploited
    top = max((c for c in cves if c.get("epss") is not None), key=lambda c: c["epss"], default=None)
    epss_trend, epss_was = X.trend(top.get("epssSeries")) if top else (None, None)

    fixed, pending = set(), set()
    if not v["usnPrimary"]:
        for c in cves:
            for pkg in c.get("ubuntu") or []:
                for r, st in pkg["releases"].items():
                    if st == "released":
                        fixed.add(r)
                    elif st in ("needed", "pending", "needs-triage"):
                        pending.add(r)
    for u in v["usns"]:
        fixed.update((u.get("extra") or {}).get("releases") or [])
    ubuntu = {"fixed": [rel(r) for r in releases if r in fixed],
              "pending": [rel(r) for r in releases if r in pending]}

    zw = v["zw"]
    if zw:
        title, desc = zw["title"], zw["summary"]
    elif v["usnPrimary"]:
        title, desc = p["title"], p["summary"]
    elif p["source"] == "vulncheck":
        short = kev_short(p).strip()
        title = f"{p['title']}: {short}" if short else p["title"]
        desc = str(p.get("summary") or "")
    elif p["source"] == "msrc":
        product = (p.get("tags") or ["Microsoft"])[0]
        title = p["title"] if product.lower() in p["title"].lower() else f"{product}: {p['title']}"
        desc = p["summary"]
    elif p["source"] == "truenas":
        title = p["title"] if "truenas" in p["title"].lower() else f"TrueNAS: {p['title']}"
        desc = p["summary"]
    elif p["source"] == "fortinet":
        product = ((p.get("extra") or {}).get("yours") or p.get("tags") or ["Fortinet"])[0]
        title = p["title"] if product.lower() in p["title"].lower() else f"{product}: {p['title']}"
        desc = p["summary"]
    elif p["source"] == "vmsa":
        title = p["title"] if "vmware" in p["title"].lower() else f"VMware: {p['title']}"
        desc = p["summary"]
    elif p["source"] in ("nodejs", "proxmox"):
        title, desc = p["title"], p["summary"]
    elif p["source"] == "maker":
        title, desc = MK.describe(mk["product"], mk_open)
    elif p["source"] == "cverec":
        # CVEs other entries already have were left to them: count what's here
        n = len(cves)
        title = p["title"].replace(f"{cr['count']} vulnerabilities", f"{n} vulnerabilit{'y' if n == 1 else 'ies'}", 1)
        desc = p["summary"]
    else:
        short = kev_short(p).strip()
        title = f"{p['title']}: {short}" if short else p["title"]
        desc = str(p.get("summary") or "")
        words = desc.split(" ", 2)
        if len(words) > 2 and words[0] == words[1]:
            desc = " ".join(words[1:])

    ours = v.get("ours") or []
    # the versions you run against the fixed versions Fortinet, TrueNAS, Microsoft and VMware publish
    fixes = [f for page in fn_pages.values() for f in VS.fortinet_fixes(page.get("fixes"))]
    fixes += [f for page in tn_pages.values() for f in VS.truenas_fixes(page.get("fixedIn"))]
    ranges = VS.fortinet_ranges([r for page in fn_pages.values() for r in page.get("ranges") or []])
    ms_fix = VS.ms_fixes([c.get("msFix") for c in cves])
    vm_ranges = [r for c in cves for r in c.get("vmware") or []]
    # the CVE records' affected versions, for products without their own fix data
    records = {c["id"]: c["record"] for c in cves if c.get("record") is not None}
    rec = (records, [c["id"] for c in cves]) if records else None
    vcheck = (VS.check([entries[n] for n in ours if n in (entries or {})], fixes, ranges, ms_fix, vm_ranges, nj, rec, mk_notes)
              if ours and (fixes or ranges or ms_fix or vm_ranges or nj or rec or mk_notes) else None)
    ms_noted = bool(vcheck) and any(n.get("vendor") == "Microsoft" for n in vcheck["notes"])
    triage = p.get("triage")
    manual = (triage or {}).get("state") not in (None, "untriaged")
    # a status someone set wins over the version check
    auto_fixed = bool(vcheck) and vcheck["fixed"] and not manual
    done = (triage or {}).get("state") in ("patched", "not_affected") or auto_fixed
    recent_kev = exploited and kev_last >= (today - timedelta(days=14)).isoformat()
    cf_urgent = bool(zw) and zw.get("category") == "Needs attention"
    prio = p.get("category") if v["usnPrimary"] else None
    # VulnCheck-only items (CISA and Microsoft don't confirm them) need a strong
    # signal for Act now; otherwise they wait in For awareness.
    vc_only = bool(vc_dates) and not kev_dates and not ms_exploited
    years = [int(c["id"].split("-")[1]) for c in cves if c["id"].count("-") >= 2 and c["id"].split("-")[1].isdigit()]
    old_cve = bool(years) and max(years) < today.year - 1
    vc_strong = (any((c.get("vulncheck") or {}).get("canary") for c in cves)
                 or exploit in ("metasploit", "exploitdb") or (cvss or 0) >= 9 or bool(zw) or bool(ms_info))
    # A VMware advisory for VMware products you don't list (when you list anything)
    vm_not_mine = p["source"] == "vmsa" and not ours and bool(entries) and not v["kevs"] and not v["vcs"]
    # A Node.js release when Node.js isn't on What we run (when you list anything)
    nj_not_mine = p["source"] == "nodejs" and not ours and bool(entries) and not v["kevs"] and not v["vcs"]
    px_not_mine = p["source"] == "proxmox" and not ours and bool(entries) and not v["kevs"] and not v["vcs"]
    # Known only through a TrueNAS impact statement that rates it Low/Medium on
    # TrueNAS: the vendor's rating wins, so at most Patch soon.
    tn_softened = bool(ours) and v.get("oursTrueNASOnly") and bool(tn) and tn.get("level") in ("low", "medium")
    ours_serious = ((cvss or 0) >= 7 or prio in ("high", "critical") or bool(zw)
                    or (bool(tn) and tn.get("level") in ("high", "critical"))
               or (bool(nj) and nj.get("highest") in ("high", "critical"))
               or (bool(px) and px["serious"]) or mk_level in ("high", "critical"))
    # An Ubuntu notice whose CVEs were reported exploited long ago (UnRAR 2022, Lua 2025):
    # the Ubuntu update is the action, not an emergency.
    usn_stale = v["usnPrimary"] and exploited and not recent_kev
    # An old CVE (two or more years) on a product you run, e.g. a 2022 Apple bug CISA
    # only listed now: current versions were fixed long ago.
    old_listed = bool(ours) and exploited and old_cve and not cf_urgent and not v["usnPrimary"]
    if done:
        group = "done"
    elif ours and usn_stale:
        group = "soon"
    elif old_listed:
        group = "aware"
    elif ours and exploited:
        group = "soon" if tn_softened else "act"
    elif ours and ours_serious and not tn_softened:
        group = "soon"
    elif vc_only and not (vc_strong and recent_kev and not old_cve):
        group = "aware"
    elif fn_not_mine and not ours:
        group = "aware"
    elif vm_not_mine or nj_not_mine or px_not_mine:
        group = "aware"
    elif exploited and (cf_urgent or recent_kev):
        group = "act"
    elif exploited:
        group = "aware"
    elif (cf_urgent or (cvss or 0) >= 9 or prio == "critical" or (epss or 0) >= 0.5
          or (exploit in ("metasploit", "exploitdb") and (cvss or 0) >= 7) or ms_disclosed or tn_urgent or fn_urgent
          or (exploit == "poc" and bool(v["ms"]))):
        group = "soon"
    else:
        group = "aware"

    # "why" as segments: [text, bold]
    why = []
    if ours and not done:
        why += [["You run ", False], [", ".join(ours), True], [". ", False]]
    if auto_fixed:
        why += VS.why_done(vcheck)
    elif done:
        why += [["Marked ", False], [STATE_LABEL[triage["state"]], True], [f" by {triage['by']}.", False]]
    elif exploited:
        why += [["Attackers are using this", True], [f", confirmed by {exploited_by} on {short_date(kev_last)}.", False]]
        if ransomware:
            why += [[" Ransomware gangs use it.", True]]
        if fn_not_mine and not ours:
            why += [[f" Not one of your Fortinet products ({', '.join(fn.get('products') or [])}).", False]]
        if exploited_by == "VulnCheck":
            why += [[" Not on CISA's list yet.", False]]
            if group == "aware" and not ours:
                product = v["vcs"][0]["title"] if v["vcs"] else "it"
                why += [[f" Check whether you run {product}." + (" (An older CVE, only recently reported as exploited.)" if old_cve else ""), False]]
        if zw:
            why += [[" ", False], *cf_says(zw, ".")]
        if usn_stale and ours:
            why += [[" Reported a while ago; installing the Ubuntu update fixes it.", False]]
        if old_listed:
            year = max(years)
            why += [[f" An old CVE ({year}), only now listed: fixed long ago; check only if you still run versions from back then.", False]]
        if not recent_kev and not cf_urgent and not fn_not_mine and not ours:
            product = v["kevs"][0]["title"] if v["kevs"] else "it"
            why += [[f" Reported over 2 weeks ago; check whether you run {product}.", False]]
    elif ms_disclosed:
        why += [["Publicly disclosed", True], [" before Microsoft's fix (a zero-day); not seen exploited yet.", False]]
    elif zw:
        # CISA's SSVC rating reporting attacks is said below; don't contradict it here
        why += cf_says(zw, "." if ssvc and ssvc["exploitation"] == "active" else ". Not confirmed as exploited yet.")
    elif p["source"] == "fortinet" and fn:
        why += [["Fortinet advisory for your ", False], [", ".join(fn["yours"] or fn["products"]), True],
                [f" (CVSS {fn['cvss']:.1f})." if fn.get("cvss") is not None else ".", False]]
    elif p["source"] == "vmsa" and vm:
        why += [["VMware advisory ", False], [vm.get("rev") or vm["id"], True],
                [f" ({vm['severity'] or 'unrated'}" + (f", up to CVSS {vm['cvss']:.1f}" if vm.get("cvss") is not None else "")
                 + ").", False]]
        if vm_not_mine:
            why += [[f" Not one of your VMware products ({', '.join(vm.get('products') or [])}).", False]]
    elif p["source"] == "nodejs" and nj:
        counts = ", ".join(f"{nj['counts'][s]} {s}" for s in ("critical", "high", "medium", "low") if nj["counts"].get(s))
        if nj["status"] == "upcoming":
            why += [["Node.js has announced security releases", True],
                    [f" for {short_date(nj.get('published'))}" + (f" ({counts} severity issues)" if counts else "")
                     + "; the details come out with them.", False]]
        else:
            why += [["Node.js security release", True],
                    [f" ({counts})." if counts else ".", False]]
            if not vcheck and nj.get("fixes"):
                why += [[" Fixed in ", False], [", ".join(nj["fixes"].values()), True], [".", False]]
        if nj_not_mine:
            why += [[" Node.js isn't on What we run.", False]]
    elif p["source"] == "proxmox" and px:
        n = len(px["advisories"])
        why += [["Proxmox published ", False], [f"{n} security advisor{'y' if n == 1 else 'ies'}", True],
                [f" on {short_date(px['published'])}.", False]]
        if cvss is None:
            why += [[" Proxmox gives no severity" + ("; the wording means taking over the host or its files." if px["serious"] else "."), False]]
        if px_not_mine:
            why += [[" Proxmox isn't on What we run.", False]]
    elif p["source"] == "maker":
        n = len(mk_open)
        if mk["key"] == "smartermail":
            why += [["SmarterMail's release notes list ", False], ["security fixes", True], [f" ({short_date(mk['published'])}).", False]]
        else:
            why += [[f"{mk['product']} published ", False], [f"{n} security advisor{'y' if n == 1 else 'ies'}", True],
                    [f" on {short_date(mk['published'])}", False],
                    [f" ({'up to ' if n > 1 else ''}CVSS {cvss:.1f})." if cvss is not None else
                     f" (rated {mk_level})." if mk_level else ".", False]]
        if n < len(mk_advs):
            m = len(mk_advs) - n
            why += [[f" {m} more from that day {'is' if m == 1 else 'are'} fixed in your version or {'does' if m == 1 else 'do'}n't affect it.", False]]
    elif p["source"] == "cverec" and cr:
        n = len(cves)
        why += [["New CVE record" + ("s" if n > 1 else ""), True],
                [f" for {cr['product']}" + (f" (up to CVSS {cvss:.1f})." if cvss is not None and n > 1 else
                                            f" (CVSS {cvss:.1f})." if cvss is not None else ", not scored yet."), False]]
    elif p["source"] == "truenas" and tn:
        if tn.get("level") == "none":
            why += [["TrueNAS itself is not affected", True],
                    [f"; {tn['impact']}" if tn.get("impact") else ".", False]]
        elif tn.get("rating"):
            why += [["TrueNAS rates the impact ", False], [tn["rating"], True], [".", False]]
        else:
            why += [["TrueNAS published a security notice.", False]]
        if tn.get("level") in ("high", "critical") and not tn_urgent:
            why += [[f" Published {short_date(tn.get('published'))}; check your TrueNAS has the update.", False]]
        m = re.search(r"\b(critical|high|medium|low)\b", tn.get("upstream") or "", re.I)
        up = m.group(1).lower() if m else None
        if up and tn.get("level") not in (None, "none") and TN.LEVELS.index(up) > TN.LEVELS.index(tn["level"]):
            why += [[f" Rated {up} elsewhere, lower on TrueNAS.", False]]
    elif v["usnPrimary"]:
        why += [["Ubuntu rates this ", False], [prio, True],
                [f"; updates are out for {', '.join(ubuntu['fixed']) or 'supported releases'}.", False]]
    elif cvss is not None and cvss >= 9:
        why += [["Critical severity", True], [f" ({cvss:.1f} out of 10).", False]]
    if not done and exploit in ("metasploit", "exploitdb"):
        why += [[" Exploit code is public", True],
                [" (Metasploit module)." if exploit == "metasploit" else " (Exploit-DB).", False]]
    elif not done and exploit == "poc" and not exploited and v["ms"]:
        why += [[" Unverified public exploit code", True], [" is on GitHub. Don't run it: some of these are fakes or malware.", False]]
    elif not done and exploit == "poc" and not exploited:
        why += [[" Proof-of-concept code is on GitHub.", False]]
    if not done and ssvc:
        if ssvc["exploitation"] == "active" and not exploited:
            why += [[" CISA has seen attacks", True], [" (its SSVC rating), though it isn't on CISA's exploited list yet.", False]]
        if ssvc["automatable"] == "yes" and ssvc["impact"] == "total":
            why += [[" CISA: attacks can be automated", True], [" and give full control of the system.", False]]
    if not done and not exploited and epss_trend == "rising":
        why += [[" Exploit chance is rising", True], [f" (from {epss_was * 100:.1f}% a month ago).", False]]
    if not done and tn_softened:
        why += [[f" TrueNAS rates the impact {tn.get('rating') or tn.get('level')} on TrueNAS, so Patch soon rather than Act now.", False]]
    if not done and fn and fn_mine:
        if p["source"] != "fortinet":
            why += [[" Affects your ", False], [", ".join(fn["yours"]), True], [f" (Fortinet {fn['id']}).", False]]
        if fn.get("fixes") and not vcheck:
            why += [[" Fortinet fix: ", False], [fn["fixes"][0], True], [".", False]]
        if "virtual patch" in (fn.get("workaround") or "").lower():
            why += [[" An IPS virtual patch is available.", False]]
    elif not done and fn and fn.get("kind") == "statement" and p["source"] != "fortinet":
        why += [[" Fortinet published a statement on this.", False]]
    if not done and vm and p["source"] != "vmsa":
        why += [[" Broadcom: ", False], [vm.get("rev") or vm["id"], True], [".", False]]
    if not done and nj and p["source"] != "nodejs":
        why += [[" Node.js: fixed in the ", False], [f"{short_date(nj.get('published'))} security release", True],
                [f" ({', '.join(nj['fixes'].values())})." if nj.get("fixes") and not vcheck else ".", False]]
    if not done and px and px["fixes"]:
        fx = px["fixes"]
        why += [[" Update your nodes" if not px_not_mine else " Fixed", False], [" (", False],
                [", ".join(f"{f['package']} {f['version']}" for f in fx[:3]), True],
                [f" and {len(fx) - 3} more)." if len(fx) > 3 else ").", False]]
    elif not done and mk and mk["fixes"] and not vcheck:
        why += [[" Fixed in ", False], [", ".join(mk["fixes"][:4]), True], [".", False]]
    elif not done and cr and cr["fixes"] and p["source"] == "cverec" and not vcheck:
        why += [[" Fixed in ", False], [", ".join(cr["fixes"][:4]), True], [".", False]]
    if not done and tn and p["source"] != "truenas" and not tn_softened:
        why += [[" TrueNAS itself is not affected." if tn.get("level") == "none"
                 else f" TrueNAS rates the impact {tn.get('rating') or 'unrated'}.", False]]
    if not done and tn and tn.get("fixedIn") and not vcheck:
        why += [[" TrueNAS fix: ", False], [tn["fixedIn"], True], [".", False]]
    if not done and vcheck:
        why += VS.why(vcheck)
    if not done and not ms_noted and ms_info:
        why += [[f" Microsoft fix out ({ms_info[0]['releaseLabel']} updates).", False]]
    elif not done and not ms_noted and ms_fix:
        why += [[f" Microsoft fix out ({max(ms_fix, key=lambda f: f['month'])['label']} updates).", False]]
    if not done and not v["usnPrimary"]:
        if ubuntu["fixed"]:
            why += [[f" Ubuntu fix out for {', '.join(ubuntu['fixed'])}.", False]]
        elif ubuntu["pending"]:
            why += [[" Ubuntu fix still pending.", False]]

    reported = [s for s, on in (("Cloudflare", bool(zw)), ("CISA", bool(kev_dates)), ("VulnCheck", bool(vc_dates)),
                                ("Microsoft", bool(ms_info)), ("TrueNAS", bool(tn)), ("Fortinet", bool(fn)), ("Broadcom", bool(vm)), ("Node.js", bool(nj)),
                                ("Proxmox", bool(px)), ((mk or {}).get("product") or "Maker", bool(mk)), ("CVE records", bool(cr)),
                                ("Ubuntu", bool(ubuntu["fixed"] or ubuntu["pending"]))) if on]
    return {
        "id": v["id"], "group": group, "title": title, "desc": desc, "why": why,
        "cvss": cvss, "epss": epss, "exploited": exploited, "ransomware": ransomware, "ssvc": ssvc, "kevLast": kev_last,
        "ubuntu": ubuntu, "usnPrimary": v["usnPrimary"], "ubuntuPriority": prio,
        "cveCount": len(cves), "reportedBy": reported,
        "exploit": exploit, "exploitCounts": {"msf": n_msf, "edb": n_edb, "poc": n_poc},
        "epssTrend": epss_trend, "epssWas": epss_was,
        "zwId": zw["id"] if zw else None, "zwChanged": zw["changedAt"] if zw else None,
        "zwHeadline": zw.get("headline") if zw else None,
        "zwLatest": ((zw.get("extra") or {}).get("chronology") or [None])[0] if zw else None,
        "kevIds": [k["id"] for k in v["kevs"]],
        # the CVEs this entry owns (a later Zero Wire article drops ones an older one covered)
        "cveIds": [c["id"] for c in p["cves"]], "usnIds": [u["id"] for u in v["usns"]],
        "msIds": [m["id"] for m in v["ms"]], "exploitedBy": exploited_by,
        "vcIds": [x["id"] for x in v["vcs"]], "vcLeadDays": vc_lead,
        "tnIds": [x["id"] for x in v["tns"]], "truenas": tn,
        "fnIds": [x["id"] for x in v["fns"]], "fortinet": fn, "ours": ours,
        "vmIds": [x["id"] for x in v["vms"]], "vmsa": vm,
        "njIds": [x["id"] for x in v["njs"]], "nodejs": nj,
        "pxIds": [x["id"] for x in v["pxs"]], "proxmox": px,
        "mkIds": [x["id"] for x in v["mks"]], "maker": mk,
        "crIds": [x["id"] for x in v["crs"]], "cveRecord": cr,
        "microsoft": ms_info[0] if ms_info else None,
        "latest": _max([i.get("updated") or i.get("published") for i in
                        [zw, *v["kevs"], *v["usns"], *v["ms"], *v["vcs"], *v["tns"], *v["fns"], *v["vms"], *v["njs"], *v["pxs"], *v["mks"], *v["crs"]] if i]) or "",
        "triage": triage, "versionCheck": vcheck, "autoDone": auto_fixed,
    }


SSVC_ORDER = {"exploitation": ["none", "poc", "active"], "automatable": ["no", "yes"], "impact": ["partial", "total"]}


def worst_ssvc(found):
    """The most urgent of CISA's SSVC ratings across an entry's CVEs (each decision point on its own), or None."""
    if not found:
        return None
    rank = lambda k, s: SSVC_ORDER[k].index(s[k]) if s.get(k) in SSVC_ORDER[k] else -1
    return {k: max(found, key=lambda s: rank(k, s)).get(k) for k in SSVC_ORDER}


def ssvc_text(s):
    """'exploitation active · automatable · total impact'"""
    if not s:
        return None
    parts = [f"exploitation {s['exploitation']}" if s.get("exploitation") else None,
             {"yes": "automatable", "no": "not automatable"}.get(s.get("automatable")),
             f"{s['impact']} impact" if s.get("impact") else None]
    return " · ".join(p for p in parts if p)


def why_text(v):
    return "".join(t for t, _ in v["why"]).strip()
