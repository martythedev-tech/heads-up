"""Where the alerts for each What we run entry come from, and whether its name is known.

Adding a product used to say nothing about whether any source covers it. Every
entry now gets:
  own      the vendor sources that cover it ("Proxmox's advisories")
  records  what the CVE records of the last month call it, with how many each
  leftOut  the product's CVE records aren't listed (Microsoft, the Linux kernel): own covers it
  makers   the makers' own advisory lists read for it (makers.py), with how many each holds
  links    pages for looking it up by hand
  known    whether any source has ever named it. False means nobody has confirmed
           the words are the ones CVE records use: a typo and a product without
           recent vulnerabilities look the same, so a person should check.

Only stored data is used; the list of what we run is never sent to a site to ask.
"""
import json
import re

import cvelist as CL
import inventory as INV
import makers as MK

OWN = {"msrc": "Microsoft's monthly updates", "fortinet": "Fortinet's advisories", "vmsa": "Broadcom's VMware advisories",
       "nodejs": "Node.js security releases", "truenas": "TrueNAS advisories", "ubuntu": "Ubuntu's notices",
       "proxmox": "Proxmox's advisories"}


def coverage(db, entries):
    """-> one {own, records, known} per entry, in order."""
    named = {}      # product text -> the sources it came from
    for r in db.execute("SELECT source, title, tags, extra FROM items WHERE source NOT IN ('cverec', 'maker')"):
        it = {"source": r["source"], "title": r["title"], "tags": json.loads(r["tags"] or "[]"),
              "extra": json.loads(r["extra"] or "{}")}
        named.setdefault(INV.product_text(it), set()).add(it["source"])
    # everything CISA and VulnCheck ever listed: years of product names
    for table in ("kev", "vckev"):
        for r in db.execute(f"SELECT DISTINCT vendor, product FROM {table}"):
            named.setdefault(f"{r['vendor'] or ''} {r['product'] or ''}", set()).add(table)
    counts = {(r[0], r[1]): r[2] for r in db.execute(
        "SELECT vendor, product, COUNT(*) FROM cvelist_product GROUP BY vendor, product")}
    ms_tags = [re.sub(r"^Microsoft ", "", r[0]) for r in db.execute("SELECT DISTINCT tag FROM msrc WHERE tag IS NOT NULL")]
    held = dict(db.execute("SELECT product, COUNT(*) FROM maker GROUP BY product").fetchall())
    read = MK.read_at(db)
    out = []
    for e in entries:
        makers = MK.products_of(e)
        m = INV.Matcher([e])
        sources = set().union(*(s for text, s in named.items() if m.match(text)))
        # Microsoft's own product has the word first: "Windows Paint", but not "Edge (Chromium-based)"
        # or "Windows Subsystem for Linux"
        terms = [re.sub(r"^microsoft ", "", t.lower()) for t in [e["name"], *(e.get("terms") or [])]]
        sources.discard("msrc")
        if any(re.match(re.escape(t) + r"(?![a-z0-9])", tag.lower()) for t in terms for tag in ms_tags):
            sources.add("msrc")
        records = sorted(((n, p) for (v, p), n in counts.items()
                          if CL.matches(e, v, p) and not CL.left_out(v, p)), reverse=True)
        out.append({"own": [label for key, label in OWN.items() if key in sources],
                    "records": [{"product": p, "count": n} for n, p in records[:4]],
                    # its records are deliberately not listed one by one (cvelist.LEFT_OUT)
                    "leftOut": "msrc" in sources or CL.matches(e, "Linux", "Linux"),
                    "makers": [{"name": p["name"], "count": held.get(p["key"], 0), "read": p["key"] in read,
                                "url": MK.page_of(p)} for p in makers],
                    "links": MK.links(e),
                    "known": bool(sources or records or makers)})
    return out
