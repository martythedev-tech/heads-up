"""Which CVEs a piece of free text is about, and which it only refers to.

Briefings and advisories name older CVEs in passing: "an incomplete fix for
CVE-2026-109619", "CISA does list CVE-2026-109618 ... from the October
php2shell release", "Earlier briefing on CVE-...". Counting those as the
item's own CVEs gives it another item's CISA listing, exploit flags and
scores. A CVE is the item's own when at least one mention of it is not such
a reference; the rest are "mentioned".

This reads the wording, so it can miss a reference phrased in a new way. The
old-CVE check (cvecheck.py) catches what gets through: a CVE published long
before the item that names it.
"""
import html
import re

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
# "CVE-1, CVE-2 and " before the CVE being looked at: the phrase before the list applies to all of it
LIST_BEFORE = re.compile(r"(?:CVE-\d{4}-\d{4,}\s*(?:\([^)]*\))?\s*(?:,\s*(?:and\s+)?|\s+and\s+|\s*/\s*))+$")
# the words right before a CVE (or the list it's in) that make it a reference
REF_BEFORE = re.compile(
    r"(?:\b(?:incomplete|partial|earlier|previous|prior|original)\s+(?:fix|patch|advisory|briefing|bug|issue|flaw)s?\s+(?:for|of|on|to)"
    r"|\b(?:left|missed)\s+by\s+(?:the\s+)?(?:fix|patch)(?:es)?\s+(?:for|of)"
    r"|\bbypass(?:es|ing)?\s+(?:of|for)(?:\s+the\s+(?:fix|patch)\s+for)?"
    r"|\bregression\s+(?:in|of|from)(?:\s+the\s+(?:fix|patch)\s+for)?"
    r"|\bfollow-up\s+(?:to|for)|\bvariant\s+of|\bsimilar\s+to|\bsame\s+as|\brelated\s+to"
    r"|\bthe\s+original|\bbriefing\s+(?:on|about)|\bpreviously\s+(?:reported|disclosed|fixed)(?:\s+as|\s+in)?"
    r"|\bsee\s+(?:also\s+)?|\bnot\s+(?:to\s+be\s+)?confused\s+with)\s*$", re.I)
# a sentence that is about an earlier release or briefing: every CVE in it is a reference
REF_SENTENCE = re.compile(
    r"\bfrom\s+the\s+(?:January|February|March|April|May|June|July|August|September|October|November|December"
    r"|earlier|previous|last|original)\b[^.]{0,40}\b(?:release|briefing|advisory|update)"
    r"|\b(?:earlier|previous|last\s+(?:year|month)'?s?)\s+(?:briefing|release|advisory)", re.I)
# a firewall rule named after the CVEs it covers: "... Attack (CVE-1, CVE-2) #6"
RULE_NAME = re.compile(r"^[^()]*\)\s*#\d")


def plain(text):
    """HTML or text -> text with one block per line."""
    t = re.sub(r"(?i)<(?:br|/?(?:p|li|ul|ol|h\d|tr|td|th|div|table|blockquote))\b[^>]*>", "\n", text or "")
    t = html.unescape(re.sub(r"<[^>]+>", " ", t))
    return re.sub(r"[ \t\r\f\v]+", " ", t)


def sentences(text):
    for block in plain(text).split("\n"):
        # end of a sentence: . ! ? ; followed by a space (not "e.g. " or "8.2.36")
        yield from (s.strip() for s in re.split(r"(?<!\be\.g)(?<!\bi\.e)(?<=[.!?;])\s+", block) if s.strip())


def is_reference(sentence, m):
    before = LIST_BEFORE.sub("", sentence[:m.start()])
    return bool(REF_BEFORE.search(before) or REF_SENTENCE.search(sentence) or RULE_NAME.match(sentence[m.end():]))


def split(text):
    """(own, mentioned): the CVEs the text is about, and those it only refers to. Order as first seen."""
    own, seen = {}, {}
    for s in sentences(text):
        for m in CVE_RE.finditer(s):
            seen.setdefault(m.group(), True)
            if not is_reference(s, m):
                own.setdefault(m.group(), True)
    return list(own), [c for c in seen if c not in own]


def own(text):
    return split(text)[0]
