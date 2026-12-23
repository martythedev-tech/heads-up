"use strict";

const $ = (s, el = document) => el.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const STATE_LABEL = { untriaged: "Not checked yet", investigating: "Investigating", not_affected: "Not affected", patched: "Patched" };
const REL_NAME = { resolute: "26.04", noble: "24.04", jammy: "22.04", focal: "20.04", stonking: "26.10", questing: "25.10" };
const rel = (r) => REL_NAME[r] || r;

const SOURCES = {
  cf: { name: "Cloudflare", what: "Expert write-ups of the most important internet-facing vulnerabilities, with what to do.", feeds: ["zerowire"], url: "https://radar.cloudflare.com/zero-wire", stale: 2 * 3600 },
  cisa: { name: "CISA", what: "US government list of vulnerabilities attackers are confirmed to be using.", feeds: ["kev"], url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", stale: 8 * 3600 },
  ubu: { name: "Ubuntu", what: "Security updates for Ubuntu and whether each release has a fix yet.", feeds: ["ubuntu", "osv"], url: "https://ubuntu.com/security/notices", stale: 3 * 3600 },
  vc: { name: "VulnCheck KEV", what: "Exploited vulnerabilities, often earlier than CISA, with citations. Needs a free token.", feeds: ["vulncheck"], url: "https://vulncheck.com/kev", stale: 8 * 3600 },
  ms: { name: "Microsoft", what: "Patch Tuesday: Microsoft's monthly security fixes, including zero-days.", feeds: ["msrc"], url: "https://msrc.microsoft.com/update-guide", stale: 8 * 3600 },
  tn: { name: "TrueNAS", what: "iXsystems' advisories, and how much wider CVEs (kernel, Samba, ...) matter on TrueNAS.", feeds: ["truenas"], url: "https://security.truenas.com/", stale: 8 * 3600 },
  fn: { name: "Fortinet", what: "Fortinet PSIRT advisories for your products ({products}), with fixed versions.", feeds: ["fortinet"], url: "https://www.fortiguard.com/psirt", stale: 8 * 3600 },
  vm: { name: "VMware (Broadcom)", what: "Broadcom's VMware security advisories (VMSAs), often days before the CVE records, with fixed versions for vCenter and ESXi.", feeds: ["vmsa"], url: "https://support.broadcom.com/web/ecx/security-advisory?segment=VC", stale: 8 * 3600 },
  nj: { name: "Node.js", what: "The Node.js project's security releases: announced about a week ahead, then the issues and fixed versions per release line.", feeds: ["nodejs"], url: "https://nodejs.org/en/blog/vulnerability", stale: 8 * 3600 },
  px: { name: "Proxmox", what: "Proxmox VE security advisories from Proxmox's forum, with fixed package versions. Most never get a CVE.", feeds: ["proxmox"], url: "https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/latest", stale: 8 * 3600 },
  mk: { name: "Makers", what: "Security advisories from the makers themselves: GitHub (n8n, Traefik, SFTPGo, Nextcloud, Docker, PHP and any repository on What we run) and SmarterMail's release notes. Many never get a CVE.", feeds: ["makers"], url: "https://github.com/advisories", stale: 8 * 3600 },
  cr: { name: "CVE records", what: "Every new record on the official CVE list, matched against What we run: covers any product, also ones without a source of their own.", feeds: ["cvelist"], url: "https://www.cve.org", stale: 3 * 3600 },
  ex: { name: "Exploit code", what: "Public attack code: Metasploit modules, Exploit-DB and proof-of-concepts on GitHub.", feeds: ["exploits", "poc"], url: "https://www.exploit-db.com", stale: 26 * 3600 },
};
const GROUPS = {
  act: { title: "Act now", explain: "Attackers are using these. Check whether you run them, then patch.", short: "being exploited", cls: "g-act" },
  soon: { title: "Patch soon", explain: "Critical, but not confirmed as being exploited yet.", short: "critical, not exploited yet", cls: "g-soon" },
  aware: { title: "For awareness", explain: "Exploited over 2 weeks ago, reference briefings, and high-priority Ubuntu updates.", short: "older or reference", cls: "g-aware" },
  done: { title: "Done", explain: "Marked Patched or Not affected.", short: "patched or not affected", cls: "g-done" },
};

let data = null;
let vulns = [];
let query = "";
let openId = null;
const shown = { act: 25, soon: 25, aware: 12, done: 25 };
let showDone = false;
let srcFilter = null;   // a SOURCES key: only items that source reports
// On unless this browser switched it off: with a What-we-run list, Act now is otherwise mostly
// products nobody here runs (matches() ignores it while the list is empty or during a search).
let oursOnly = (() => { try { return localStorage.getItem("hu.oursOnly") !== "0"; } catch { return true; } })();

const prevVisit = (() => { try { return Number(localStorage.getItem("hu.lastVisit")) || 0; } catch { return 0; } })();
setTimeout(() => { try { localStorage.setItem("hu.lastVisit", String(Date.now() / 1000)); } catch {} }, 15000);

// --- small helpers ---------------------------------------------------------------

function ago(ts) {
  if (!ts) return "never";
  const s = Math.max(0, data.now - ts);
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400 * 2) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}
function day(iso) {
  if (!iso) return "";
  const d = new Date(iso.length === 10 ? iso + "T00:00:00" : iso);
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric", year: d.getFullYear() === new Date().getFullYear() ? undefined : "numeric" });
}
const daysAgoIso = (n) => new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);
const isNew = (it) => prevVisit && it.changedAt > prevVisit;
const max = (xs) => xs.reduce((a, b) => (b != null && (a == null || b > a) ? b : a), null);

function severity(cvss) {
  if (cvss == null) return null;
  if (cvss >= 9) return { label: "Critical", cls: "crit" };
  if (cvss >= 7) return { label: "High", cls: "high" };
  if (cvss >= 4) return { label: "Medium", cls: "med" };
  return { label: "Low", cls: "low" };
}
function exploitChance(epss) {
  if (epss == null) return null;
  const pct = epss * 100;
  const label = epss >= 0.5 ? "Very high" : epss >= 0.1 ? "High" : epss >= 0.01 ? "Moderate" : "Low";
  const cls = epss >= 0.5 ? "crit" : epss >= 0.1 ? "high" : epss >= 0.01 ? "med" : "low";
  return { label, cls, pct: pct >= 10 ? pct.toFixed(0) : pct.toFixed(1) };
}
function kevShort(it) {
  // "Ivanti Connect Secure Missing Authentication ... Vulnerability" -> "Missing Authentication ..."
  let n = String(it.headline || "");
  const vendor = it.tags[0] || "";
  const product = it.title.toLowerCase().startsWith(vendor.toLowerCase() + " ") ? it.title.slice(vendor.length + 1) : it.title;
  for (let i = 0; i < 3; i++) {
    for (const w of [it.title, vendor, product]) if (w && n.toLowerCase().startsWith(w.toLowerCase() + " ")) n = n.slice(w.length + 1);
  }
  return n.replace(/ Vulnerabilit(y|ies)$/, "");
}

// --- one entry per vulnerability ----------------------------------------------------

// Which source cards an item belongs to: the same signals as its "Reported by" badges.
const FROM = {
  cf: (v) => !!v.zw,
  cisa: (v) => v.cveList.some((c) => c.kev),
  ubu: (v) => v.usns.length > 0 || v.ubuntu.fixed.length > 0 || v.ubuntu.pending.length > 0,
  vc: (v) => v.cveList.some((c) => c.vulncheck),
  ms: (v) => !!v.microsoft,
  tn: (v) => !!v.truenas,
  fn: (v) => !!v.fortinet,
  vm: (v) => !!v.vmsa,
  nj: (v) => !!v.nodejs,
  px: (v) => !!v.proxmox,
  mk: (v) => !!v.maker,
  cr: (v) => !!v.cveRecord,
  ex: (v) => !!v.exploit,
};

function buildVulns() {
  // Grouping happens on the server (vulns.py) so the page and the webhooks agree.
  const byId = new Map(data.items.map((i) => [i.id, i]));
  return data.vulns.map((src) => {
    const v = { ...src };
    v.primary = byId.get(src.id) || { cves: [], tags: [] };
    v.zw = src.zwId ? byId.get(src.zwId) : null;
    v.kevs = src.kevIds.map((id) => byId.get(id)).filter(Boolean);
    v.usns = src.usnIds.map((id) => byId.get(id)).filter(Boolean);
    v.ms = (src.msIds || []).map((id) => byId.get(id)).filter(Boolean);
    v.vcs = (src.vcIds || []).map((id) => byId.get(id)).filter(Boolean);
    v.tns = (src.tnIds || []).map((id) => byId.get(id)).filter(Boolean);
    v.fns = (src.fnIds || []).map((id) => byId.get(id)).filter(Boolean);
    v.vms = (src.vmIds || []).map((id) => byId.get(id)).filter(Boolean);
    v.njs = (src.njIds || []).map((id) => byId.get(id)).filter(Boolean);
    v.pxs = (src.pxIds || []).map((id) => byId.get(id)).filter(Boolean);
    v.mks = (src.mkIds || []).map((id) => byId.get(id)).filter(Boolean);
    v.crs = (src.crIds || []).map((id) => byId.get(id)).filter(Boolean);
    const owned = src.cveIds ? new Set(src.cveIds) : null;
    v.cveList = (v.primary.cves || []).filter((c) => !owned || owned.has(c.id));
    v.items = [v.zw, ...v.kevs, ...v.usns, ...v.ms, ...v.vcs, ...v.tns, ...v.fns, ...v.vms, ...v.njs, ...v.pxs, ...v.mks, ...v.crs].filter(Boolean);
    v.isNew = v.items.some(isNew);
    v.done = v.group === "done";
    v.why = src.why.map(([t, bold]) => (bold ? `<b>${esc(t)}</b>` : esc(t))).join("");
    return v;
  });
}

function matches(v) {
  // A search looks everywhere: "Only what we run" applies to browsing, not to it.
  // A source filter shows everything that source reports (its count says how many), like a search does.
  if (srcFilter && !FROM[srcFilter](v)) return false;
  if (!query && !srcFilter) return !(oursOnly && data.inventoryCount && !(v.ours || []).length);
  const hay = [v.title, v.desc, v.id, v.ms.length ? "microsoft ms" : "",
    ...v.items.flatMap((i) => [i.title, i.headline, i.tags.join(" "), i.extra?.packages?.join(" ")]),
    ...v.cveList.map((c) => c.id)].join(" ").toLowerCase();
  return query.split(/\s+/).every((w) => hay.includes(w));
}

// --- search beyond the main list -----------------------------------------------

let more = null;     // the server's answer for the current search
let moreTimer = null;
let moreSeq = 0;     // only the newest request may show its answer

function searchStored() {
  clearTimeout(moreTimer);
  const seq = ++moreSeq;
  more = query.length >= 2 ? { pending: true } : null;
  if (!more) return;
  moreTimer = setTimeout(async () => {
    let answer;
    try {
      const r = await fetch(`/api/search?q=${encodeURIComponent(query)}`);
      if (r.status === 401) return load();
      answer = r.ok ? await r.json() : { failed: true };
    } catch {
      answer = { failed: true };
    }
    if (seq !== moreSeq) return;
    more = answer;
    render();
  }, 300);
}

function severityClass(severity) {
  const s = String(severity || "").toLowerCase();
  return s === "critical" ? "crit" : s === "high" || s === "important" ? "high" : s === "medium" || s === "moderate" ? "med" : "none";
}

function moreRow(e) {
  const source = { ms: ["ms", "Microsoft"], cisa: ["cisa", "CISA"], vc: ["vc", "VulnCheck KEV"], fn: ["fn", "Fortinet"], nj: ["nj", "Node.js"] };
  const code = e.exploitCode || {};
  const badges = e.sources.map((s) => `<span class="badge ${source[s][0]}">${source[s][1]}</span>`);
  if (code.msf) badges.push(`<span class="badge ex">Metasploit</span>`);
  if (code.edb) badges.push(`<span class="badge ex">Exploit-DB</span>`);
  if (code.poc) badges.push(`<span class="badge ex">GitHub <span class="detail">unverified exploit code</span></span>`);
  const exploit = code.msf || code.edb ? "Public exploit code." : code.poc ? "Unverified public exploit code on GitHub." : "";
  return `<a class="srow" href="${esc(e.link)}" target="_blank" rel="noopener noreferrer">
    <div>
      <div class="v-title">${esc(e.title)}</div>
      <div class="v-desc">${esc(e.id)}${e.product ? ` · ${esc(e.product)}` : ""}</div>
      <div class="v-why">${e.exploited ? "<b>Reported as exploited.</b> " : ""}${exploit ? `<b>${exploit}</b> ` : ""}${esc(e.notes.join(" "))}</div>
    </div>
    <div class="facts">
      <div class="fact"><span class="k">Severity</span><span class="v ${severityClass(e.severity)}">${esc(e.severity || "Not rated")}</span></div>
      <div class="fact"><span class="k">CVSS</span><span class="v">${e.cvss == null ? "Not scored" : esc(e.cvss)}</span></div>
    </div>
    <div class="sources-col">${badges.join("")}</div>
  </a>`;
}

function nvdRow(n) {
  if (n.error) return `<div class="empty">${esc(n.id)}: ${esc(n.error)}.</div>`;
  if (!n.found) return `<div class="empty">Heads Up and NVD have no record of ${esc(n.id)}. Check the number.</div>`;
  return moreRow({ id: n.id, title: n.id, link: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(n.id)}`, severity: n.severity, cvss: n.cvss,
    sources: [], notes: [`Not in any Heads Up feed; looked up live from NVD (published ${n.published}). ${n.description}`] });
}

function moreSection() {
  if (!query || !more) return "";
  const head = (detail) => `<div class="g-head"><h2>Not on the main list</h2>${detail}<span class="explain">Everything else Heads Up has stored. These links open the source.</span></div>`;
  if (more.pending) return `<section class="group g-more">${head("")}<div class="table"><div class="empty">Searching…</div></div></section>`;
  if (more.failed) return `<section class="group g-more">${head("")}<div class="table"><div class="empty">The search didn't work. Try again.</div></div></section>`;
  const count = more.total > more.results.length ? `<span class="count">Newest ${more.results.length} of ${more.total}</span>` : `<span class="count">${more.total}</span>`;
  let body = more.results.map(moreRow).join("");
  if (more.nvd) body = nvdRow(more.nvd);
  if (!body) body = `<div class="empty">${more.onMain ? "It's on the main list, nothing else stored matches." : "Nothing else stored matches."}</div>`;
  return `<section class="group g-more">${head(count)}<div class="table">${body}</div></section>`;
}

// --- pieces ---------------------------------------------------------------------

function badges(v) {
  const b = [];
  if (v.zw) b.push(`<span class="badge cf">Cloudflare <span class="detail">briefing</span></span>`);
  const ransomware = v.cveList.some((c) => c.kev?.ransomware === "Known" || c.vulncheck?.ransomware === "Known");
  if (v.cveList.some((c) => c.kev)) b.push(`<span class="badge cisa">CISA <span class="detail">exploited${ransomware ? " · ransomware" : ""}</span></span>`);
  const onCisa = v.cveList.some((c) => c.kev), onVc = v.cveList.some((c) => c.vulncheck);
  if (onVc && (!onCisa || v.vcLeadDays)) b.push(`<span class="badge vc">VulnCheck KEV <span class="detail">${onCisa ? `${v.vcLeadDays} d before CISA` : "exploited"}</span></span>`);
  if (v.microsoft) b.push(`<span class="badge ms">Microsoft <span class="detail">${v.microsoft.exploited ? "zero-day, fixed" : v.microsoft.disclosed ? "disclosed, fixed" : "fix out"}</span></span>`);
  if (v.fortinet) {
    const f = v.fortinet;
    const detail = f.exploited ? "exploited" : f.kind === "statement" ? "statement" : f.yours.length ? "your product" : "advisory";
    b.push(`<span class="badge fn">Fortinet <span class="detail">${detail}</span></span>`);
  }
  if (v.vmsa) b.push(`<span class="badge vm">VMware <span class="detail">${v.vmsa.exploited ? "exploited" : esc(v.vmsa.rev || v.vmsa.id)}</span></span>`);
  if (v.nodejs) b.push(`<span class="badge nj">Node.js <span class="detail">${v.nodejs.status === "upcoming" ? "release coming" : esc(v.nodejs.highest || "release")}</span></span>`);
  if (v.proxmox) b.push(`<span class="badge px">Proxmox <span class="detail">${v.proxmox.advisories.length === 1 ? "advisory" : `${v.proxmox.advisories.length} advisories`}</span></span>`);
  if (v.maker) b.push(`<span class="badge mk">${esc(v.maker.product)} <span class="detail">${v.maker.openIds.length === 1 ? "advisory" : `${v.maker.openIds.length} advisories`}</span></span>`);
  if (v.primary.source === "cverec") b.push(`<span class="badge cr">CVE record</span>`);
  if (v.truenas) b.push(`<span class="badge tn">TrueNAS <span class="detail">${v.truenas.level === "none" ? "not affected" : v.truenas.rating ? `impact ${esc(v.truenas.rating.toLowerCase())}` : "notice"}</span></span>`);
  if (v.exploit) b.push(`<span class="badge ex">${{ metasploit: "Metasploit", exploitdb: "Exploit-DB", poc: "GitHub" }[v.exploit]} <span class="detail">${v.exploit === "poc" ? "proof of concept" : "exploit"}</span></span>`);
  if (v.ubuntu.fixed.length) b.push(`<span class="badge ubu">Ubuntu <span class="detail">fix out</span></span>`);
  else if (v.ubuntu.pending.length) b.push(`<span class="badge ubu">Ubuntu <span class="detail">fix pending</span></span>`);
  return b.join("");
}

function facts(v) {
  const sev = severity(v.cvss);
  const ex = exploitChance(v.epss);
  const rows = [];
  if (v.usnPrimary) {
    const pr = v.ubuntuPriority;
    rows.push(["Ubuntu priority", `<span class="v ${pr === "critical" ? "crit" : "high"}">${esc(pr[0].toUpperCase() + pr.slice(1))}</span>`]);
    rows.push(["Fixes", `<span class="v none">${v.cveList.length} CVE${v.cveList.length === 1 ? "" : "s"}</span>`]);
  } else {
    rows.push(["Severity", sev ? `<span class="v ${sev.cls}">${sev.label} · ${v.cvss.toFixed(1)}</span>` : `<span class="v none">Not scored yet</span>`]);
    rows.push(["Exploited", v.exploited ? `<span class="v crit">Yes</span>` : `<span class="v none">Not confirmed</span>`]);
  }
  const arrow = v.epssTrend === "rising" ? " ↑" : v.epssTrend === "falling" ? " ↓" : "";
  const was = v.epssWas != null ? `, ${(v.epssWas * 100).toFixed(1)}% a month ago` : "";
  if (v.exploited) rows.push(["Exploit chance", `<span class="v crit" title="CISA has confirmed attacks">Already happening</span>`]);
  else rows.push(["Exploit chance", ex ? `<span class="v ${ex.cls}" title="${ex.pct}% chance of exploitation in the next 30 days${was} (FIRST EPSS)">${ex.label}${arrow}</span>` : `<span class="v none">Unknown</span>`]);
  if (!v.usnPrimary) {
    const pe = { metasploit: ["crit", "Metasploit"], exploitdb: ["high", "Exploit-DB"], poc: ["med", "GitHub PoC"] }[v.exploit];
    rows.push(["Public exploit", pe ? `<span class="v ${pe[0]}">${pe[1]}</span>` : `<span class="v none">None known</span>`]);
  }
  return `<div class="facts">${rows.map(([k, val]) => `<div class="fact"><span class="k">${k}</span>${val}</div>`).join("")}</div>`;
}

function triageCell(v) {
  const s = v.triage?.state || "untriaged";
  return `<span class="triage tri-${s}"><span class="tri-dot"></span>${STATE_LABEL[s]}</span>${v.triage && s !== "untriaged" ? `<span class="by">${esc(v.triage.by)}, ${ago(v.triage.at)}</span>` : ""}`;
}

// --- render ---------------------------------------------------------------------

function renderSources() {
  const src = data.sources || {};
  $("#sources").innerHTML = Object.entries(SOURCES).map(([key, s]) => {
    const st = s.feeds.map((f) => src[f] || {});
    const ok = max(st.map((x) => x.ok_at));
    const failing = st.some((x) => x.error && (!x.ok_at || x.err_at > x.ok_at));
    const cls = failing ? "bad" : ok && data.now - ok < s.stale ? "ok" : ok ? "warn" : "";
    const text = failing ? "Last check failed, showing older data" : ok ? `Checked ${ago(ok)}` : "Not checked yet";
    const n = vulns.filter((v) => !v.done && FROM[key](v)).length;
    const what = s.what.replace("{products}", (data.fortinetProducts || []).join(", ").replace("FortiOS", "FortiGate/FortiOS"));
    const tip = `${what}\n${text}.\n${srcFilter === key ? "Click to show everything again." : `Click to show only what ${s.name} reports.`}`;
    return `<div class="src-chip ${srcFilter === key ? "on" : ""} ${failing ? "bad" : ""}" data-src-filter="${key}" role="button" tabindex="0" title="${esc(tip)}">
      <span class="badge ${key}">${s.name}</span><span class="n">${n} open</span><span class="dot ${cls}" aria-label="${esc(text)}"></span>
      <a class="site" href="${s.url}" target="_blank" rel="noopener" title="Open ${esc(s.name)}'s own site">↗</a></div>`;
  }).join("");
}

function renderSummary(byGroup) {
  $("#summary").innerHTML = Object.entries(GROUPS).map(([k, g]) => {
    const n = byGroup[k].length;
    return `<button class="sum ${g.cls} ${n ? "" : "zero"}" data-jump="${k}" title="${esc(g.explain)}"><span class="n">${n}</span><span class="t">${g.title}</span><span class="d">${esc(g.short)}</span></button>`;
  }).join("");
}

function renderFilter() {
  const bar = $("#filter-bar");
  bar.hidden = !data.inventoryCount && !srcFilter;
  if (bar.hidden) return;
  const n = vulns.filter((v) => (v.ours || []).length && !v.done).length;
  const others = vulns.filter((v) => !(v.ours || []).length && !v.done).length;
  const ours = data.inventoryCount ? `<button class="ghost ${oursOnly ? "on" : ""}" data-ours-only>${oursOnly ? "✓ " : ""}Only what we run</button>
    <span>${oursOnly && !query
      ? `Showing the ${n} open item${n === 1 ? "" : "s"} for products on your list (marked <span class="ours">WE RUN</span>); ${others} for other products are hidden.`
      : `${n} open item${n === 1 ? "" : "s"} affect${n === 1 ? "s" : ""} products on your list (marked <span class="ours">WE RUN</span>).`}</span>` : "";
  if (srcFilter) {   // "Only what we run" doesn't apply while one source is picked
    const k = vulns.filter((v) => !v.done && FROM[srcFilter](v)).length;
    bar.innerHTML = `<button class="ghost on" data-src-filter="${srcFilter}" title="Show everything again">✓ Only ${esc(SOURCES[srcFilter].name)} ✕</button>
      <span>Showing all ${k} open item${k === 1 ? "" : "s"} ${esc(SOURCES[srcFilter].name)} reports, whether or not you run the product.</span>`;
    return;
  }
  bar.innerHTML = ours;
}

// CVEs much older than the item that names them (cvecheck.py): often one it only referred to.
function renderChecks() {
  const box = $("#cve-checks");
  const list = data.user ? data.cveChecks || [] : [];
  box.hidden = !list.length;
  if (box.hidden) return;
  const rows = list.map((c) => {
    const v = vulns.find((x) => x.items.some((i) => i.id === c.item));
    return `<div class="check-row">
      <div><b>${esc(c.cve)}</b> <span class="muted">published ${esc(day(c.cvePublished))}${c.kev ? " · on CISA's exploited list" : ""}</span>
        <div class="small">named by ${esc(c.source)}: ${v ? `<button class="link" data-id="${esc(v.id)}">${esc(c.title)}</button>` : esc(c.title)}
          <span class="muted">(${esc(day(c.published))}, ${c.days} days later)</span>
          ${c.link ? `<a href="${esc(c.link)}" target="_blank" rel="noopener">Source ↗</a>` : ""}</div></div>
      <button class="ghost" data-check-ok="${esc(c.key)}" title="This item really does cover this CVE: stop listing it">Looks right</button>
    </div>`;
  }).join("");
  box.innerHTML = `<div class="check-head"><b>Please check ${list.length} CVE${list.length === 1 ? "" : "s"}</b>
    <span class="muted">Each was published weeks before the item that names it. That's usually an older CVE the item only refers to,
    and it brings that CVE's exploited flags along. Check the source: if it's right, mark it; if it's wrong, it's a reading bug to fix.</span></div>${rows}`;
}

function renderGroups(byGroup) {
  $("#groups").innerHTML = Object.entries(GROUPS).map(([k, g]) => {
    const list = byGroup[k];
    const collapsed = k === "done" && !showDone && !query;
    const rows = collapsed ? "" : list.slice(0, shown[k]).map((v) => `
      <button class="vrow" data-id="${esc(v.id)}">
        <div>
          <div class="v-title">${(v.ours || []).length && !v.done ? `<span class="ours" title="You run ${esc(v.ours.join(", "))}">WE RUN</span>` : ""}${v.autoDone ? `<span class="ours" title="Every version you run already has the fix">FIXED IN YOURS</span>` : ""}${v.isNew ? `<span class="new">${v.items.some((i) => isNew(i) && i.firstSeen <= prevVisit) ? "UPDATED" : "NEW"}</span>` : ""}${esc(v.title)}</div>
          <div class="v-desc">${esc(v.desc)}</div>
          <div class="v-why">${v.why}</div>
        </div>
        ${facts(v)}
        <div class="sources-col">${badges(v)}</div>
        <div class="status-col">${triageCell(v)}</div>
      </button>`).join("");
    const more = !collapsed && list.length > shown[k] ? `<button class="more" data-more="${k}">Show ${list.length - shown[k]} more</button>` : "";
    const toggle = k === "done" && list.length ? `<button class="ghost toggle" data-toggle-done>${showDone ? "Hide" : "Show"}</button>` : "";
    const body = collapsed ? "" : list.length
      ? `<div class="table"><div class="cols"><span>Vulnerability</span><span>Risk</span><span>Reported by</span><span>Our status</span></div>${rows}${more}</div>`
      : `<div class="table"><div class="empty">${query ? "Nothing matches your search." : "Nothing here right now."}</div></div>`;
    return `<section class="group ${g.cls}" id="group-${k}">
      <div class="g-head"><h2>${g.title}</h2><span class="count">${list.length}</span><span class="explain">${g.explain}</span>${toggle}</div>
      ${body}</section>`;
  }).join("");
  // Nothing on the main list: put what was found where it can be seen.
  const none = !Object.values(byGroup).some((list) => list.length);
  $("#groups").insertAdjacentHTML(none ? "afterbegin" : "beforeend", moreSection());
}

function render() {
  if (!data) return;
  vulns = buildVulns();
  const byGroup = { act: [], soon: [], aware: [], done: [] };
  const rank = (v) => ((v.ours || []).length ? 2 : 0) + (v.zw?.category === "Needs attention" ? 1 : 0);
  for (const v of vulns.filter(matches)) byGroup[v.group].push(v);
  for (const list of Object.values(byGroup)) {
    list.sort((a, b) => (rank(b) - rank(a)) || String(b.kevLast || b.latest).localeCompare(String(a.kevLast || a.latest)));
  }
  renderSources();
  renderSummary(byGroup);
  renderFilter();
  renderChecks();
  renderGroups(byGroup);
  $("#account").textContent = data.user ? data.user.name : "Sign in";
  $("#account").title = data.user ? "Your account" : "Sign in to track status";
  $("#account").hidden = !data.canSignIn && !data.user;
  $("#refresh").hidden = !data.user;
  $("#hooks-btn").hidden = data.user?.role !== "admin" || !data.webhooksAvailable;
  $("#inv-btn").hidden = !data.user;
  const invCount = $("#inv-problems");
  invCount.hidden = !data.inventoryProblems;
  invCount.textContent = data.inventoryProblems || "";
  $("#inv-btn").title = data.inventoryProblems
    ? `${data.inventoryProblems} entr${data.inventoryProblems === 1 ? "y needs" : "ies need"} a look`
    : "The products you use, so Heads Up can say what affects you";
  if ((hooksOpen || accountOpen || invOpen) && !data.user) closeDrawer();
  $("#version").textContent = `Heads Up ${data.version}`;
  if (openId) renderDrawer(openId, true);
}

// --- drawer -----------------------------------------------------------------------

function section(body, ...names) {
  for (const name of names) {
    const m = (body || "").match(new RegExp(`<h2>${name}</h2>([\\s\\S]*?)(?=<h2>|$)`));
    if (m) return m[1];
  }
  return "";
}

function cfBox(v) {
  const it = v.zw;
  if (!it) return "";
  const todo = section(it.body, "Recommended actions", "Recommended action", "What to do now");  // plural since 2026-12
  const who = section(it.body, "Affected deployments", "Who should investigate");
  return `<div class="box src-cf"><h4><span class="badge cf">Cloudflare</span> ${it.headline ? `says: ${esc(it.headline)}` : "briefing"}
      <span class="muted small">reviewed ${esc(day(it.updated))}</span>
      <a class="small" href="${esc(it.link)}" target="_blank" rel="noopener">Read on Cloudflare ↗</a></h4>
    <div class="prose">
      ${todo ? `<div class="label">What to do now</div>${todo}` : `<p>${esc(it.summary)}</p>`}
      ${who ? `<div class="label">Who is affected</div>${who}` : ""}
      ${(it.extra?.mentioned || []).length ? `<p class="muted small">Also refers to ${it.extra.mentioned.map(esc).join(", ")}: older CVEs it names but doesn't cover, so their alerts stay with their own items.</p>` : ""}
      <details class="full"><summary>Full briefing (what happened, timeline, sources)</summary>${it.body}</details>
    </div></div>`;
}

function cisaBox(v) {
  const kevCves = v.cveList.filter((c) => c.kev);
  if (!kevCves.length) return "";
  const items = new Map(v.kevs.map((k) => [k.cves[0]?.id, k]));
  return `<div class="box src-cisa"><h4><span class="badge cisa">CISA</span> confirmed exploited</h4>
    ${kevCves.map((c) => {
      const it = items.get(c.id);
      return `<div class="kv">
        <span class="k">Vulnerability</span><span><a class="mono" href="https://nvd.nist.gov/vuln/detail/${esc(c.id)}" target="_blank" rel="noopener">${esc(c.id)}</a>${it ? ` · ${esc(kevShort(it))}` : ""}</span>
        <span class="k">Added to the list</span><span>${esc(day(c.kev.added))}</span>
        <span class="k">Used in ransomware</span><span>${c.kev.ransomware === "Known" ? `<b class="v crit">Yes</b>` : "Not known"}</span>
        <span class="k">Deadline (US agencies)</span><span>${esc(day(c.kev.due))}</span>
      </div>`;
    }).join(`<hr class="sep">`)}</div>`;
}

function ubuBox(v) {
  const perCve = v.usnPrimary ? [] : v.cveList.filter((c) => c.ubuntu?.length);
  const notIn = !v.usnPrimary && v.cveList.length && v.cveList.every((c) => c.ubuntuPriority === "not-in-ubuntu" || (c.ubuntu && !c.ubuntu.length));
  if (!perCve.length && !v.usns.length) {
    return notIn ? `<div class="box src-ubu"><h4><span class="badge ubu">Ubuntu</span> not affected</h4><p class="muted">Ubuntu doesn't ship the affected software, so Ubuntu updates won't fix this.</p></div>` : "";
  }
  const status = perCve.map((c) => `<div class="kv"><span class="k mono">${esc(c.id)}</span><div>${c.ubuntu.map((p) =>
    `<div class="ubu-st"><b>${esc(p.package)}</b>${Object.entries(p.releases).map(([r, st]) =>
      `<span class="st-${esc(st)}">${esc(rel(r))}: ${esc(st === "released" ? "fixed" : st === "DNE" ? "not shipped" : st)}</span>`).join("")}</div>`).join("")}</div></div>`).join("");
  const notices = v.usns.map((u) => `<li><a href="${esc(u.link)}" target="_blank" rel="noopener">${esc(u.headline)}</a> · ${esc(u.title)} · ${esc(day(u.published))} · ${esc((u.extra?.releases || []).map(rel).join(", "))}</li>`).join("");
  const primary = v.usnPrimary ? `<div class="label">Summary</div><p>${esc(v.primary.summary)}</p>
    ${v.primary.extra?.packages?.length ? `<div class="label">Packages</div><p class="mono small">${esc(v.primary.extra.packages.join("  "))}</p>` : ""}
    ${v.primary.extra?.instructions ? `<div class="label">How to update</div><p>${esc(v.primary.extra.instructions)}</p>` : ""}` : "";
  return `<div class="box src-ubu"><h4><span class="badge ubu">Ubuntu</span> fixes</h4>
    ${primary}
    ${status ? `<div class="label">Fix status per release</div>${status}` : ""}
    ${notices ? `<div class="label">Security notices</div><ul class="small">${notices}</ul>` : ""}</div>`;
}

function sparkline(series, w = 84, h = 22) {
  if (!series || series.length < 2) return "";
  const vals = series.map((p) => p.e);
  const max = Math.max(...vals, 0.0001), min = Math.min(...vals);
  const span = max - min || max;
  const pts = vals.map((e, i) => `${((i / (vals.length - 1)) * (w - 4) + 2).toFixed(1)},${(h - 3 - ((e - min) / span) * (h - 6)).toFixed(1)}`).join(" ");
  const last = pts.split(" ").pop().split(",");
  return `<svg class="spark" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-label="exploit chance over 30 days"><polyline points="${pts}"/><circle cx="${last[0]}" cy="${last[1]}" r="2.5"/></svg>`;
}

function vcBox(v) {
  const rows = v.cveList.filter((c) => c.vulncheck);
  if (!rows.length) return "";
  return `<div class="box src-vc"><h4><span class="badge vc">VulnCheck KEV</span> known exploited</h4>
    ${rows.slice(0, 6).map((c) => {
      const x = c.vulncheck;
      const lead = x.cisaAdded && x.added && x.added < x.cisaAdded ? Math.round((new Date(x.cisaAdded) - new Date(x.added)) / 86400000) : null;
      return `<div class="kv">
        <span class="k">Vulnerability</span><span><a class="mono" href="https://vulncheck.com/browse/cve/${esc(c.id)}" target="_blank" rel="noopener">${esc(c.id)}</a></span>
        <span class="k">Added by VulnCheck</span><span>${esc(day(x.added))}${lead ? ` · <b>${lead} days before CISA</b>` : x.cisaAdded ? "" : " · <b>not on CISA's list</b>"}</span>
        ${x.ransomware === "Known" ? `<span class="k">Used in ransomware</span><span><b class="v crit">Yes</b></span>` : ""}
        ${x.canary ? `<span class="k">Seen by VulnCheck</span><span>Their own honeypots caught it being exploited</span>` : ""}
        ${x.reports.length ? `<span class="k">Reports of attacks</span><span><ul class="small plain">${x.reports.map((r) => `<li><a href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url.replace(/^https?:\/\/(www\.)?/, "").slice(0, 70))}</a> <span class="muted">${esc(day(r.date))}</span></li>`).join("")}</ul></span>` : ""}
        ${x.xdb.length ? `<span class="k">Exploit code (VulnCheck XDB)</span><span>${x.xdb.map((e) => `<a href="${esc(e.url)}" target="_blank" rel="noopener">${esc(e.type || "exploit")}</a>`).join(", ")}</span>` : ""}
      </div>`;
    }).join(`<hr class="sep">`)}</div>`;
}

function msBox(v) {
  const rows = v.cveList.filter((c) => c.msrc);
  if (!rows.length) return "";
  return `<div class="box src-ms"><h4><span class="badge ms">Microsoft</span> fixed in its ${esc(rows[0].msrc.releaseLabel)} release</h4>
    ${rows.slice(0, 12).map((c) => `<div class="kv">
      <span class="k">Vulnerability</span><span><a class="mono" href="https://msrc.microsoft.com/update-guide/vulnerability/${esc(c.id)}" target="_blank" rel="noopener">${esc(c.id)}</a> · ${esc(c.msrc.product || "")}</span>
      <span class="k">Microsoft's rating</span><span>${esc(c.msrc.severity || "")}</span>
      <span class="k">Status at release</span><span>${c.msrc.exploited ? `<b class="v crit">Already exploited</b>` : c.msrc.disclosed ? `<b class="v high">Publicly disclosed</b>` : "Not exploited, not disclosed"}</span>
      <span class="k">Microsoft expects</span><span>${esc(c.msrc.likelihood || "–")}</span></div>`).join(`<hr class="sep">`)}
    <p class="small muted">Fixed in Microsoft's ${esc(rows[0].msrc.releaseLabel)} release. Most fixes arrive through Windows Update, WSUS or Intune, but Store apps update through the Microsoft Store, so check the advisory for how this one is delivered.</p></div>`;
}

function fnBox(v) {
  const pages = new Map();
  for (const i of v.fns) pages.set(i.extra.id, i.extra);
  for (const c of v.cveList) if (c.fortinet && !pages.has(c.fortinet.id)) pages.set(c.fortinet.id, c.fortinet);
  if (!pages.size) return "";
  return [...pages.values()].slice(0, 3).map((f) => {
    const sev = severity(f.cvss);
    const prods = f.products.map((p) => f.yours.includes(p) ? `<b>${esc(p)}</b>` : esc(p)).join(", ");
    return `<div class="box src-fn"><h4><span class="badge fn">Fortinet</span> ${f.kind === "statement" ? "statement" : "PSIRT advisory"} · ${esc(day(f.published))}</h4>
    <div class="kv">
      <span class="k">Advisory</span><span><a href="${esc(f.link)}" target="_blank" rel="noopener">${esc(f.id)}</a> · ${esc(f.title)}</span>
      ${f.products.length ? `<span class="k">Products</span><span>${prods}${f.yours.length ? ` <span class="muted small">(bold = yours)</span>` : ` <span class="muted small">(none of yours)</span>`}</span>` : ""}
      ${f.cvss != null ? `<span class="k">Fortinet's score</span><span><b class="v ${sev ? sev.cls : "none"}">${sev ? sev.label : ""} · ${f.cvss.toFixed(1)}</b></span>` : ""}
      ${f.exploited ? `<span class="k">Exploited</span><span><b class="v crit">Fortinet says it is exploited in the wild</b></span>` : ""}
      ${f.fixes.length ? `<span class="k">Fixed in</span><span><ul class="small plain fn-fixes">${f.fixes.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></span>` : ""}
    </div>
    ${f.workaround ? `<p class="small tn-impact"><b>Workaround / virtual patch:</b> ${esc(f.workaround)}</p>` : ""}
    ${f.kind === "statement" && f.summary ? `<p class="small tn-impact">${esc(f.summary.slice(0, 400))}${f.summary.length > 400 ? "…" : ""}</p>` : ""}
    <p class="small muted">Fortinet's advisory lists every affected version and any further steps.</p></div>`;
  }).join("");
}

function vmBox(v) {
  // VMSAs attached to this entry, then any VMSA naming one of its CVEs
  const pages = new Map();
  for (const i of v.vms) pages.set(i.extra.id, i.extra);
  for (const c of v.cveList) if (c.vmsa && !pages.has(c.vmsa.id)) pages.set(c.vmsa.id, c.vmsa);
  if (!pages.size) return "";
  return [...pages.values()].slice(0, 2).map((a) => {
    const sev = severity(a.cvss);
    const sections = (a.sections || []).slice().sort((x, y) => (y.cvss ?? -1) - (x.cvss ?? -1));
    const shown = sections.slice(0, 8);
    const fixes = a.fixes || [];
    return `<div class="box src-vm"><h4><span class="badge vm">VMware</span> Broadcom security advisory · ${esc(day(a.published))}${a.updated && a.updated !== a.published ? ` <span class="muted small">(updated ${esc(day(a.updated))})</span>` : ""}</h4>
    <div class="kv">
      <span class="k">Advisory</span><span><a href="${esc(a.link)}" target="_blank" rel="noopener">${esc(a.rev || a.id)}</a> · ${esc(a.title)}</span>
      ${a.products?.length ? `<span class="k">Products</span><span>${a.products.map(esc).join(", ")}</span>` : ""}
      ${a.cvss != null ? `<span class="k">Broadcom's score</span><span><b class="v ${sev ? sev.cls : "none"}">${esc(a.severity || (sev ? sev.label : ""))} · up to ${a.cvss.toFixed(1)}</b></span>` : ""}
      ${a.exploited ? `<span class="k">Exploited</span><span><b class="v crit">Broadcom says it is exploited in the wild</b></span>` : ""}
      ${a.section && !a.sections ? `<span class="k">This CVE</span><span>${link(deepLink(a.link, a.anchor, a.section), a.section)}${a.cvss != null ? ` (${a.cvss.toFixed(1)})` : ""}</span>` : ""}
      ${fixes.length ? `<span class="k">Fixed in</span><span><ul class="small plain fn-fixes">${fixes.map((f) => `<li>${esc(f.product)} ${esc(f.line)}: ${f.fixed ? `<b>${esc(f.fixed)}</b>` : "no fix for some of its CVEs yet (see the advisory)"}</li>`).join("")}</ul></span>` : ""}
    </div>
    ${shown.length ? `<ul class="small plain vm-sections">${shown.map((s) => `<li><b>${s.cvss != null ? s.cvss.toFixed(1) : "–"}</b> ${link(deepLink(a.link, s.anchor, s.title), s.title)} <span class="muted">${esc(s.cves.join(", "))}</span>${s.exploited ? ` <b class="v crit">exploited</b>` : ""}</li>`).join("")}${sections.length > shown.length ? `<li class="muted">+${sections.length - shown.length} more in the advisory</li>` : ""}</ul>` : ""}
    <p class="small muted">The advisory has the full response matrix, workarounds and Broadcom's FAQ.</p></div>`;
  }).join("");
}

function pxBox(v) {
  return v.pxs.slice(0, 2).map((i) => {
    const p = i.extra;
    return `<div class="box src-px"><h4><span class="badge px">Proxmox</span> security advisories · ${esc(day(p.published))}</h4>
    ${p.fixes.length ? `<div class="kv"><span class="k">Fixed in</span><span><ul class="small plain fn-fixes">${p.fixes.map((f) => `<li>${esc(f.package)}: <b>${esc(f.version)}</b></li>`).join("")}</ul></span></div>` : ""}
    <ul class="small plain vm-sections">${p.advisories.map((a) => `<li>${link(a.link, a.title, a.details)} <span class="muted">${esc([a.id, ...a.cves].join(", "))}</span></li>`).join("")}</ul>
    <p class="small muted">Install on every node with <code>apt update</code> and <code>apt full-upgrade</code>. To check one: <code>dpkg -l ${esc(p.fixes.slice(0, 3).map((f) => f.package).join(" "))}</code></p></div>`;
  }).join("");
}

function mkBox(v) {
  const m = v.maker;
  if (!m) return "";
  const open = new Set(m.openIds);
  const row = (a) => `<li>${link(a.link, a.title, a.summary)} <span class="muted">${esc([a.severity, a.cvss != null ? `CVSS ${a.cvss.toFixed(1)}` : "", a.cve || "no CVE"].filter(Boolean).join(" · "))}</span></li>`;
  const rest = m.advisories.filter((a) => !open.has(a.id));
  return `<div class="box src-mk"><h4><span class="badge mk">${esc(m.product)}</span> security advisories · ${esc(day(m.published))}</h4>
    ${m.fixes.length ? `<div class="kv"><span class="k">Fixed in</span><span><b>${esc(m.fixes.slice(0, 6).join(", "))}</b></span></div>` : ""}
    <ul class="small plain vm-sections">${m.advisories.filter((a) => open.has(a.id)).map(row).join("")}</ul>
    ${rest.length ? `<p class="small muted">Fixed in your version, or not affecting it:</p><ul class="small plain vm-sections">${rest.map(row).join("")}</ul>` : ""}
    <p class="small muted">${link(m.page, m.key === "smartermail" ? "All release notes" : "All advisories on GitHub")}</p></div>`;
}

function crBox(v) {
  if (v.primary.source !== "cverec") return "";
  const x = v.primary.extra;
  return `<div class="box src-cr"><h4><span class="badge cr">CVE record</span> ${esc(x.product)} · ${esc(day(v.primary.published))}</h4>
    <div class="kv">
      <span class="k">Vendor</span><span>${esc(x.vendor)}</span>
      ${x.fixes.length ? `<span class="k">Fixed in</span><span><b>${esc(x.fixes.join(", "))}</b></span>` : `<span class="k">Fixed in</span><span class="muted">The record names no fixed version; check the vendor.</span>`}
      <span class="k">More</span><span>${link(v.primary.link, v.primary.link.includes("cve.org") ? "CVE record" : "Vendor's advisory")}</span>
    </div>
    <p class="small muted">Found by matching the official CVE list with What we run.</p></div>`;
}

function njBox(v) {
  // the release attached to this entry, then the release that fixed one of its CVEs
  const pages = new Map();
  for (const i of v.njs) pages.set(i.extra.id, i.extra);
  for (const c of v.cveList) if (c.nodejs && !pages.has(c.nodejs.id)) pages.set(c.nodejs.id, c.nodejs);
  if (!pages.size) return "";
  const rank = { critical: 3, high: 2, medium: 1, low: 0 };
  const cls = { critical: "crit", high: "high", medium: "med", low: "none" };
  return [...pages.values()].slice(0, 2).map((r) => {
    const issues = (r.issues || []).slice().sort((a, b) => (rank[b.severity] ?? -1) - (rank[a.severity] ?? -1));
    const shown = issues.slice(0, 10);
    const fixes = Object.entries(r.fixes || {});
    const eol = r.recentEol || [];
    const counts = ["critical", "high", "medium", "low"].filter((s) => r.counts?.[s]).map((s) => `${r.counts[s]} ${s}`).join(", ");
    const upcoming = r.status === "upcoming";
    return `<div class="box src-nj"><h4><span class="badge nj">Node.js</span> ${upcoming ? "security releases announced" : "security release"} · ${esc(day(r.published))}</h4>
    <div class="kv">
      <span class="k">Release</span><span><a href="${esc(r.link)}" target="_blank" rel="noopener">${esc(r.title || r.id)}</a></span>
      ${counts ? `<span class="k">Issues</span><span><b class="v ${cls[r.highest] || "none"}">${esc(counts)}</b></span>` : ""}
      ${upcoming ? `<span class="k">Due</span><span>on or shortly after ${esc(day(r.published))}, for ${(r.lines || []).map((m) => `${m}.x`).join(", ")}</span>` : ""}
      ${fixes.length ? `<span class="k">Fixed in</span><span><ul class="small plain fn-fixes">${fixes.map(([m, ver]) => `<li>${esc(m)}.x: <b>${esc(ver)}</b></li>`).join("")}${eol.length ? `<li class="muted">${eol.map((m) => `${esc(m)}.x`).join(", ")}: end-of-life, no fix</li>` : ""}</ul></span>` : ""}
      ${r.issue ? `<span class="k">This CVE</span><span>${link(deepLink(r.link, r.anchor, r.issue), r.issue)}${r.severity ? ` (${esc(r.severity)})` : ""}${r.affects?.length ? `, on ${r.affects.map((m) => `${m}.x`).join(", ")}` : ""}</span>` : ""}
      ${r.deps?.length ? `<span class="k">Dependencies</span><span class="small">${r.deps.map(esc).join("; ")}</span>` : ""}
    </div>
    ${shown.length ? `<ul class="small plain vm-sections">${shown.map((i) => `<li><b class="v ${cls[i.severity] || "none"}">${esc(i.severity)}</b> ${link(deepLink(r.link, i.anchor, i.title), i.title)} <span class="muted">${esc(i.cves.join(", "))}${i.lines?.length ? ` · ${i.lines.map((m) => `${m}.x`).join(", ")}` : ""}</span></li>`).join("")}${issues.length > shown.length ? `<li class="muted">+${issues.length - shown.length} more in the release notes</li>` : ""}</ul>` : ""}
    <p class="small muted">${upcoming ? "The Node.js project publishes the issues and fixed versions on release day." : "The release notes describe each issue and who it affects."}</p></div>`;
  }).join("");
}

function tnBox(v) {
  // pages attached to this entry, then pages that mention one of its CVEs
  const pages = new Map();
  for (const i of v.tns) pages.set(i.extra.link, i.extra);
  for (const c of v.cveList) if (c.truenas && !pages.has(c.truenas.link)) pages.set(c.truenas.link, c.truenas);
  if (!pages.size) return "";
  const cls = { critical: "crit", high: "high", medium: "med", low: "low", none: "none" };
  return [...pages.values()].slice(0, 3).map((t) => `<div class="box src-tn"><h4><span class="badge tn">TrueNAS</span> ${t.kind === "advisory" ? "security advisory" : "impact statement"} · ${esc(day(t.published))}</h4>
    <div class="kv">
      <span class="k">Page</span><span><a href="${esc(t.link)}" target="_blank" rel="noopener">${esc(t.title)}</a></span>
      <span class="k">Impact on TrueNAS</span><span>${t.rating ? `<b class="v ${cls[t.level] || "none"}">${esc(t.rating)}</b>` : "Not rated"}</span>
      ${t.upstream ? `<span class="k">Rated elsewhere</span><span>${esc(t.upstream)}</span>` : ""}
      ${t.affected ? `<span class="k">Affected</span><span>${esc(t.affected)}</span>` : ""}
      ${t.fixedIn ? `<span class="k">Fixed in</span><span><b>${esc(t.fixedIn)}</b></span>` : ""}
    </div>
    ${t.impact ? `<p class="small tn-impact"><b>Why this rating:</b> ${esc(t.impact)}</p>` : ""}
    ${t.todo ? `<p class="small tn-impact"><b>What to do:</b> ${esc(t.todo)}</p>` : ""}
    <p class="small muted">Read the full page for affected versions and workarounds.</p></div>`).join("");
}

function exploitBox(v) {
  if (v.usnPrimary) return "";
  const msf = v.cveList.flatMap((c) => (c.msf || []).map((m) => ({ ...m, cve: c.id })));
  const edb = v.cveList.flatMap((c) => (c.edb || []).map((m) => ({ ...m, cve: c.id })));
  const poc = v.cveList.flatMap((c) => (c.poc || []).map((m) => ({ ...m, cve: c.id })));
  const checked = v.cveList.some((c) => c.poc != null);
  if (!msf.length && !edb.length && !poc.length) {
    return `<div class="box src-ex"><h4><span class="badge ex">Exploit code</span> none known</h4>
      <p class="muted small">${checked ? "No Metasploit module, Exploit-DB entry or GitHub proof-of-concept found." : "No Metasploit module or Exploit-DB entry found. GitHub is checked within the hour."}</p></div>`;
  }
  return `<div class="box src-ex"><h4><span class="badge ex">Exploit code</span> ${msf.length || edb.length ? "is public" : "unverified, on GitHub"}</h4>
    ${msf.length ? `<div class="label">Metasploit: ready-made attack module</div><ul class="small">${msf.map((m) =>
      `<li><a href="https://www.rapid7.com/db/modules/${esc(m.name)}/" target="_blank" rel="noopener"><span class="mono">${esc(m.name)}</span></a> · ${esc(m.title)}${m.rank ? ` · rank ${esc(m.rank)}` : ""} <span class="muted">(${esc(m.cve)})</span></li>`).join("")}</ul>` : ""}
    ${edb.length ? `<div class="label">Exploit-DB: published exploit code</div><ul class="small">${edb.map((m) =>
      `<li><a href="https://www.exploit-db.com/exploits/${esc(m.id)}" target="_blank" rel="noopener">EDB-${esc(m.id)}</a> · ${esc(m.title)} · ${esc(m.date)}${m.verified ? " · verified" : ""} <span class="muted">(${esc(m.cve)})</span></li>`).join("")}</ul>` : ""}
    ${poc.length ? `<div class="label">Proof-of-concept code on GitHub</div>
      <p class="small warn-text">Unvetted code from strangers: some are only scanners, some are fake or malware. Read it before running anything.</p>
      <ul class="small">${poc.slice(0, 6).map((m) =>
      `<li><a href="${esc(m.url)}" target="_blank" rel="noopener">${esc(m.name)}</a> · ★ ${m.stars} · ${esc(m.created)}${m.description ? ` · <span class="muted">${esc(m.description)}</span>` : ""}</li>`).join("")}</ul>` : ""}
  </div>`;
}

// Cloudflare Radar's page for one CVE: affected versions, fixes, every CVSS score, SSVC, weaknesses.
function radarLink(id) {
  return /^CVE-\d{4}-\d+$/.test(id) ? `<div class="small"><a href="https://radar.cloudflare.com/zero-wire/cves/${esc(id)}" target="_blank" rel="noopener" title="Affected versions, fixes, every CVSS score and CISA's SSVC rating on Cloudflare Radar">Details on Cloudflare Radar</a></div>` : "";
}

// CISA's SSVC decision points for one CVE, worst first in colour.
function ssvcCell(s) {
  if (!s) return `<span class="muted">not rated yet</span>`;
  const ex = { active: ["crit", "Attacks seen"], poc: ["high", "Proof of concept"], none: ["none", "No attacks seen"] }[s.exploitation];
  const rows = [];
  if (ex) rows.push(`<span class="v ${ex[0]}">${ex[1]}</span>`);
  if (s.automatable) rows.push(s.automatable === "yes" ? `<span class="v high">Automatable</span>` : `<span class="muted">Not automatable</span>`);
  if (s.impact) rows.push(s.impact === "total" ? `<span class="v crit">Total impact</span>` : `<span class="muted">Partial impact</span>`);
  return rows.map((r) => `<div>${r}</div>`).join("");
}

function scoresBox(v) {
  let list = v.cveList;
  if (!list.length) return "";
  if (list.length > 12) list = [...list].sort((a, b) => (b.epss ?? 0) - (a.epss ?? 0)).slice(0, 12);
  const rows = list.map((c) => {
    const sev = severity(c.cvss);
    const ex = exploitChance(c.epss);
    return `<tr><td><a class="mono" href="https://nvd.nist.gov/vuln/detail/${esc(c.id)}" target="_blank" rel="noopener">${esc(c.id)}</a>${radarLink(c.id)}</td>
      <td>${sev ? `<span class="v ${sev.cls}">${sev.label} · ${c.cvss.toFixed(1)}</span>${c.cvssFrom ? ` <span class="muted small">(${esc(c.cvssFrom)})</span>` : ""}` : `<span class="muted">not scored yet</span>`}</td>
      <td>${ex ? `<span class="v ${ex.cls}">${ex.label}</span> <span class="muted">(${ex.pct}%)</span>${c.epssSeries && c.epssSeries.length > 1 ? `<div class="spark-row">${sparkline(c.epssSeries)}<span class="muted small">${(c.epssSeries[0].e * 100).toFixed(1)}% on ${esc(day(c.epssSeries[0].d))}</span></div>` : ""}` : `<span class="muted">unknown</span>`}</td>
      <td>${c.kev ? `<span class="v crit">Yes</span> <span class="muted">since ${esc(day(c.kev.added))}</span>` : `<span class="muted">not confirmed</span>`}</td>
      <td>${ssvcCell(c.ssvc)}</td></tr>`;
  }).join("");
  return `<div class="box"><h4>Scores per CVE${v.cveList.length > list.length ? ` <span class="muted small">(${list.length} most likely to be exploited, of ${v.cveList.length})</span>` : ""}</h4>
    <table class="cves"><thead><tr><th>CVE</th><th>Severity<small>0–10, from NVD, or the vendor where named</small></th><th>Exploit chance<small>next 30 days, trend over the last month, from FIRST</small></th><th>Exploited<small>from CISA</small></th><th>CISA rating<small>SSVC: attacks seen, automatable, impact</small></th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

// Where each CVE comes from: the items and vendor pages that name it, and who says it's exploited.
const ITEM_LABEL = {
  zerowire: () => "Cloudflare briefing", kev: () => "CISA's exploited list", vulncheck: () => "VulnCheck KEV",
  ubuntu: (i) => i.headline || "Ubuntu notice", msrc: () => "Microsoft", truenas: () => "TrueNAS",
  fortinet: (i) => `Fortinet ${i.extra?.id || "advisory"}`, vmsa: (i) => i.extra?.id || "VMware advisory",
  nodejs: (i) => `Node.js release, ${day(i.published)}`,
  proxmox: () => "Proxmox advisories", maker: () => "maker's advisory", cverec: () => "CVE record",
};

// A link to one part of a page: its heading's anchor, or else (older advisories, stored
// before anchors were kept) a text fragment that scrolls to and highlights the words.
function deepLink(base, anchor, text) {
  if (!base) return base;
  if (anchor) return `${base.split("#")[0]}#${encodeURIComponent(anchor)}`;
  const words = String(text || "").trim().split(/\s+/).slice(0, 6).join(" ");
  if (!words) return base;
  const frag = encodeURIComponent(words).replace(/-/g, "%2D").replace(/'/g, "%27");
  return `${base.split("#")[0]}#:~:text=${frag}`;
}

function link(href, text, title) {
  return `<a href="${esc(href)}" target="_blank" rel="noopener"${title ? ` title="${esc(title)}"` : ""}>${esc(text)}</a>`;
}

function namedIn(v, c) {
  const out = new Map();  // link -> html, so a page named twice shows once
  for (const i of v.items) {
    // CISA's entries link to NVD; the catalog itself is the source
    const href = i.source === "kev" ? `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${c.id}`
      : i.source === "cverec" ? `https://www.cve.org/CVERecord?id=${c.id}` : i.link;
    if (!href || !i.cves.some((x) => x.id === c.id) || out.has(href)) continue;
    out.set(href, link(href, (ITEM_LABEL[i.source] || (() => i.source))(i), i.title));
  }
  const pages = [
    c.msrc && [`https://msrc.microsoft.com/update-guide/vulnerability/${c.id}`, `Microsoft ${c.msrc.releaseLabel}`],
    c.fortinet && [c.fortinet.link, `Fortinet ${c.fortinet.id}`],
    c.vmsa && [deepLink(c.vmsa.link, c.vmsa.anchor, c.vmsa.section), c.vmsa.id],
    c.nodejs && [deepLink(c.nodejs.link, c.nodejs.anchor, c.nodejs.issue), `Node.js release, ${day(c.nodejs.published)}`],
    c.truenas && [c.truenas.link, "TrueNAS"],
  ];
  for (const p of pages) if (p && p[0] && !out.has(p[0])) out.set(p[0], link(p[0], p[1]));
  return [...out.values()];
}

function exploitedPer(c) {
  const out = [];
  if (c.kev) out.push(link(`https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${c.id}`, `CISA, ${day(c.kev.added)}`));
  if (c.vulncheck) out.push(link(`https://vulncheck.com/browse/cve/${c.id}`, `VulnCheck, ${day(c.vulncheck.added)}`));
  if (c.msrc?.exploited) out.push(link(`https://msrc.microsoft.com/update-guide/vulnerability/${c.id}`, "Microsoft"));
  if (c.fortinet?.exploited) out.push(link(c.fortinet.link, "Fortinet"));
  if (c.vmsa?.exploited) out.push(link(c.vmsa.link, "Broadcom"));
  if (c.ssvc?.exploitation === "active" && !c.kev) out.push(link(`https://www.cve.org/CVERecord?id=${c.id}`, "CISA's rating (attacks seen)"));
  return out;
}

function originBox(v) {
  if (!v.cveList.length) return "";
  const list = v.cveList.slice(0, 12);
  const mentioned = v.zw?.extra?.mentioned || [];
  const info = list.map((c) => ({ c, ex: exploitedPer(c), named: namedIn(v, c) }));
  // One page naming every CVE and nobody reporting attacks: the source's own box says it all.
  if (!mentioned.length && info.every((x) => !x.ex.length && x.named.length <= 1)) return "";
  const rows = info.map(({ c, ex, named }) => {
    return `<tr><td><a class="mono" href="https://www.cve.org/CVERecord?id=${esc(c.id)}" target="_blank" rel="noopener" title="The CVE record">${esc(c.id)}</a>
        ${c.published ? `<div class="muted small">published ${esc(day(c.published))}</div>` : ""}</td>
      <td>${named.join(" · ") || `<span class="muted">–</span>`}</td>
      <td>${ex.length ? `<span class="v crit">${ex.join(" · ")}</span>` : `<span class="muted">not reported</span>`}</td></tr>`;
  }).join("");
  return `<div class="box origin"><h4>Where this comes from${v.cveList.length > list.length ? ` <span class="muted small">(first ${list.length} of ${v.cveList.length} CVEs)</span>` : ""}</h4>
    <table class="cves"><thead><tr><th>CVE</th><th>Named in<small>the pages that list it</small></th><th>Exploited, per<small>who says attackers use it</small></th></tr></thead><tbody>${rows}</tbody></table>
    ${mentioned.length ? `<p class="muted small">The Cloudflare briefing also refers to ${mentioned.map(esc).join(", ")}: older CVEs with their own entries, so their exploited flags aren't counted here.</p>` : ""}</div>`;
}

function triageBox(v) {
  const cur = v.triage?.state || "untriaged";
  const disabled = data.user ? "" : "disabled";
  const seg = Object.entries(STATE_LABEL).map(([k, label]) => `<button data-state="${k}" class="${k === cur ? "on" : ""}" ${disabled}>${label}</button>`).join("");
  const last = v.triage ? `Last set by ${esc(v.triage.by)} ${ago(v.triage.at)}` : "No status yet";
  return `<div class="box tri-box"><h4>Our status</h4>
    <div class="seg" id="tri-seg">${seg}</div>
    <textarea id="tri-note" placeholder="${data.user ? "Note: affected hosts, ticket number, workaround…" : "Sign in to set a status"}" ${disabled}>${esc(v.triage?.note || "")}</textarea>
    <div class="actions"><span class="muted small">${last}</span>
      ${data.user ? `<button class="primary" id="tri-save">Save</button>` : `<button class="ghost" id="tri-signin">Sign in</button>`}</div>
    <ul class="hist" id="tri-hist"></ul></div>`;
}

function renderDrawer(id, keepScroll) {
  const v = vulns.find((x) => x.id === id);
  if (!v) return closeDrawer();
  const drawer = $("#drawer");
  const scroll = drawer.scrollTop;
  drawer.innerHTML = `<div class="d-head">
      <button class="ghost d-close" id="d-close" title="Close (Esc)">✕</button>
      <div class="d-group ${GROUPS[v.group].cls}">${GROUPS[v.group].title}</div>
      <h3>${esc(v.title)}</h3>
      <p class="d-why">${v.why}</p>
    </div>
    <div class="d-body">${triageBox(v)}${originBox(v)}${cfBox(v)}${cisaBox(v)}${vcBox(v)}${msBox(v)}${fnBox(v)}${vmBox(v)}${njBox(v)}${pxBox(v)}${mkBox(v)}${crBox(v)}${tnBox(v)}${exploitBox(v)}${ubuBox(v)}${scoresBox(v)}</div>`;
  drawer.hidden = false;
  $("#scrim").hidden = false;
  if (keepScroll) drawer.scrollTop = scroll;
  loadHistory(v.id);
  $("#d-close").onclick = closeDrawer;
  for (const b of drawer.querySelectorAll("#tri-seg button")) b.onclick = () => {
    for (const o of drawer.querySelectorAll("#tri-seg button")) o.classList.toggle("on", o === b);
  };
  const save = $("#tri-save");
  if (save) save.onclick = () => saveTriage(v.id);
  const si = $("#tri-signin");
  if (si) si.onclick = openLogin;
}

async function loadHistory(id) {
  try {
    const r = await fetch(`/api/history/${encodeURIComponent(id)}`);
    if (r.status === 401) return load();
    const rows = await r.json();
    const el = $("#tri-hist");
    if (el && openId === id) el.innerHTML = rows.slice(0, 8).map((r) =>
      `<li>${new Date(r.at * 1000).toLocaleString()}: <b>${esc(r.by)}</b> set ${esc(STATE_LABEL[r.state])}${r.note ? `, “${esc(r.note.slice(0, 120))}”` : ""}</li>`).join("");
  } catch {}
}

function openDrawer(id) {
  openId = id;
  renderDrawer(id);
  $("#drawer").scrollTop = 0;
  history.replaceState(null, "", `#${encodeURIComponent(id)}`);
}
function closeDrawer() {
  openId = null;
  hooksOpen = false;
  invOpen = false;
  accountOpen = false;
  $("#drawer").hidden = true;
  $("#scrim").hidden = true;
  history.replaceState(null, "", location.pathname);
}

async function saveTriage(id) {
  const state = $("#tri-seg button.on")?.dataset.state || "untriaged";
  const note = $("#tri-note").value;
  const r = await post("/api/triage", { id, state, note });
  if (r.status === 401) return load();
  if (!r.ok) return toast("Couldn't save");
  const it = data.items.find((i) => i.id === id);
  it.triage = await r.json();
  toast(`Marked ${STATE_LABEL[state]}`);
  render();
  // The server decides the groups (vulns.py), so fetch them again: without this the
  // item stayed in its old group until the next 2-minute refresh.
  await load();
}

// --- webhooks -------------------------------------------------------------------------

let hooksOpen = false;
let hooksData = null;
let editing = null;      // null = list, {} = new, {...} = editing one
let confirmDelete = null;

const KIND_HELP = {
  rocketchat: "In Rocket.Chat: Administration → Workspace → Integrations → New → Incoming. Choose the channel, turn it on, save, then copy the Webhook URL.",
  slack: "In Slack: create an app with Incoming Webhooks turned on, add it to a channel, then copy the webhook URL.",
  teams: "In Teams: open the channel → ⋯ → Workflows → “Post to a channel when a webhook request is received”, then copy the URL it gives you.",
  discord: "In Discord: Channel settings → Integrations → Webhooks → New Webhook → Copy Webhook URL.",
  json: "Any URL that accepts a JSON POST. If you set a secret, every request carries X-HeadsUp-Signature: sha256=<HMAC-SHA256 of the body>.",
};
const EVENT_HELP = {
  act: "A vulnerability appears in, or moves into, Act now (attackers are using it).",
  soon: "A vulnerability appears in Patch soon (critical, not exploited yet).",
  updated: "Cloudflare changes its advice on something in Act now or Patch soon.",
  status: "Someone marks an item Investigating, Not affected or Patched.",
  source: "Heads Up is down, or a source keeps failing or goes quiet: one message when it breaks and one when it recovers.",
  patch: "Microsoft publishes a month's security updates: one summary with zero-days, criticals and what to patch first.",
  routing: "A route hijack or leak involves one of the networks you watch (set under Cloudflare Radar).",
  fortinet: "Fortinet publishes advisories for your Fortinet products (or says one is exploited): one message per batch with scores and fixed versions.",
  vmware: "Broadcom publishes a new VMware security advisory (VMSA): its worst issues and scores, and which of your products it names.",
  nodejs: "The Node.js project announces security releases (about a week ahead), then again when they're out: severities, fixed versions, and what that means for the Node.js versions you run.",
  proxmox: "Proxmox publishes security advisories for Proxmox VE: one message per batch with the fixed package versions.",
  truenas: "iXsystems publishes a new TrueNAS advisory or impact statement: its TrueNAS rating, fix version and what to do.",
};

async function openHooks() {
  openId = null;
  accountOpen = false;
  hooksOpen = true;
  editing = null;
  history.replaceState(null, "", location.pathname);
  await loadHooks();
}

async function loadHooks() {
  const r = await fetch("/api/webhooks");
  if (!r.ok) { toast("Sign in first"); return closeDrawer(); }
  hooksData = await r.json();
  renderHooks();
}

function deliveryText(h) {
  if (!h.lastAt) return `<span class="muted">Nothing sent yet</span>`;
  return h.lastOk ? `<span class="ok-text">Delivered ${ago(h.lastAt)}</span>` : `<span class="bad-text">Failed ${ago(h.lastAt)}: ${esc(h.lastDetail)}</span>`;
}

function hookCard(h) {
  const kind = hooksData.kinds[h.kind] || h.kind;
  const evs = h.events.map((e) => `<span class="chip">${esc(hooksData.events[e] || e)}</span>`).join("");
  const recent = h.recent.length ? `<details class="recent"><summary>Recent deliveries</summary><ul>${h.recent.map((d) =>
    `<li><span class="${d.ok ? "ok-text" : "bad-text"}">${d.ok ? "✓" : "✕"}</span> ${new Date(d.at * 1000).toLocaleString()} · ${esc(hooksData.events[d.event] || d.event)} · ${esc(d.title)}${d.ok ? "" : ` · ${esc(d.detail)}`}</li>`).join("")}</ul></details>` : "";
  return `<div class="box hook ${h.enabled ? "" : "off"}">
    <div class="hook-head"><div><b>${esc(h.name)}</b> <span class="muted small">· ${esc(kind)}${h.enabled ? "" : " · paused"}</span>
      <div class="mono small muted">${esc(h.url)}</div></div>
      <div class="hook-actions">
        <button class="ghost" data-hook-test="${h.id}">Send test</button>
        <button class="ghost" data-hook-edit="${h.id}">Edit</button>
        <button class="ghost danger" data-hook-del="${h.id}">${confirmDelete === h.id ? "Click again to delete" : "Delete"}</button>
      </div></div>
    <div class="chips">${evs}${h.oursOnly ? `<span class="chip">only <span class="ours">WE RUN</span></span>` : ""}</div>
    <div class="small">${deliveryText(h)}</div>${recent}</div>`;
}

function hookForm(h) {
  const isNew = !h.id;
  const kind = h.kind || "rocketchat";
  const events = h.events || hooksData.defaultEvents;
  return `<form class="box hook-form" id="hook-form">
    <h4>${isNew ? "Add a webhook" : `Edit “${esc(h.name)}”`}</h4>
    <label>Name<input name="name" maxlength="60" value="${esc(h.name || "")}" placeholder="e.g. #security channel"></label>
    <label>Type<select name="kind">${Object.entries(hooksData.kinds).map(([k, l]) => `<option value="${k}" ${k === kind ? "selected" : ""}>${esc(l)}</option>`).join("")}</select></label>
    <p class="help small" id="kind-help">${esc(KIND_HELP[kind])}</p>
    <label>Webhook URL<input name="url" autocomplete="off" spellcheck="false" placeholder="${isNew ? "https://…" : "Leave empty to keep the current URL"}"></label>
    <label class="secret-row" ${kind === "json" ? "" : "hidden"}>Signing secret (optional)<input name="secret" autocomplete="off" placeholder="${h.hasSecret ? "Leave empty to keep the current secret" : ""}"></label>
    <fieldset><legend>Tell us when…</legend>${Object.entries(hooksData.events).map(([k, l]) =>
      `<label class="ev"><input type="checkbox" name="ev" value="${k}" ${events.includes(k) ? "checked" : ""}><span><b>${esc(l)}</b><br><span class="muted small">${esc(EVENT_HELP[k])}</span></span></label>`).join("")}</fieldset>
    <label class="ev"><input type="checkbox" name="oursOnly" ${h.oursOnly ? "checked" : ""}><span><b>Only products on What we run</b><br><span class="muted small">Act now, Patch soon, guidance and status alerts only for products on the What we run list. The vendor announcements above are sent as ticked.</span></span></label>
    <label class="ev"><input type="checkbox" name="enabled" ${h.enabled === false ? "" : "checked"}><span>Turned on</span></label>
    <p class="err" id="hook-err"></p>
    <div class="actions"><button type="button" class="ghost" id="hook-cancel">Cancel</button><button class="primary">${isNew ? "Add webhook" : "Save"}</button></div>
  </form>`;
}

function renderHooks() {
  const drawer = $("#drawer");
  const list = hooksData.webhooks;
  drawer.innerHTML = `<div class="d-head">
      <button class="ghost d-close" id="d-close" title="Close (Esc)">✕</button>
      <div class="d-group">Settings</div>
      <h3>Webhooks</h3>
      <p class="d-why">Post alerts to Rocket.Chat, Slack, Teams, Discord or any URL when something changes. Each webhook picks what it wants to hear about. Several changes at once arrive as one summary message.</p>
    </div>
    <div class="d-body">
      ${hooksData.available ? "" : `<div class="box"><b>Webhooks are switched off on this server</b> (no settings key). Re-run the installer.</div>`}
      ${editing ? hookForm(editing) : ""}
      ${list.map(hookCard).join("") || (editing ? "" : `<div class="box empty">No webhooks yet.</div>`)}
      ${editing || !hooksData.available ? "" : `<button class="primary add-hook" id="hook-add">Add webhook</button>`}
    </div>`;
  drawer.hidden = false;
  $("#scrim").hidden = false;
  $("#d-close").onclick = closeDrawer;
  const add = $("#hook-add");
  if (add) add.onclick = () => { editing = {}; renderHooks(); };
  const form = $("#hook-form");
  if (form) {
    form.kind.onchange = () => {
      $("#kind-help").textContent = KIND_HELP[form.kind.value];
      $(".secret-row").hidden = form.kind.value !== "json";
    };
    $("#hook-cancel").onclick = () => { editing = null; renderHooks(); };
    form.onsubmit = async (e) => {
      e.preventDefault();
      const body = {
        id: editing.id, name: form.name.value, kind: form.kind.value, url: form.url.value,
        secret: form.secret.value, enabled: form.enabled.checked, oursOnly: form.oursOnly.checked,
        events: [...form.querySelectorAll("input[name=ev]:checked")].map((x) => x.value),
      };
      const r = await post("/api/webhooks/save", body);
      const j = await r.json().catch(() => ({}));
      if (!r.ok) { $("#hook-err").textContent = j.error || "Couldn't save"; return; }
      editing = null;
      await loadHooks();
      toast("Saved. Use “Send test” to check it");
    };
    form.name.focus();
  }
}

document.addEventListener("click", async (e) => {
  if (!hooksOpen) return;
  const t = e.target.closest("[data-hook-test],[data-hook-edit],[data-hook-del]");
  if (!t) return;
  if (t.dataset.hookEdit) { editing = { ...hooksData.webhooks.find((h) => h.id === t.dataset.hookEdit) }; return renderHooks(); }
  if (t.dataset.hookDel) {
    if (confirmDelete !== t.dataset.hookDel) { confirmDelete = t.dataset.hookDel; return renderHooks(); }
    confirmDelete = null;
    await post("/api/webhooks/delete", { id: t.dataset.hookDel });
    toast("Webhook deleted");
    return loadHooks();
  }
  if (t.dataset.hookTest) {
    t.disabled = true;
    t.textContent = "Sending…";
    const r = await post("/api/webhooks/test", { id: t.dataset.hookTest });
    const j = await r.json().catch(() => ({}));
    toast(j.ok ? "Test delivered. Check the channel" : `Test failed: ${j.detail || j.error || r.status}`);
    return loadHooks();
  }
});

// --- what we run -------------------------------------------------------------------------

let invOpen = false;
let invData = null;
let invForm = null;         // null, {} (new) or an entry being edited
let invConfirmDel = null;
let previewTimer = null;

async function openInventory() {
  openId = null;
  hooksOpen = false;
  accountOpen = false;
  invOpen = true;
  invForm = null;
  history.replaceState(null, "", location.pathname);
  await loadInventory();
}

async function loadInventory() {
  const r = await fetch("/api/inventory");
  if (!r.ok) { toast("Sign in first"); return closeDrawer(); }
  invData = await r.json();
  renderInventory();
}

// findings from invcheck.py: errors and warnings stand out, notes are quiet
function invFindings(list) {
  if (!list || !list.length) return "";
  // \uFE0E: draw the symbols as text, not as colour emoji
  const icon = { error: "✕", warning: "⚠\uFE0E", note: "•" };
  return `<ul class="plain inv-checks">${list.map((f) =>
    `<li class="inv-check ${f.level}"><span aria-hidden="true">${icon[f.level] || ""}</span> ${esc(f.text)}</li>`).join("")}</ul>`;
}

// where an entry's alerts come from (coverage.py)
function invCoverage(c) {
  if (!c) return "";
  const rec = c.records.map((x) => `${esc(x.product)} (${x.count})`).join(", ");
  if (!c.known) return `<div class="inv-cover unknown"><b>Name not confirmed.</b> Every new CVE record is checked for it, but nothing Heads Up has read so far uses this name. Either it had no recent vulnerabilities or it's called something else: look up an old CVE of the product and use the name written there.</div>`;
  const makers = (c.makers || []).map((x) => `<b>${link(x.url, `${x.name} advisories`)}</b> (${!x.read ? "not read yet" : x.count ? `${x.count} so far` : "none published so far"})`);
  const from = [...c.own.map((x) => `<b>${esc(x)}</b>`), ...makers, c.leftOut ? "" : rec ? `CVE records, last 30 days: ${rec}` : "CVE records (none in the last 30 days)", "CISA and VulnCheck when exploited"].filter(Boolean);
  return `<div class="inv-cover">Covered by ${from.join(" · ")}</div>`;
}

function invLinks(c, name) {
  const all = [...((c || {}).links || []), { label: "CVE search", url: `https://www.cve.org/CVERecord/SearchResults?query=${encodeURIComponent(name)}` }];
  return `<div class="inv-cover">Look it up: ${all.map((x) => link(x.url, x.label)).join(" · ")}</div>`;
}

// entries with a warning or error first, so they're seen; the rest stay alphabetical
function invSorted(list) {
  const bad = (e) => ((invData.checks || {})[e.id] || []).some((f) => f.level !== "note");
  return [...list.filter(bad), ...list.filter((e) => !bad(e))];
}

function invRow(e) {
  const n = invData.counts[e.name] || 0;
  const found = (invData.checks || {})[e.id] || [];
  const bad = found.some((f) => f.level !== "note");
  return `<div class="box inv-row${bad ? " has-problem" : ""}">
    <div><b>${esc(e.name)}</b>${e.version ? ` <span class="muted small">· ${esc(e.version)}</span>` : ""}
      <div class="chips">${e.terms.map((t) => `<span class="chip">${esc(t)}</span>`).join("")}</div>
      ${e.note ? `<div class="small">${esc(e.note)}</div>` : ""}
      ${invCoverage((invData.coverage || {})[e.id])}
      ${invLinks((invData.coverage || {})[e.id], e.name)}
      ${invFindings(found.filter((f) => (invData.coverage || {})[e.id]?.known !== false || !f.text.startsWith("Nothing in the feeds has named")))}
      <div class="meta">${n ? `<b>${n}</b> open item${n === 1 ? "" : "s"} right now` : "Nothing open right now"} · added by ${esc(e.by)}</div></div>
    ${invData.canEdit ? `<div class="hook-actions"><button class="ghost" data-inv-edit="${e.id}">Edit</button>
      <button class="ghost danger" data-inv-del="${e.id}">${invConfirmDel === e.id ? "Click again to remove" : "Remove"}</button></div>` : ""}
  </div>`;
}

function invFormBox(e) {
  const isNew = !e.id;
  return `<form class="box hook-form" id="inv-form" autocomplete="off">
    <h4>${isNew ? "Add a product" : `Edit “${esc(e.name)}”`}</h4>
    <label>Product<input name="name" maxlength="60" list="inv-suggest" value="${esc(e.name || "")}" placeholder="e.g. FortiGate, Windows Server, Exchange Server, VMware ESXi"></label>
    <datalist id="inv-suggest">${invData.suggestions.map((s) => `<option value="${esc(s)}">`).join("")}</datalist>
    <label>Words that identify it in the feeds<input name="terms" maxlength="400" value="${esc((e.terms || []).join(", "))}" placeholder="Comma-separated. Empty = the product name"></label>
    <p class="help small">Whole words, any case, matched against product names only (not descriptions). FortiGate shows up as <b>FortiOS</b> in Fortinet's and CISA's lists, so use “FortiGate, FortiOS”.</p>
    <div class="inv-preview" id="inv-preview"></div>
    <div id="inv-form-cover" aria-live="polite"></div>
    <label>Versions we run (optional)<input name="version" maxlength="120" value="${esc(e.version || "")}" placeholder="e.g. 7.4.8 · 7.4.x for a mix · 2026-11 for Microsoft · 8.0 U3m for vCenter"></label>
    <div id="inv-form-checks" aria-live="polite"></div>
    <div class="help small">When every version you run already has the fix, the item moves to Done by itself. What to enter:
      <ul class="plain help-list">
        <li><b>Microsoft</b>: the month you're patched through, e.g. <code>2026-12</code> once December's Patch Tuesday update is installed everywhere. Update it every month.</li>
        <li><b>Fortinet, TrueNAS</b>: the version, e.g. <code>7.4.8</code>; <code>7.4.x</code> when you have a mix (then it tells you what to check, but won't close items by itself).</li>
        <li><b>VMware</b>: vCenter <code>8.0 U3m</code> or <code>8.0.3.01200</code>; ESXi <code>8.0 U3k build 25595708</code>.</li>
        <li><b>Node.js</b>: <code>24.22.2</code>, or <code>24.x</code> for a whole line.</li>
        <li><b>Ubuntu</b>: the release, e.g. <code>24.04</code>; notices that don't cover it no longer count as WE RUN.</li>
        <li><b>SmarterMail</b>: the build, e.g. <code>Build 9847</code>.</li>
        <li><b>n8n, Traefik, SFTPGo, Nextcloud, PHP and anything with a GitHub repository</b>: the full version, e.g. <code>2.50.6</code>.</li>
        <li><b>Anything else</b>: compared with the CVE records when they name exactly this product and give plain version numbers (e.g. <code>2.50.6</code>); otherwise it's a note.</li>
      </ul></div>
    <label>GitHub repository (optional)<input name="repo" maxlength="150" value="${esc(e.repo || "")}" placeholder="owner/name, for open-source products"></label>
    <p class="help small">Reads the project's own security advisories, also the ones that never get a CVE. n8n, Traefik, SFTPGo, Nextcloud, Docker, PHP, Owncast and Restreamer are built in: leave it empty for those.</p>
    <label>Note (optional)<input name="note" maxlength="200" value="${esc(e.note || "")}" placeholder="e.g. 2 firewalls at HQ, owner: network team"></label>
    <p class="err" id="inv-err"></p>
    <div class="actions"><button type="button" class="ghost" id="inv-cancel">Cancel</button><button class="primary">${isNew ? "Add" : "Save"}</button></div>
  </form>`;
}

function invTerms(form) {
  return form.terms.value.trim() || form.name.value.trim();
}

function schedulePreview(form) {
  clearTimeout(previewTimer);
  previewTimer = setTimeout(async () => {
    const terms = invTerms(form);
    const box = $("#inv-preview");
    if (!box) return;
    if (!terms && !form.version.value.trim()) { box.innerHTML = ""; const c = $("#inv-form-checks"); if (c) c.innerHTML = ""; return; }
    // the version counts too: items it already has the fix for are Done, not open
    const r = await post("/api/inventory/preview", { id: invForm?.id, terms, name: form.name.value, version: form.version.value, repo: form.repo.value });
    const j = await r.json().catch(() => ({ count: 0, fixed: 0, examples: [] }));
    if (!$("#inv-preview")) return;
    const checks = $("#inv-form-checks");
    if (checks) checks.innerHTML = invFindings(j.checks);
    const cover = $("#inv-form-cover");
    if (cover) cover.innerHTML = invCoverage(j.coverage);
    const fixed = j.fixed ? ` <span class="muted">${j.fixed} more ${j.fixed === 1 ? "is" : "are"} already fixed in the version you run (Done).</span>` : "";
    box.innerHTML = j.count
      ? `Matches <b>${j.count}</b> open item${j.count === 1 ? "" : "s"} right now:${fixed}<ul>${j.examples.map((x) => `<li><span class="muted">${esc(GROUPS[x.group]?.title || x.group)}:</span> ${esc(x.title)}</li>`).join("")}</ul>`
      : `<span class="muted">${j.fixed ? `Nothing open: ${j.fixed} matching item${j.fixed === 1 ? " is" : "s are"} already fixed in the version you run (Done).` : "Matches nothing open right now."} That's fine: it's checked again every time something new comes in.</span>`;
  }, 350);
}

function renderInventory() {
  const drawer = $("#drawer");
  const list = invData.entries;
  drawer.innerHTML = `<div class="d-head">
      <button class="ghost d-close" id="d-close" title="Close (Esc)">✕</button>
      <div class="d-group">Settings</div>
      <h3>What we run</h3>
      <p class="d-why">The products your organisation uses. Anything on the list is marked <span class="ours">WE RUN</span> and sorted first: if attackers are using it, it goes to Act now whatever its age; if it's serious (severity 7+), to Patch soon. Add the versions you run (or, for Microsoft, the month you're patched through) and Fortinet, TrueNAS, Microsoft, VMware and Node.js items that are already fixed for you move to Done (marked <span class="ours">FIXED IN YOURS</span>).${invData.canEdit ? "" : " Ask an admin to change the list."}</p>
    </div>
    <div class="d-body">
      ${invForm ? invFormBox(invForm) : ""}
      ${invSorted(list).map(invRow).join("") || (invForm ? "" : `<div class="box empty">Nothing on the list yet.</div>`)}
      ${invForm || !invData.canEdit ? "" : `<button class="primary add-hook" id="inv-add">Add a product</button>`}
    </div>`;
  drawer.hidden = false;
  $("#scrim").hidden = false;
  $("#d-close").onclick = closeDrawer;
  const add = $("#inv-add");
  if (add) add.onclick = () => { invForm = {}; renderInventory(); };
  const form = $("#inv-form");
  if (form) {
    form.name.oninput = form.terms.oninput = form.version.oninput = () => schedulePreview(form);
    $("#inv-cancel").onclick = () => { invForm = null; renderInventory(); };
    form.onsubmit = async (ev) => {
      ev.preventDefault();
      const r = await post("/api/inventory/save", { id: invForm.id, name: form.name.value, terms: invTerms(form),
        version: form.version.value, note: form.note.value, repo: form.repo.value });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) {
        // version errors are already listed under the version box
        $("#inv-err").textContent = j.errors ? "Can't save yet: fix the version (see the red line under it)." : (j.error || "Couldn't save");
        if (j.errors) form.version.focus();
        return;
      }
      invForm = null;
      await Promise.all([loadInventory(), load()]);
      toast("Saved");
    };
    schedulePreview(form);
    form.name.focus();
  }
}

document.addEventListener("click", async (e) => {
  if (!invOpen) return;
  const t = e.target.closest("[data-inv-edit],[data-inv-del]");
  if (!t) return;
  if (t.dataset.invEdit) { invForm = { ...invData.entries.find((x) => x.id === t.dataset.invEdit) }; return renderInventory(); }
  if (invConfirmDel !== t.dataset.invDel) { invConfirmDel = t.dataset.invDel; return renderInventory(); }
  invConfirmDel = null;
  await post("/api/inventory/delete", { id: t.dataset.invDel });
  toast("Removed");
  await Promise.all([loadInventory(), load()]);
});

// --- account & users -------------------------------------------------------------------

let accountOpen = false;
let usersData = null;
let userForm = null;          // null, {} (new) or a user being edited
let revealed = null;          // {username, password} shown once after create/reset
let confirmUserDel = null;
const ROLE_LABEL = { admin: "Admin", member: "Member" };
const ROLE_HELP = { admin: "Can do everything, including managing users and webhooks.", member: "Can set statuses and refresh sources." };

async function openAccount() {
  openId = null;
  hooksOpen = false;
  accountOpen = true;
  userForm = null;
  revealed = null;
  history.replaceState(null, "", location.pathname);
  await loadUsers();
}

let settingsData = null;

async function loadUsers() {
  usersData = null;
  settingsData = null;
  if (data.user?.role === "admin") {
    const [r, s] = await Promise.all([fetch("/api/users"), fetch("/api/settings")]);
    if (r.ok) usersData = await r.json();
    if (s.ok) settingsData = await s.json();
  }
  renderAccount();
}

function radarBox() {
  const r = settingsData?.radar;
  if (!r) return "";
  const status = r.configured
    ? (r.error && !r.okAt ? `<span class="bad-text">Turned on, but the last update failed: ${esc(r.error)}</span>` : `<span class="ok-text">On</span>${r.okAt ? ` · updated ${ago(r.okAt)}` : " · first update running"}`)
    : `<span class="muted">Off</span>`;
  return `<form class="box hook-form" id="radar-form">
    <h4><span class="badge cf">Cloudflare Radar</span> attack maps · ${status}</h4>
    <p class="small muted">Adds a world map of where attacks come from and who they target, attack volume, routes and industries to the Charts tab. It needs a free Cloudflare API token that can only read Radar:</p>
    <ol class="small steps">
      <li>Sign in (or sign up free) at <b>dash.cloudflare.com</b>.</li>
      <li>Profile icon → <b>My Profile</b> → <b>API Tokens</b> → <b>Create Token</b> → <b>Custom token: Get started</b>.</li>
      <li>Name it “Heads Up”. Under <b>Permissions</b> choose <b>Account</b> · <b>Radar</b> · <b>Read</b>. Nothing else.</li>
      <li><b>Continue to summary</b> → <b>Create Token</b>, then copy it and paste it here.</li>
    </ol>
    <label>API token<input name="token" autocomplete="off" spellcheck="false" placeholder="${r.configured ? "Leave empty to keep the current token" : "Paste the token"}"></label>
    <p class="err" id="radar-err"></p>
    <div class="actions">${r.configured ? `<button type="button" class="ghost danger" id="radar-remove">Turn off</button>` : ""}<button class="primary">${r.configured ? "Replace token" : "Turn on"}</button></div>
  </form>
  ${r.configured ? `<form class="box hook-form" id="watch-form">
    <h4>Networks to watch</h4>
    <p class="small muted">AS numbers of your company's or ISP's networks (up to 5). The Charts tab then shows any route hijack or leak involving them, and webhooks can alert you. Find yours by searching your public IP at bgp.he.net.</p>
    <label>AS numbers<input name="asns" value="${esc((settingsData.watchAsns || []).map((a) => `AS${a}`).join(", "))}" placeholder="e.g. AS13335, AS7018"></label>
    <p class="err" id="watch-err"></p>
    <div class="actions"><button class="primary">Save</button></div></form>` : ""}`;
}

function vulncheckBox() {
  const r = settingsData?.vulncheck;
  if (!r) return "";
  const status = r.configured
    ? (r.error && !r.okAt ? `<span class="bad-text">Turned on, but the last update failed: ${esc(r.error)}</span>` : `<span class="ok-text">On</span>${r.okAt ? ` · ${fmtNum(r.count)} exploited CVEs · updated ${ago(r.okAt)}` : " · first download running"}`)
    : `<span class="muted">Off</span>`;
  return `<form class="box hook-form" id="vc-form">
    <h4><span class="badge vc">VulnCheck KEV</span> exploited list · ${status}</h4>
    <p class="small muted">Adds vulnerabilities VulnCheck has seen exploited that aren't on CISA's list yet, and shows when VulnCheck knew first. It needs a free VulnCheck Community token:</p>
    <ol class="small steps">
      <li>Sign up free at <b>console.vulncheck.com</b> (Community plan).</li>
      <li>Open your avatar → <b>Settings</b> → <b>API Tokens</b> → <b>Create token</b>, name it “Heads Up”.</li>
      <li>Copy the token and paste it here.</li>
    </ol>
    <label>API token<input name="token" autocomplete="off" spellcheck="false" placeholder="${r.configured ? "Leave empty to keep the current token" : "Paste the token"}"></label>
    <p class="err" id="vc-err"></p>
    <div class="actions">${r.configured ? `<button type="button" class="ghost danger" id="vc-remove">Turn off</button>` : ""}<button class="primary">${r.configured ? "Replace token" : "Turn on"}</button></div>
  </form>`;
}
const fmtNum = (n) => (n == null ? "" : Number(n).toLocaleString());

function wireVulncheckBox() {
  const f = $("#vc-form");
  if (!f) return;
  f.onsubmit = async (e) => {
    e.preventDefault();
    if (!f.token.value.trim()) { $("#vc-err").textContent = "Paste the token first"; return; }
    $("#vc-err").textContent = "Checking the token with VulnCheck…";
    const r = await post("/api/settings/vulncheck", { token: f.token.value.trim() });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { $("#vc-err").textContent = j.error || "Couldn't save it"; return; }
    toast("VulnCheck KEV is on. The first download takes a minute");
    await loadUsers();
  };
  const rm = $("#vc-remove");
  if (rm) rm.onclick = async () => { await post("/api/settings/vulncheck", { remove: true }); toast("VulnCheck KEV turned off"); await loadUsers(); };
}

function wireRadarBox() {
  const f = $("#radar-form");
  if (!f) return;
  f.onsubmit = async (e) => {
    e.preventDefault();
    if (!f.token.value.trim()) { $("#radar-err").textContent = "Paste the token first"; return; }
    $("#radar-err").textContent = "Checking the token with Cloudflare…";
    const r = await post("/api/settings/radar", { token: f.token.value.trim() });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { $("#radar-err").textContent = j.error || "Couldn't save it"; return; }
    toast("Cloudflare Radar is on. The maps fill in within a minute");
    await loadUsers();
  };
  const wf = $("#watch-form");
  if (wf) wf.onsubmit = async (e) => {
    e.preventDefault();
    const r = await post("/api/settings/watch", { asns: wf.asns.value });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { $("#watch-err").textContent = j.error || "Couldn't save"; return; }
    toast(j.asns.length ? `Watching ${j.asns.map((a) => `AS${a}`).join(", ")}. Checking now` : "Not watching any networks");
    await loadUsers();
  };
  const rm = $("#radar-remove");
  if (rm) rm.onclick = async () => { await post("/api/settings/radar", { remove: true }); toast("Cloudflare Radar turned off"); await loadUsers(); };
}

function revealBox() {
  if (!revealed) return "";
  return `<div class="box reveal"><h4>Password for ${esc(revealed.username)}</h4>
    <p class="small muted">Give this to them. It won't be shown again; they can change it after signing in.</p>
    <div class="pw-row"><code id="pw-text">${esc(revealed.password)}</code><button class="ghost" id="pw-copy">Copy</button></div>
    <div class="actions"><button class="ghost" id="pw-done">Done</button></div></div>`;
}

function userRow(u) {
  const me = u.username === data.user.username;
  return `<tr class="${u.disabled ? "off" : ""}">
    <td><b>${esc(u.name)}</b>${me ? ` <span class="chip">you</span>` : ""}<div class="mono small muted">${esc(u.username)}</div></td>
    <td>${ROLE_LABEL[u.role]}${u.disabled ? `<div class="small bad-text">Turned off</div>` : ""}</td>
    <td class="small muted">${u.lastLogin ? ago(u.lastLogin) : "Never"}</td>
    <td class="u-actions">
      <button class="ghost" data-u-edit="${esc(u.username)}">Edit</button>
      <button class="ghost" data-u-reset="${esc(u.username)}">New password</button>
      ${me ? "" : `<button class="ghost danger" data-u-del="${esc(u.username)}">${confirmUserDel === u.username ? "Click again" : "Delete"}</button>`}
    </td></tr>`;
}

function userFormBox(u) {
  const isNew = !u.username;
  const role = u.role || "member";
  const me = u.username === data.user.username;
  return `<form class="box hook-form" id="user-form">
    <h4>${isNew ? "Add a user" : `Edit ${esc(u.name)}`}</h4>
    ${isNew ? `<label>Username<input name="username" maxlength="32" autocapitalize="none" spellcheck="false" placeholder="e.g. jsmith" required></label>` : ""}
    <label>Name<input name="name" maxlength="40" value="${esc(u.name || "")}" placeholder="Shown next to statuses they set"></label>
    <fieldset><legend>Role</legend>${Object.entries(ROLE_LABEL).map(([k, l]) =>
      `<label class="ev"><input type="radio" name="role" value="${k}" ${k === role ? "checked" : ""} ${me ? "disabled" : ""}><span><b>${l}</b><br><span class="muted small">${ROLE_HELP[k]}</span></span></label>`).join("")}</fieldset>
    ${isNew ? `<label>Password<input name="password" type="text" autocomplete="off" placeholder="Leave empty to create one (recommended)"></label>` : ""}
    ${!isNew && !me ? `<label class="ev"><input type="checkbox" name="disabled" ${u.disabled ? "checked" : ""}><span>Turn off this account (they can't sign in)</span></label>` : ""}
    <p class="err" id="user-err"></p>
    <div class="actions"><button type="button" class="ghost" id="user-cancel">Cancel</button><button class="primary">${isNew ? "Add user" : "Save"}</button></div>
  </form>`;
}

function renderAccount() {
  const drawer = $("#drawer");
  const u = data.user;
  const users = usersData ? `
    <div class="box"><h4>Users <span class="muted small">${usersData.users.length}</span>
      ${userForm ? "" : `<button class="primary small-btn" id="user-add">Add user</button>`}</h4>
      <table class="users"><thead><tr><th>Name</th><th>Role</th><th>Last sign-in</th><th></th></tr></thead>
      <tbody>${usersData.users.map(userRow).join("")}</tbody></table></div>` : "";
  drawer.innerHTML = `<div class="d-head">
      <button class="ghost d-close" id="d-close" title="Close (Esc)">✕</button>
      <div class="d-group">Account</div>
      <h3>${esc(u.name)}</h3>
      <p class="d-why">Signed in as <span class="mono">${esc(u.username)}</span> · ${ROLE_LABEL[u.role]}</p>
    </div>
    <div class="d-body">
      ${revealBox()}
      ${userForm ? userFormBox(userForm) : ""}
      ${users}
      ${u.role === "admin" ? radarBox() + vulncheckBox() : ""}
      <form class="box hook-form" id="pw-form">
        <h4>Change your password</h4>
        <label>Current password<input name="current" type="password" autocomplete="current-password" required></label>
        <label>New password<input name="new" type="password" autocomplete="new-password" minlength="${usersData?.minPassword || 10}" required></label>
        <label>New password again<input name="again" type="password" autocomplete="new-password" required></label>
        <p class="err" id="pw-err"></p>
        <div class="actions"><button class="primary">Change password</button></div>
      </form>
      <button class="ghost signout" id="signout">Sign out</button>
    </div>`;
  drawer.hidden = false;
  $("#scrim").hidden = false;
  $("#d-close").onclick = closeDrawer;
  $("#signout").onclick = async () => { await post("/api/logout", {}); closeDrawer(); await load(); toast("Signed out"); };
  wireRadarBox();
  wireVulncheckBox();
  const add = $("#user-add");
  if (add) add.onclick = () => { userForm = {}; revealed = null; renderAccount(); $("#user-form").username.focus(); };
  const copy = $("#pw-copy");
  if (copy) copy.onclick = async () => {
    try { await navigator.clipboard.writeText(revealed.password); toast("Copied"); }
    catch { getSelection().selectAllChildren($("#pw-text")); toast("Selected. Press Ctrl+C"); }
  };
  const done = $("#pw-done");
  if (done) done.onclick = () => { revealed = null; renderAccount(); };
  $("#pw-form").onsubmit = async (e) => {
    e.preventDefault();
    const f = e.target;
    if (f.new.value !== f.again.value) { $("#pw-err").textContent = "The new passwords don't match"; return; }
    const r = await post("/api/me/password", { current: f.current.value, new: f.new.value });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { $("#pw-err").textContent = j.error || "Couldn't change it"; return; }
    f.reset();
    $("#pw-err").textContent = "";
    toast("Password changed");
  };
  const uf = $("#user-form");
  if (uf) {
    $("#user-cancel").onclick = () => { userForm = null; renderAccount(); };
    uf.onsubmit = async (e) => {
      e.preventDefault();
      const isNew = !userForm.username;
      const body = { name: uf.name.value, role: uf.querySelector("input[name=role]:checked")?.value || userForm.role };
      let r;
      if (isNew) r = await post("/api/users/create", { ...body, username: uf.username.value, password: uf.password.value });
      else r = await post("/api/users/update", { ...body, username: userForm.username, disabled: uf.disabled?.checked ?? false });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) { $("#user-err").textContent = j.error || "Couldn't save"; return; }
      if (isNew) revealed = { username: j.username, password: j.password };
      userForm = null;
      toast(isNew ? "User added" : "Saved");
      if (!isNew && body.name && userForm === null) await load();
      await loadUsers();
    };
  }
}

document.addEventListener("click", async (e) => {
  if (!accountOpen) return;
  const t = e.target.closest("[data-u-edit],[data-u-reset],[data-u-del]");
  if (!t) return;
  if (t.dataset.uEdit) { userForm = { ...usersData.users.find((u) => u.username === t.dataset.uEdit) }; revealed = null; return renderAccount(); }
  if (t.dataset.uReset) {
    const r = await post("/api/users/reset", { username: t.dataset.uReset });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) return toast(j.error || "Couldn't reset it");
    revealed = { username: t.dataset.uReset, password: j.password };
    if (t.dataset.uReset === data.user.username) { toast("You'll need to sign in again with the new password"); }
    return loadUsers();
  }
  if (t.dataset.uDel) {
    if (confirmUserDel !== t.dataset.uDel) { confirmUserDel = t.dataset.uDel; return renderAccount(); }
    confirmUserDel = null;
    const r = await post("/api/users/delete", { username: t.dataset.uDel });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) return toast(j.error || "Couldn't delete");
    toast("User deleted");
    return loadUsers();
  }
});

// --- network ------------------------------------------------------------------------

function post(url, body) {
  return fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}

// Nothing shows until someone signs in. A 401 from any request (never signed in,
// session ran out, signed out) lands here; the link's #item survives for after.
function lock() {
  data = null;
  openId = hooksOpen = accountOpen = invOpen = false;
  $("#drawer").hidden = true;
  $("#drawer").innerHTML = "";
  $("#scrim").hidden = true;
  for (const id of ["#groups", "#charts", "#summary", "#sources", "#cve-checks", "#filter-bar"]) $(id).innerHTML = "";
  document.body.classList.add("locked");
  if (!$("#login").open) openLogin();
}

async function load() {
  try {
    const r = await fetch("/api/state");
    if (r.status === 401) return lock();
    if (!r.ok) throw new Error(r.status);
    data = await r.json();
    document.body.classList.remove("locked");
    render();
    if (typeof tab !== "undefined" && tab === "charts") loadCharts();
    if (!openId && location.hash.length > 1) {
      const id = decodeURIComponent(location.hash.slice(1));
      if (vulns.some((v) => v.id === id)) openDrawer(id);
    }
  } catch (e) {
    toast("Can't reach the server");
  }
}

let toastTimer;
function toast(msg) {
  let el = $(".toast");
  if (!el) { el = document.createElement("div"); el.className = "toast"; document.body.append(el); }
  el.textContent = msg;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (el.hidden = true), 2600);
}

// --- login --------------------------------------------------------------------------

function openLogin() {
  $("#login-err").textContent = "";
  try { $("#login-form").username.value = localStorage.getItem("hu.username") || ""; } catch {}
  $("#login").showModal();
  (($("#login-form").username.value && $("#login-form").password) || $("#login-form").username).focus();
}

// The sign-in screen is the whole page until it succeeds: Escape doesn't close it.
// Chromium lets a page refuse the first Escape only after a click or key press,
// so if it closes anyway while signed out, it opens again.
$("#login").addEventListener("cancel", (e) => e.preventDefault());
$("#login").addEventListener("close", () => { if (document.body.classList.contains("locked")) openLogin(); });
$("#login-form").addEventListener("submit", async (e) => {
  // Enter in either field and the Sign in button both land here.
  e.preventDefault();
  const f = e.target;
  const r = await post("/api/login", { username: f.username.value, password: f.password.value });
  if (!r.ok) {
    const j = await r.json().catch(() => ({}));
    $("#login-err").textContent = j.error || (r.status === 429 ? "Too many attempts; wait 10 minutes" : "Sign-in failed");
    return;
  }
  try { localStorage.setItem("hu.username", f.username.value.trim().toLowerCase()); } catch {}
  f.password.value = "";
  document.body.classList.remove("locked");
  $("#login").close();
  await load();
  toast("Signed in");
});

$("#account").onclick = () => (data?.user ? openAccount() : openLogin());

$("#hooks-btn").onclick = openHooks;
$("#inv-btn").onclick = openInventory;

$("#refresh").onclick = async () => {
  $("#refresh").classList.add("spin");
  const r = await post("/api/refresh", {});
  toast(r.ok ? "Checking all sources. This can take a few minutes" : "Couldn't start a refresh");
  setTimeout(() => $("#refresh").classList.remove("spin"), 4000);
  setTimeout(load, 15000);
};

// --- events -------------------------------------------------------------------------

document.addEventListener("click", (e) => {
  const more = e.target.closest("[data-more]");
  if (more) { shown[more.dataset.more] += 25; return render(); }
  if (e.target.closest("[data-toggle-done]")) { showDone = !showDone; return render(); }
  if (e.target.closest("[data-ours-only]")) {
    oursOnly = !oursOnly;
    try { localStorage.setItem("hu.oursOnly", oursOnly ? "1" : "0"); } catch {}
    return render();
  }
  const sf = e.target.closest("[data-src-filter]");
  if (sf && !e.target.closest("a")) {
    srcFilter = srcFilter === sf.dataset.srcFilter ? null : sf.dataset.srcFilter;
    return render();
  }
  const ok = e.target.closest("[data-check-ok]");
  if (ok) {
    ok.disabled = true;
    post("/api/cve-check/ok", { key: ok.dataset.checkOk }).then((r) => { if (!r.ok) toast("Couldn't save that"); load(); });
    return;
  }
  const jump = e.target.closest("[data-jump]");
  if (jump) {
    if (jump.dataset.jump === "done" && !showDone) { showDone = true; render(); }
    return $(`#group-${jump.dataset.jump}`).scrollIntoView({ behavior: "smooth", block: "start" });
  }
  const open = e.target.closest("[data-id]");
  if (open && !e.target.closest("a")) return openDrawer(open.dataset.id);
});
$("#scrim").onclick = closeDrawer;
$("#q").addEventListener("input", (e) => { query = e.target.value.trim().toLowerCase(); searchStored(); render(); });
document.addEventListener("keydown", (e) => {
  const card = e.target.closest?.(".src-chip[data-src-filter]");
  if (card && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); card.click(); return; }
  if (e.key === "Escape" && (openId || hooksOpen || accountOpen || invOpen) && !$("#login").open) closeDrawer();
  if (e.key === "/" && !["INPUT", "TEXTAREA"].includes(document.activeElement?.tagName)) { e.preventDefault(); $("#q").focus(); }
});

load();
setInterval(() => { if (!document.hidden && !$("#login").open && !hooksOpen && !accountOpen && !invOpen && document.activeElement?.id !== "tri-note") load(); }, 120000);
