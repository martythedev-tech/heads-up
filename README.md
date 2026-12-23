# Heads Up

An internal dashboard of critical vulnerabilities for system administrators:
one list, most urgent first, with where each piece of information came from
and what to do about it. Optional alerts to Rocket.Chat, Slack, Microsoft
Teams, Discord or any URL.

- [What it shows](#what-it-shows)
- [First-time install](#first-time-install)
- [First sign-in](#first-sign-in)
- [Adding people](#adding-people)
- [Alerts to chat (webhooks)](#alerts-to-chat-webhooks)
- [Updating, passwords and troubleshooting](#updating)

## What it shows

Every vulnerability appears once, in one of four groups:

| Group | Meaning |
| --- | --- |
| **Act now** | Attackers are using it (CISA, VulnCheck, Microsoft, Fortinet or Broadcom), and Cloudflare flagged it, it was reported in the last 14 days, or you run it |
| **Patch soon** | Critical, but not confirmed as exploited yet |
| **For awareness** | Exploited more than 2 weeks ago, Cloudflare reference briefings, high-priority Ubuntu updates |
| **Done** | Marked Patched or Not affected |

On the list, the four groups are one slim strip at the top (number and a
few words each; hover for the full explanation, click to jump to the group).

Sources, each with its own colour on the page:

- **Cloudflare**: [Zero Wire](https://radar.cloudflare.com/security/zero-wire) briefings (RSS, every 30 min)
- **CISA**: the [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog (every 3 h)
- **Ubuntu**: Security Notices and per-release fix status (hourly), rated by Ubuntu's own priority (via [OSV](https://osv.dev)). The fix status comes from OSV's Ubuntu records (a fix in Ubuntu Pro counts as released); only CVEs Ubuntu hasn't triaged yet, which OSV doesn't have, are asked of Ubuntu's CVE tracker, which often hangs. A CVE OSV doesn't know that was published over 30 days ago (and isn't in a Ubuntu notice) is one Ubuntu doesn't ship, so the tracker isn't asked and it's checked again weekly
- **VulnCheck KEV** (optional, free Community token, every 6 h): exploited vulnerabilities beyond CISA's list, often days earlier, with citations. VulnCheck-only items go to For awareness unless there is a strong signal (VulnCheck's honeypots saw attacks, public exploit code, severity 9+, or Cloudflare/Microsoft flag it)
- **Microsoft**: Patch Tuesday from the [Security Update Guide](https://msrc.microsoft.com/update-guide) (every 6 h): zero-days (exploited or publicly disclosed) and Critical or Important CVEs with proof-of-concept code on GitHub join the list; every CVE Microsoft fixed is marked
- **TrueNAS**: [security advisories and impact statements](https://security.truenas.com/) from iXsystems (RSS, every 6 h). Pages from the last year join the list with TrueNAS's own impact rating, fix version and what to do; pages about wider CVEs (kernel, Samba, PHP, ...) are merged into the matching entry, so a CVSS 9.8 bug that TrueNAS rates Medium says so. A new "New TrueNAS security advisory" webhook event announces each new page once
- **Fortinet**: [PSIRT advisories](https://www.fortiguard.com/psirt) (RSS + each advisory's CSAF file, every 6 h), filtered to the products in `HU_FORTINET_PRODUCTS` (default `FortiOS,FortiAnalyzer,FortiClient`; a name covers its variants such as FortiClientWindows and FortiClientEMS, not the Cloud/PaaS services). Entries show Fortinet's CVSS, fixed versions per release line, and workarounds or IPS virtual patches. An advisory Fortinet marks "exploited in the wild" counts as exploited (For awareness if it's for a product you don't run). Fortinet's statements on other software (e.g. Linux kernel) are attached to existing entries. A "New Fortinet advisories for your products" webhook event sends one message per batch
- **VMware (Broadcom)**: [VMware security advisories](https://support.broadcom.com/web/ecx/security-advisory?segment=VC) (VMSAs, every 3 h). Broadcom posts a VMSA before the CVE records behind it go live, so this is often the first word of a VMware bug. The portal has no feed; each advisory is a plain page under a running notification number shared by all Broadcom divisions, so Heads Up reads the numbers after the newest one it knows (stopping after 40 unused ones, at most 150 pages a run, 1 s apart) and re-reads advisories from the last 60 days once a day for revisions. Numbers that were unused, up to 1000 below the newest, are read again every 6 hours: Broadcom reserves a number days before it publishes the advisory. Pages that answer with Cloudflare's browser check are other divisions' advisories and are skipped, never pushed through; if every page asks for it, the source reports an error. Each VMSA becomes one entry (last 365 days) with Broadcom's per-CVE scores, its sections, and an "exploited in the wild" note counted as exploited. Its response matrix gives the vCenter/ESXi fixed versions for What we run (it wins over the CVE records). A VMSA for VMware products not on What we run stays in For awareness. A "New VMware security advisory" webhook event sends one message per advisory
- **Node.js**: the project's [security releases](https://nodejs.org/en/blog/vulnerability) (RSS + each release page, every 3 h). The project announces a security release about a week ahead (which release lines, how many high/medium/low issues), so the entry shows up then and fills in on release day: each issue with its severity, CVEs and the release lines it affects, the fixed version per line and the dependency updates. Releases from the last 365 days are on the list (older ones are in search); pages from the last 30 days are read again once a day. The [release schedule](https://github.com/nodejs/Release) (daily) says which lines were still supported on release day, so for What we run a line the release leaves out is end-of-life (affected, no fix) or not affected. A release stays in For awareness when Node.js isn't on What we run. A "Node.js security release" webhook event sends one message when a release is announced and one when it's out
- **Proxmox**: [Proxmox VE security advisories](https://forum.proxmox.com/threads/proxmox-virtual-environment-security-advisories.149331/) (every 3 h, read from the forum thread's last pages: its RSS feed doesn't list single advisories). Most never get a CVE. The advisories of one day are one entry (last 45 days) with the fixed package versions; one posted after its entry was marked Patched starts a new entry. Proxmox gives no severity: the score comes from the CVE record (found by number, or by the same package and fixed version), and without one, wording such as "code execution" or "privilege escalation" counts as serious when Proxmox is on What we run. Only the Proxmox VE thread is read; Backup Server, Mail Gateway and Datacenter Manager are covered by their CVE records. A "New Proxmox VE security advisories" webhook event sends one message per batch
- **Makers' own advisories** (every 3 h): the security advisories projects publish on GitHub, most of which never get a CVE. Built in: [n8n](https://github.com/n8n-io/n8n/security/advisories), Traefik, SFTPGo, Nextcloud, Docker (Engine, CLI, containerd, runc), PHP, Owncast and Restreamer, all read whether you run them or not. Any other project needs no code: put its GitHub repository on its What we run entry (Heads Up then asks GitHub for that repository). SmarterMail's [release notes](https://www.smartertools.com/smartermail/release-notes/current) are read for security fixes, by build number. A product's advisories of one day are one entry (last 45 days), compared with the version you run: what it already has moves to Done, and add-ons such as Nextcloud apps are never judged by the server's version
- **CVE records**: every new record on the official [CVE list](https://github.com/CVEProject/cvelistV5) (hourly files on GitHub), matched against What we run by the vendor and product it names. This covers any product, also ones without a source of their own, with nothing to program: add it to What we run and its CVEs of the last 30 days show up at once. All records are kept for 30 days and matched on the server; the list of what you run is never sent anywhere. A vendor's CVEs of one day are one entry (a Chrome release is one update, not 200), and a CVE another source already has stays there. Microsoft (its monthly updates cover it) and the Linux kernel (over 100 records a day; your distribution's notices cover it) are left out. A new install reads the last 30 days over a few hours; while it catches up only Act now sends alerts
- **Exploit code**: [Metasploit](https://github.com/rapid7/metasploit-framework) exploit modules and [Exploit-DB](https://www.exploit-db.com) entries (daily), and proof-of-concept repositories on GitHub via [PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- Scores per CVE: severity from [NVD](https://nvd.nist.gov) (CVSS; looked up 40 per hour, so a long list takes a while to fill in, and not for CVEs known only from Ubuntu notices, which have Ubuntu's priority instead), using Microsoft's or Fortinet's own score until NVD has one; and exploit chance from [FIRST EPSS](https://www.first.org/epss/) with its trend over the last month

**Search** covers everything stored, not only the main list: matches elsewhere
appear under "Not on the main list" (Microsoft's last three releases, the full
CISA and VulnCheck lists, Fortinet, Exploit-DB and Metasploit), and a full CVE
number Heads Up has never seen is looked up live in NVD. A search ignores "Only
what we run". The main list itself doesn't change.

**CVEs read from text** (Cloudflare, Node.js, VMware, Fortinet): an older CVE
that a briefing or advisory only refers to ("an incomplete fix for CVE-...",
"from the October release", "earlier briefing on ...") is not counted as its
own, so it doesn't bring along that CVE's CISA listing or exploit flags
(`cvetext.py`; a Cloudflare briefing shows the ones it refers to). What the
wording check misses, the **old-CVE check** catches: signed-in users see a
"Please check" list of CVEs published more than 21 days before the item that
names them (dates from the CVE records), each with a link to the source and a
"Looks right" button for the real ones (`cvecheck.py`).

**Where it comes from**: the row of sources at the top shows each one's open
items and whether its last check worked (green, amber when late, red when it
failed; hover for what the source is). Click one to show everything that
source reports, whatever "Only what we run" says; "↗" opens the source itself. An item's page has a "Where this comes from" box: for each CVE,
the pages that name it (Cloudflare briefing, CISA's list, vendor advisories,
Ubuntu notices) and who says it's exploited (CISA, VulnCheck, Microsoft,
Fortinet, Broadcom, CISA's SSVC rating), each linked. It's left out when a
single page names every CVE and nobody reports attacks.
Links to a Node.js release or a VMware advisory go straight to the issue or
section about that CVE (the heading's own anchor; for VMware advisories read
before 0.24.0, a text link that scrolls to and highlights the section title).

**What we run** (signed-in users; admins edit): the products your
organisation uses, each with the words that identify it in the feeds (e.g.
FortiGate = "FortiGate, FortiOS"). Words match whole words in product names
only (CISA/VulnCheck vendor and product, Microsoft product, Fortinet products,
VMware products, Node.js, TrueNAS, Ubuntu packages, Cloudflare title and topics), never descriptions; a
live preview shows what an entry would match. "Ubuntu" matches every Ubuntu
notice, whether or not the package is installed; with a release in its version
box ("24.04", or "24.04, 22.04"), only notices that cover that release count. Matching entries are marked
WE RUN and sorted first. While the list has entries the page starts with
"Only what we run" on (each browser remembers if someone turns it off); a
search, or picking a source, still shows everything. If attackers
are using it, it goes to **Act now** whatever its age or source; if it is
serious (CVSS 7+, Ubuntu high/critical, a Cloudflare briefing, TrueNAS
High/Critical) to **Patch soon**. When the only link is a TrueNAS impact
statement rating it Low/Medium on TrueNAS, the vendor's rating wins (Patch soon
at most); a TrueNAS "not affected" statement doesn't count as a match.
Each entry can also hold the **versions you run**, comma-separated when boxes
differ ("7.4.8, 7.6.3"), or a whole release line ("7.4.x") when several patch
levels are in use; a whole line is never counted as fixed, it says which
version to check for. Fortinet's fixed versions per release line and
TrueNAS's "Fixed in" (or, on impact statements without that field, a
release the text says has the fix, such as "fixed in 25.10.4") and VMware's vCenter/ESXi fixed versions (from Broadcom's advisories, else the CVE records:
"8.0 U3m", "ESXi80U3k-25595708"; type "8.0 U3m" or "8.0.3.01200" for vCenter, "8.0 U3k
build 25595708" for ESXi) and Node.js's fixed version per major line ("24.22.2" against
24.22.3; "24.x" for a whole line; an end-of-life line is affected with no fix) are compared with them (when Fortinet's fix lines leave
a product out, which its files sometimes do, the affected version ranges in
the same advisory decide: inside a range is affected, newer than every range
on that line is fixed, a line with no affected range isn't affected): when every version you run
already has the fix, the item moves to **Done** marked FIXED IN YOURS;
otherwise it says what to do ("You run FortiOS 7.4.8: upgrade to 7.4.9", "no
fix on the 7.2 line, move to a fixed release"). A release line the vendor
lists no fix for, an item that also matches a product without version data,
or wording that doesn't parse leaves the item where it was, and a status
someone set by hand always wins. For **Microsoft** products, enter the month you're patched through instead
("2026-11" once November's Patch Tuesday update is on every machine): every
item Microsoft fixed in that month or earlier moves to Done, and older ones
say which update to install. Windows updates are cumulative, so one month
covers everything before it. The fix month comes from the update guide: the
last three releases in full, and older CVEs on the list looked up once.
For any other product with a version (n8n, Proxmox, ...), the affected
versions in the official CVE record decide, but only when that's safe: the
record must name exactly your product, its ranges must be plain version
numbers, and your version needs three numbers ("2.50.6"). Outside every range
moves the item to Done ("outside the versions the CVE record lists as
affected"); inside one says what to upgrade to. When the record can't tell,
the version is a note. Editing the list doesn't
send webhook alerts for the entries it moves.

Each entry links to the pages for looking its product up by hand.
Each entry says **where its alerts come from**: the vendor sources that cover
it, what the CVE records of the last 30 days call it, and CISA/VulnCheck when
something is exploited. "Name not confirmed" means nothing Heads Up has read
uses the entry's words: either the product had no recent vulnerabilities, or
CVE records call it something else. Look up an old CVE of the product and use
the name written there.

Each entry is **checked as you type** (and again on the saved list), against
data Heads Up already has. A version that can't be read the way its source
needs it can't be saved: Windows "11" instead of a patch month, a month that
hasn't happened, an Ubuntu release like "24.0.4" ("did you mean 24.04?"), a
Node.js line that doesn't exist, a Fortinet/TrueNAS/VMware version with no
version number in it. Likely mistakes are warnings you can save past: a
Fortinet or TrueNAS version newer than any the vendor's advisories name (a
typo there could close items as fixed), a release line they never mention, a
Microsoft patch month older than the newest Patch Tuesday, an entry whose
words match nothing but look like a product in the feeds ("did you mean
Grafana?"), and the same word on two entries. Notes say when a version is only
kept as a note and, from the CVE records, what the product is called there
(Apple: "macOS", "iOS and iPadOS", ...). Entries with a warning or an error are
listed first, and their number shows on the What we run button.

Not yet exploited items move to **Patch soon** when they are critical, rated
critical by Ubuntu, likely to be exploited, publicly disclosed by Microsoft,
a Critical or Important Microsoft fix with unverified exploit code on GitHub,
or have a Metasploit module / Exploit-DB entry and High severity or more, or
when TrueNAS rated its impact High or Critical in the last 45 days, or Fortinet
scored an advisory for your Fortinet products 9 or more in the last 45 days.

### Charts tab

- **Right now**: items waiting for a look (for what you run, with the total
  for all products beside it), statuses, typical time to close;
  severity against exploit chance; exploit chance rising fastest; open items
  with public exploit code
- **CISA trends**: newly exploited per month, most exploited vendors, most
  common weakness types
- **Microsoft Patch Tuesday** (last three months): fixes, zero-days, criticals,
  "exploitation more likely", what to patch first (products on What we run
  first, marked WE RUN, and "patched" when your patch month covers it), by
  product and impact
- **Internet attacks** ([Cloudflare Radar](https://radar.cloudflare.com),
  optional, needs a free read-only token): world map of where web and DDoS
  attacks come from and who they target, attack volume, attack routes,
  industries, attack types, internet outages (30 days), sudden traffic
  drops (7 days), and route hijacks and leaks (7 days). Admins can name up to
  five networks (AS numbers) to watch; hijacks or leaks involving them are
  listed separately and can trigger a webhook

On the Charts tab, a row of buttons at the top jumps to each section and stays in view while you
scroll, marking the section you're in. Long tables show their first 10 rows with a **Show all** button. The source
row and "Only what we run" belong to the list, so the Charts tab hides them.

Nothing shows until you sign in: the list says what you run and what isn't
patched yet, which would be a head start for anyone on the network looking for
a way in. An admin creates an account for everyone who should see it (Members
can read and set statuses; Admins also manage users, webhooks and settings).
Signed-in users mark items **Investigating**, **Not affected** or **Patched**
with a note; every change is logged under their name. Links in chat alerts open
the item after signing in. Only `/api/health` (is it fetching), the sign-in
itself and the `ca.crt` download work without an account.

## First-time install

### What you need

- A Linux server with **systemd 250 or newer**, **Python 3.11+** and **OpenSSL**.
  Tested on Ubuntu 26.04; Ubuntu 24.04 and Debian 12 or newer work the same way.
- Outbound HTTPS from the server to radar.cloudflare.com, api.cloudflare.com,
  cisa.gov, ubuntu.com, api.osv.dev, api.first.org, services.nvd.nist.gov,
  api.msrc.microsoft.com, cveawg.mitre.org, security.truenas.com, filestore.fortinet.com, support.broadcom.com, nodejs.org, forum.proxmox.com, www.smartertools.com, gitlab.com (Exploit-DB), raw.githubusercontent.com, api.github.com, github.com, release-assets.githubusercontent.com (CVE records)
  and (with a token) api.vulncheck.com / serve.vulncheck.com.
- Two free ports: **9443** (the dashboard, HTTPS) and **9080** (redirects to
  HTTPS and serves the certificate to trust). Both can be changed.
- `sudo` on the server.

The installer adds `python3-aiohttp` and `python3-cryptography` with apt if
they're missing.

### 1. Get the code onto the server

```sh
git clone https://github.com/martythedev-tech/heads-up.git
cd heads-up
```

### 2. Tell it its address

```sh
cp deploy/config.env.example deploy/config.env
nano deploy/config.env
```

Set `SERVER_NAME` to the address people will type in their browser: the
server's IP (e.g. `10.0.0.5`) or its DNS name (e.g. `heads-up.example.lan`).
The HTTPS certificate is made for exactly this address. `HU_UBUNTU_RELEASES`
lists the Ubuntu releases you want fix status for (codenames, e.g.
`"resolute noble jammy"` for 26.04, 24.04 and 22.04). `HU_FORTINET_PRODUCTS` lists the
Fortinet products you run (FortiGate = `FortiOS`; default
`FortiOS,FortiAnalyzer,FortiClient`). Set it to `""` if you don't use
Fortinet; then only advisories Fortinet marks exploited will show.

### 3. Set the admin password

```sh
sudo bash deploy/set-admin-password
```

Press **Enter** without typing anything to have a strong password generated.
It's printed **once** together with the username `admin`; put it in your
password manager. (Or type your own: at least 10 characters.)

### 4. Install

```sh
sudo bash deploy/install.sh
```

It copies the app to `/opt/heads-up`, creates its own HTTPS certificate,
installs and starts the `heads-up` service, and prints `active`. The first
fetch of all sources takes a few minutes; the page fills in as each arrives.

Check it's running at any time with `systemctl status heads-up` and read its
log with `journalctl -u heads-up -f`.

## First sign-in

### 1. Trust the certificate (once per computer)

Heads Up makes its own small certificate authority, limited to your server's
address only (it can't vouch for any other site, and its signing key is
deleted after use). Download it from:

```
http://SERVER_NAME:9080/ca.crt
```

and import it:

- **Windows (Chrome, Edge):** double-click `heads-up-ca.crt` → **Install
  Certificate** → *Current User* → **Place all certificates in the following
  store** → *Trusted Root Certification Authorities* → Finish. Restart the browser.
- **macOS (Safari, Chrome):** double-click it to add it to *Keychain Access*,
  open it there, expand **Trust** and set *When using this certificate* to
  **Always Trust**.
- **Firefox (any system):** Settings → search "certificates" → **View
  Certificates** → **Authorities** → **Import** → tick *Trust this CA to
  identify websites*.
- **Linux (Chrome, Brave, Chromium):** Settings → Privacy and security →
  Security → **Manage certificates** → **Authorities** (or *Custom*) → **Import**.

You can skip this and click through the browser's warning instead, but you'd
see it on every visit.

### 2. Sign in

1. Open **`https://SERVER_NAME:9443`**. The page opens on the sign-in box.
2. Username **`admin`**, and the password from step 3 of the install.
3. Press **Enter** or click **Sign in**.

### 3. Change the admin password (if it was generated)

Click your name (top right) → **Change your password**.

## Adding people

Admins add everyone else; there is no self-registration.

1. Click your name (top right) → **Add user**.
2. Enter a **username** (lowercase, e.g. `jsmith`), a **name** shown next to
   the statuses they set, and a **role**:
   - **Member**: reads, sets statuses, refreshes sources.
   - **Admin**: also manages users, webhooks, What we run, optional source tokens and watched networks.
3. Leave **Password** empty to generate a strong one. It's shown **once** with a
   **Copy** button; give it to them and they can change it after signing in.

In the same list you can rename someone, change their role, give them a
**New password** (signs them out everywhere), turn an account off, or delete
it (click twice). Nobody can remove their own admin rights, and there's always
at least one admin.

## Alerts to chat (webhooks)

Admins see a **Webhooks** button. Each webhook has a type, a URL, and its own
choice of what to be told about:

- **New in Act now**: a vulnerability appears in, or moves into, Act now
- **New in Patch soon**
- **Cloudflare updated its guidance** on something in Act now or Patch soon
  (the message says what changed)
- **Status changed**: someone marked an item Investigating, Not affected or Patched
- **Patch Tuesday is out**: one summary when Microsoft publishes a month's updates
- **Routing incident on a watched network**: a route hijack or leak involves a network you watch
- **New TrueNAS security advisory**: iXsystems published an advisory or impact statement
- **New Fortinet advisories for your products**: one message per batch
- **New VMware security advisory**: Broadcom published a VMSA: its worst issues and scores, and which of your products it names
- **Node.js security release**: the Node.js project announced security releases, and again when they're out: severities, fixed versions, and what that means for the Node.js versions you run
- **New Proxmox VE security advisories**: one message per batch, with the fixed package versions
- **Heads Up or a source stops working**: a source keeps failing past its next
  retry or goes quiet, or Heads Up itself is down or hung (checked every 5
  minutes by a separate watchdog). One message when it breaks, one when it
  recovers. The watchdog runs on the same server, so it can't report the server
  being off: to catch that, point an outside monitor at `/api/health`
  - Once a day Heads Up also checks that the newest entries on each site made it
    in (Cloudflare, CISA, Ubuntu, Node.js, TrueNAS, Fortinet, Proxmox, the CVE records, the month's Patch
    Tuesday, and VMSAs listed in Broadcom's GitHub repo), reading the sites with
    plain patterns of its own rather than the sources' parsers. A source can keep
    "working" and still miss entries when a site changes its format; when that
    happens this sends "a source may be missing alerts" with what's missing, and
    a message when it's all in again. A site that doesn't answer is skipped

Tick **Only products on What we run** to get Act now, Patch soon, guidance and
status alerts only for products on the What we run list (when the list is
empty, everything is sent). The vendor announcements are sent as ticked.

Nothing is sent for what already exists when Heads Up first starts. More than
four alerts at once arrive as one summary. Webhook URLs are stored encrypted.
Use **Send test** after adding one; the last result (and a plain-words reason
if it failed) shows under each webhook.

### Rocket.Chat

1. In Rocket.Chat: **Administration → Workspace → Integrations → New →
   Incoming**.
2. Turn it **on**, set **Post to Channel** (e.g. `#security`) and **Post as**
   (a bot user such as `rocket.cat`). Name and avatar shown on messages are set
   here too.
3. **If the channel is private, add the "Post as" user to the channel.**
   Otherwise Rocket.Chat rejects every message with `error-not-allowed`.
   Also make sure the channel isn't read-only for that user.
4. Save and copy the **Webhook URL**.
5. In Heads Up: **Webhooks → Add webhook**, type **Rocket.Chat**, paste the URL,
   pick events, **Add webhook**, then **Send test**.

### Cloudflare Radar (optional)

1. At [dash.cloudflare.com](https://dash.cloudflare.com) (a free account works):
   **My Profile → API Tokens → Create Token → Custom token**.
2. Permissions: **Account · Radar · Read**, nothing else. Leave IP filtering
   empty. Create it and copy the token.
3. In Heads Up: click your name → **Cloudflare Radar** → paste → **Turn on**.
   The token is checked with Cloudflare and stored encrypted.

### VulnCheck KEV (optional)

1. Sign up free at [console.vulncheck.com](https://console.vulncheck.com) (Community).
2. Gear icon (top right) → **API Keys / Tokens** → create one named "Heads Up"; copy it.
3. In Heads Up: click your name → **VulnCheck KEV** → paste → **Turn on**.

Data from VulnCheck is labelled "VulnCheck KEV" wherever it appears, as
VulnCheck's terms ask.

### Slack, Microsoft Teams, Discord, anything else

- **Slack:** create an app with *Incoming Webhooks* on, add it to a channel,
  copy the webhook URL.
- **Microsoft Teams:** in the channel → ⋯ → **Workflows** → *Post to a channel
  when a webhook request is received*; copy the URL it gives you.
- **Discord:** Channel settings → Integrations → Webhooks → New Webhook → Copy
  Webhook URL.
- **Plain JSON:** any URL that accepts a JSON POST. With a signing secret,
  every request carries `X-HeadsUp-Signature: sha256=<HMAC-SHA256 of the raw body>`
  and `X-HeadsUp-Event`.

## Updating

```sh
cd heads-up
git pull
sudo bash deploy/install.sh
```

Settings, users, statuses, webhooks and the certificate are kept.

### Backups

Every night Heads Up copies its database, checks the copy and keeps the last 7
in `/var/lib/private/heads-up/backups`. That covers statuses and their history,
users, webhooks and settings. **They're on the same disk**, so they protect
against mistakes and a damaged database, not a lost disk: copy them elsewhere if
you need that. (`HU_BACKUP_DIR` changes the location; a path outside the state
directory also needs `ReadWritePaths=` in the service.) To restore one:

```sh
sudo systemctl stop heads-up
sudo sh -c 'cd /var/lib/private/heads-up && rm -f heads-up.db-wal heads-up.db-shm && cp -p backups/heads-up-YYYY-MM-DD.db heads-up.db'
sudo systemctl start heads-up
```

Stored webhook URLs and tokens stay encrypted in the copy; restoring on another
server also needs `/etc/credstore.encrypted/heads-up.settings-key` and that
server's ability to decrypt it, or you'll have to add them again.

### Lost the admin password

On the server, from the source directory:

```sh
sudo bash deploy/set-admin-password
```

This resets the `admin` account's password (and turns it back on if it was
off). Other users' passwords are reset from the Users panel.

### Troubleshooting

- **Clicking Sign in does nothing, or the page is blank behind the sign-in box after signing in:** reload once with **Ctrl+Shift+R**
  (**Cmd+Shift+R** on a Mac) so the browser drops an old copy of the page.
- **"Wrong username or password":** check the password (usernames aren't
  case-sensitive). After 8 wrong tries, sign-in from that computer pauses for
  10 minutes.
- **The certificate warning came back:** the server's address changed. Update
  `SERVER_NAME`, run the installer again, and import the new `ca.crt`.
- **A source's dot (top of the page) is orange or red:** that source is late or
  failing; the page keeps showing its last good data. Details:
  `journalctl -u heads-up`.
- **A webhook test fails:** the reason is shown under the webhook. For
  Rocket.Chat `error-not-allowed`, see step 3 above.

### Deploying from a laptop instead (optional)

`deploy/deploy.sh` copies the source over SSH and runs the installer, taking
the server's sudo password and the admin password from your desktop keyring
(`secret-tool`). Copy `deploy/local.env.example` to `deploy/local.env`, fill
it in, then:

```sh
deploy/deploy.sh admin   # first time: creates an admin password in your keyring and sets it
deploy/deploy.sh         # install or update
```

`deploy/deploy.sh admin --new` replaces the admin password with a new random
one (the keyring entry is `service heads-up purpose admin`).

## How it's built

A small aiohttp app (`app.py`; grouping in `vulns.py`, alerts in
`webhooks.py`, accounts in `users.py`, search in `search.py`, source health in
`health.py` (and the daily feed check in `selfcheck.py`), backups in `backups.py`, the down alert in `watchdog.py`, charts and Radar in `charts.py`,
exploit code in `exploits.py`, Microsoft in `msrc.py`, TrueNAS in `truenas.py`, Fortinet in `fortinet.py`, VMware advisories in `vmsa.py` (fixed-version checks in `vmware.py`), Node.js security releases in `nodejs.py`, Proxmox advisories in `proxmox.py`, makers' advisories (GitHub, SmarterMail) in `makers.py`, the CVE list in `cvelist.py`, where each What we run entry is covered in `coverage.py`, CVE-record version ranges in `cverecord.py`, CVEs in free text and the old-CVE check in `cvetext.py` / `cvecheck.py`, what we run in `inventory.py`, VulnCheck in
`vulncheck.py`, transaction helper in `dbutil.py`) with a static front end and SQLite
state, run by a hardened systemd unit (`DynamicUser`, read-only system,
secrets via `systemd-creds`). Run it locally without TLS:

```sh
HU_DEV=1 HU_DEV_ADMIN_HASH=$(echo a-long-password | deploy/hash-password) python3 app.py
# http://127.0.0.1:8765  (admin / a-long-password)
```

### Tests

Needs `aiohttp` and `cryptography`; nothing touches a real server or sends a
real alert:

```sh
python3 tests/run.py            # everything, offline, about a minute
python3 tests/check_feeds.py    # fetches the real feeds: did a format change?
```

## License

MIT (see LICENSE). The data it shows belongs to its sources (Cloudflare, CISA,
Ubuntu, FIRST, NVD); check their terms before republishing it.
