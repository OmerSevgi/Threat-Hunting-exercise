# Frothly (froth.ly) – Phishing → Empire C2 → WMI Lateral Movement
### Splunk BOTS v2 investigation

A SOC-style investigation of a multi-stage intrusion at the fictional brewing company **Frothly**, performed in **Splunk** against the *Boss of the SOC v2* (`index=botsv2`) dataset.

The investigation starts from a suspicious web client (`NaenaraBrowser`), pivots into a **phishing campaign** (`invoice.zip`), follows the infection on the workstation **`wrk-btun`** through **Sysmon**, decodes the **PowerShell Empire stager** with CyberChef, and finally proves **WMI-based lateral movement** to two more hosts (**`wrk-klagerf`** and **`venus`**).

> 📄 Full write-up: **[INCIDENT_RESPONSE_REPORT.md](INCIDENT_RESPONSE_REPORT.md)** (timeline, IOCs, MITRE ATT&CK, containment / eradication / recovery plan)

---

## TL;DR

| Item | Finding |
|---|---|
| Initial access | Spear-phishing e-mail, subject **Invoice**, attachment **`invoice.zip`** (22,578 bytes) |
| Sender | `Jim Smith <jsmith@urinalysis.com>` via mailing-list service **YMLP** (`smtp12.ymlpsvr.com`, `185.83.51.21`) |
| Campaign | **2 waves** → wave 1 (2017-08-10) blocked by the mail gateway, wave 2 (2017-08-23) **delivered** to 4 users |
| Patient zero | **`wrk-btun`** – user **`FROTHLY\billy.tun`** opened `invoice.doc` from the ZIP |
| Execution | `WINWORD.EXE` → PowerShell `-noP -sta -w 1 -enc …` (spawned by `WmiPrvSE.exe`) |
| Tooling | **PowerShell Empire** stager: AMSI bypass, RC4-like crypto, `IEX` of downloaded stage |
| C2 | `https://45.77.65.211:443/login/process.php` |
| Lateral movement | WMI + account **`FROTHLY\service3`** → **`wrk-klagerf`** and **`venus`** (~26 min after patient zero) |
| Post-exploitation | `whoami /user`, `ftp.exe -i -s:winsys32.dll`, `schtasks /Create /F /RU system`, change on local account `svcvnc` |
| Scope | **3 hosts compromised**, 1 service account abused |
| Separate suspicious event | 2017-08-05: `NaenaraBrowser` via ExpressVPN fetched `/files/company_contacts.xlsx` (link to phishing **not proven**) |

---

## Data source

All logs used in this investigation come from the official **Splunk Boss of the SOC v2 (BOTS v2)** dataset:

🔗 **https://github.com/splunk/botsv2**

| | |
|---|---|
| Publisher | Splunk (public CTF / training dataset, released under CC0 public-domain dedication) |
| Format | Pre-indexed Splunk data (no ingest/licence volume limits) |
| Variants | Full dataset (~16.4 GB) or *attack-only* (~3.2 GB) – the two cannot be installed side by side |
| Access after install | `index=botsv2 earliest=0` |
| Needs | Splunk Enterprise plus the add-ons listed in the upstream README (e.g. Splunk Stream, Sysmon add-on, Windows add-on) |

The dataset contains evidence from real or realistic lab-recreated incidents and may include offensive wording. Everything in this repository is **my own analysis** of that data; the dataset itself is not redistributed here. To reproduce: install the dataset per the upstream instructions, then run the queries in the [report appendix](INCIDENT_RESPONSE_REPORT.md#appendix-a--spl-queries-used).

---

## Attack chain

```mermaid
flowchart LR
    A[185.83.51.21<br/>smtp12.ymlpsvr.com<br/>Jim Smith] -->|Invoice + invoice.zip| B[Exchange Online relays<br/>104.47.x.x]
    B --> C1[btun@froth.ly]
    B --> C2[fyodor@froth.ly]
    B --> C3[abungstein@froth.ly]
    B --> C4[klagerfield@froth.ly]
    C1 -->|opens invoice.doc| D[wrk-btun<br/>billy.tun]
    D -->|WINWORD → WmiPrvSE → powershell -enc| E((45.77.65.211:443<br/>Empire C2))
    D -->|WMI + service3| F[wrk-klagerf<br/>10.0.2.109]
    D -->|WMI + service3| G[venus<br/>10.0.1.101]
    F --> E
    G --> E
```

![Attack flow to C2](images/33-attack-flow-to-c2.png)
![Compromised hosts](images/40-network-compromise-diagram.png)

---

## Investigation walkthrough (with evidence)

### 1. Suspicious user-agent – `NaenaraBrowser`
Counting `http_user_agent` against `www.froth.ly` surfaced a rare North-Korean-locale browser string (51 events), next to normal Chrome and the Splunk monitoring agent.

![User agents](images/01-http-user-agent-stats.png)

Source / destination: `85.203.47.86 → 172.31.6.251` (51 events). The source is a Copenhagen-hosted address (AS42708 Glesys), flagged as abusive, tagged *VPN / Hosting / BitTorrent*, with **ExpressVPN** detected.

| | |
|---|---|
| ![](images/02-naenara-src-dest.png) | ![](images/04-expressvpn-detected.png) |

![IP intel](images/03-ipintel-85.203.47.86.png)

The only URI requested was **`/files/company_contacts.xlsx`** (spreadsheet content type) on **2017-08-05**.

![Request table](images/07-naenara-request-table.png)
![Access diagram](images/08-naenara-access-diagram.png)

> ⚠️ A user-agent string is trivially spoofable – this alone does **not** attribute the activity to any actor.

### 2. Phishing e-mail analysis
Searching `stream:smtp` for `invoice.zip` shows four identical e-mails (same sender, subject, size and hash) delivered within ~20 seconds.

![invoice.zip delivery](images/10-invoice-zip-delivery.png)

* The `104.47.x.x` addresses are **Microsoft Exchange Online Protection relays** (AS8075), not attacker infrastructure – even though one geolocates to Tel Aviv.
* True origin from the header: **`185.83.51.21`** → `smtp12.ymlpsvr.com`, **YMLP BVBA** (Brussels), a legitimate bulk-mail service → dead end for attribution because anybody can use it. SPF passed for the YMLP envelope, **no DKIM, no DMARC** for `urinalysis.com`.

![Header](images/15-email-header-spf-dkim.png)
![YMLP](images/16-ipintel-185.83.51.21.png)

### 3. Two phishing waves
Pivoting on the sender revealed an **earlier attempt** (2017-08-10, subject *Invoice Doc*). The gateway stripped the attachment and replaced it with `Malware Alert Text.txt`; decoding its Base64 in CyberChef shows the detections **`Trojan.ZVEJ-2`** and **`O97M/Donoff!rfn`** (malicious Office macro downloader).

![Two waves](images/19-two-phishing-waves.png)
![Decoded alert](images/21-wave1-attachment-decoded.png)
![Phishing diagram](images/22-phishing-flow-diagram.png)

### 4. Endpoint – who opened it?
Searching non-SMTP sources for `invoice.zip` returns events on **one host only: `wrk-btun`**.

![Host wrk-btun](images/24-invoice-zip-host-wrk-btun.png)

Sysmon EventCode 1 proves the user opened the document from the extracted ZIP, and the Word registry key (*reading locations*) confirms it:

![Winword](images/30-winword-commandline.png)
![Registry](images/28-word-registry-reading-location.png)

### 5. Malicious PowerShell and Empire decoding
Seconds later `powershell -noP -sta -w 1 -enc …` runs with **`WmiPrvSE.exe`** as parent.

![Encoded PS](images/31-encoded-powershell-sysmon-event.png)

Base64 (UTF-16LE) decoded with CyberChef reveals a classic **Empire stager**: AMSI bypass (`amsiInitFailed`), spoofed IE11 user-agent, certificate validation disabled, RC4-like routine with key `389288edd78e8ea2f54946d3209b16b8`, session cookie, download from `https://45.77.65.211:443/login/process.php`, then `IEX`.

![CyberChef](images/32-cyberchef-decoded-stager.png)

### 6. Lateral movement via WMI
Hunting for `WmiPrvSE.exe -secured -Embedding` as parent of PowerShell returns **three hosts** with the same encoded launcher:

![Three hosts](images/38-encoded-powershell-three-hosts.png)

Correlating network logons (4624 type 3) with Sysmon process creation shows the account **`FROTHLY\service3`** on `wrk-klagerf` and `venus` at 20:55:13–14 (Splunk-display time), followed by `ftp.exe`, `schtasks.exe` and `whoami.exe`:

![Lateral movement](images/36-lateral-movement-transaction.png)
![Session timeline](images/37-wrk-klagerf-session-timeline.png)

The payload decoded from all three hosts is identical → same C2:

![Decoded](images/39-cyberchef-decoded-lateral-payload.png)

---

## Key IOCs

| Type | Value |
|---|---|
| IP (C2) | `45.77.65.211:443` (`45.77.65.211.vultrusercontent.com`) |
| URI | `/login/process.php` |
| IP (mail origin) | `185.83.51.21` (`smtp12.ymlpsvr.com`) |
| E-mail | `jsmith@urinalysis.com` (display name *Jim Smith*) |
| File | `invoice.zip` (22,578 B) → `invoice.doc` |
| MD5 (Splunk `attach_content_md5_hash`) | `20e368e2c9c6e91f24eeddd09369c4aa` |
| MD5 (as noted in analyst diagram) | `0fa0f1b660962d4a4d1cd6782a03db05` |
| File | `winsys32.dll` (FTP script, name masquerade) |
| Cookie | `session=jknXpoa7pUA0lDB+nYiQvU9unHg=` |
| Crypto key | `389288edd78e8ea2f54946d3209b16b8` |
| Command line | `powershell -noP -sta -w 1 -enc …` |
| Accounts | `FROTHLY\billy.tun`, `FROTHLY\service3`, `WRK-KLAGERF\svcvnc` |
| Hosts | `wrk-btun` (10.0.2.107), `wrk-klagerf` (10.0.2.109), `venus` (10.0.1.101) |

Complete list: see the [report](INCIDENT_RESPONSE_REPORT.md#7-indicators-of-compromise-iocs).

---

## Tools & data sources

* **Splunk BOTS v2 dataset** ([splunk/botsv2](https://github.com/splunk/botsv2)) on **Splunk Enterprise** – `stream:smtp`, `stream:http`, Sysmon (`XmlWinEventLog:Microsoft-Windows-Sysmon/Operational`), `WinEventLog:Security`, `WinRegistry`
* **CyberChef** – Base64 / UTF-16LE decoding
* **MXToolbox** – e-mail header analysis
* IP / ASN intelligence (IPinfo-style, AbuseIPDB reference)
* **draw.io** – diagrams

## Repository layout

```
.
├── README.md                      ← this file
├── INCIDENT_RESPONSE_REPORT.md    ← formal IR report
└── images/                        ← 40 annotated screenshots (numbered in analysis order)
```

## Notes & limitations

* All times in screenshots are shown in the Splunk UI time zone (**PDT, UTC−7**, verified against the raw Sysmon `UtcTime`); one e-mail table shows UTC+3. The report gives UTC values.
* The wave-2 `invoice.doc` itself was not detonated/analysed in this notebook; macro behaviour is inferred from wave-1 detections and the process chain.
* The two MD5 values above differ – verify against the original sample before using either in a blocklist.
* This is the public training dataset [splunk/botsv2](https://github.com/splunk/botsv2); all organisation, host and user names are fictional.
