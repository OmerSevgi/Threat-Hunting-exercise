# Incident Response Report
## IR-2017-08-FROTHLY-001 – Phishing-delivered PowerShell Empire intrusion with WMI lateral movement

| | |
|---|---|
| **Organisation** | Frothly (`froth.ly` / `frothly.local`) – fictional, Splunk BOTS v2 dataset |
| **Incident type** | Spear-phishing → malware execution → C2 → lateral movement |
| **Severity** | **Critical** – confirmed multi-host compromise, active C2 channel, domain service account abused |
| **Status at end of analysis** | Scoped, **not contained** (containment actions below are recommendations) |
| **Data source** | Splunk BOTS v2 public dataset – https://github.com/splunk/botsv2 (`index=botsv2`): `stream:smtp`, `stream:http`, Sysmon, `WinEventLog:Security`, `WinRegistry` |
| **Framework** | NIST SP 800-61 (Detection & Analysis → Containment, Eradication, Recovery → Post-incident) |

---

## 1. Executive summary

On **2017-08-23 (PDT) / 2017-08-24 (UTC)** four Frothly employees received an e-mail titled *Invoice* with an attachment `invoice.zip`. An earlier, nearly identical campaign on **2017-08-10** had been blocked by the mail gateway (malicious `invoice.doc` detected as `Trojan.ZVEJ-2` / `O97M/Donoff!rfn` and stripped), but the second wave **was delivered**.

User **Billy Tun** (`wrk-btun`) extracted the archive and opened `invoice.doc`. About 13 seconds after Word was launched on the document, an **encoded PowerShell** launcher (spawned through **WMI**) ran, disabled AMSI and pulled a second stage from **`https://45.77.65.211:443/login/process.php`** – a **PowerShell Empire** stager.

About **26 minutes later** the attacker used the account **`FROTHLY\service3`** to move laterally over WMI to **`wrk-klagerf`** and **`venus`**, ran `whoami /user`, `ftp.exe -i -s:winsys32.dll` and `schtasks /Create /F /RU system`, and a change was recorded on the local account **`svcvnc`** on `wrk-klagerf`.

**Impact:** 3 hosts and 1 service account must be treated as fully compromised. Data exfiltration via FTP is **possible but not confirmed** by the available evidence.

A separate, earlier event (2017-08-05) shows a VPN-fronted client with a `NaenaraBrowser` user-agent downloading `/files/company_contacts.xlsx` from the corporate web server. **No technical link to the phishing campaign was established**, but the contact list is exactly the kind of data that supports targeted phishing and should be treated as a possible reconnaissance step.

---

## 2. Affected assets

| Asset | Role | IP | Account | Evidence |
|---|---|---|---|---|
| `wrk-btun` | Patient zero workstation | 10.0.2.107 | `FROTHLY\billy.tun` | WINWORD → encoded PowerShell, Word registry artefact |
| `wrk-klagerf` | Lateral-movement victim | 10.0.2.109 | `FROTHLY\service3` | 4624 type 3, WmiPrvSE → PowerShell, ftp/schtasks/whoami, 4738 `svcvnc` |
| `venus` | Lateral-movement victim | 10.0.1.101 | `FROTHLY\service3` | WmiPrvSE → PowerShell, ftp/schtasks/whoami |
| `www.froth.ly` | Public web server | 172.31.6.251 | – | Served `company_contacts.xlsx` to external VPN client |
| `service3` | Domain service account | – | – | Used for remote logons on two hosts – credential compromise suspected |
| Mailboxes | btun, fyodor, abungstein, klagerfield `@froth.ly` | – | – | All received the malicious ZIP |

![Network compromise diagram](images/40-network-compromise-diagram.png)

---

## 3. Detection & analysis

### 3.0 Data provenance

Logs were taken from the public **Splunk Boss of the SOC v2** dataset (`https://github.com/splunk/botsv2`), distributed as pre-indexed Splunk data under a CC0 dedication and searched with `index=botsv2`. The upstream project offers a full and an attack-only variant; this report does not rely on which one was loaded. Because the data is a training scenario, all organisation, host and user names are fictional and no real-world notification obligations apply.

### 3.1 How it was found
Hunting began with an anomaly review of HTTP user-agents against `www.froth.ly`, then pivoted to SMTP attachments (`invoice.zip`) and endpoint telemetry (Sysmon).

```spl
index=botsv2 sourcetype=stream:http site="www.froth.ly"
| stats count by http_user_agent
| sort + count
```
![User agents](images/01-http-user-agent-stats.png)

### 3.2 Finding A – Suspicious web access (2017-08-05)

* 51 events from **`85.203.47.86`** to **`172.31.6.251`** with a `NaenaraBrowser/3.5b4` (ko-KP locale) user-agent.
* Source: Copenhagen, AS42708 *Glesys Sweden AB* (hosting), reported as abusive, **ExpressVPN** detected.
* Only content served: **`/files/company_contacts.xlsx`** (`…spreadsheetml.sheet`) at `2017-08-05 11:15:49`.

| | |
|---|---|
| ![](images/02-naenara-src-dest.png) | ![](images/05-xlsx-content-type.png) |
| ![](images/06-uri-path-company-contacts.png) | ![](images/04-expressvpn-detected.png) |

![IP intel](images/03-ipintel-85.203.47.86.png)
![Table](images/07-naenara-request-table.png)
![Diagram](images/08-naenara-access-diagram.png)

**Assessment:** exposed internal file on a public web server retrieved by an anonymised client. The user-agent is trivially spoofable; **no attribution** is made. HTTP status code / bytes transferred were not shown in the evidence and should be verified.

### 3.3 Finding B – Phishing campaign

**Wave 2 (delivered)** – identical e-mail to four recipients:

| Time shown (PDT) | UTC | Recipient | Relay IP | Subject | Attachment | Size |
|---|---|---|---|---|---|---|
| 08-23 20:27:14.323 | 08-24 03:27:14 | abungstein@froth.ly | 104.47.41.43 | Invoice | invoice.zip | 22,578 B |
| 08-23 20:27:24.557 | 08-24 03:27:24 | klagerfield@froth.ly | 104.47.42.76 | Invoice | invoice.zip | 22,578 B |
| 08-23 20:27:29.837 | 08-24 03:27:29 | btun@froth.ly | 104.47.37.62 | Invoice | invoice.zip | 22,578 B |
| 08-23 20:27:33.239 | 08-24 03:27:33 | fyodor@froth.ly | 104.47.38.87 | Invoice | invoice.zip | 22,578 B |

![Delivery](images/10-invoice-zip-delivery.png)

**Wave 1 (blocked)** – 2017-08-10 ≈ 20:24:45–20:25:03 PDT (08-11 ≈ 03:24–03:25 UTC), subject *Invoice Doc*, same four recipients. The gateway replaced the attachment with `Malware Alert Text.txt` (256 B). Decoding the Base64 body gives:

> *Malware was detected in one or more attachments … All attachments have been removed. `invoice.doc` – `Trojan.ZVEJ-2`; `invoice.doc` – `O97M/Donoff!rfn`*

![Two waves](images/19-two-phishing-waves.png)
![Base64](images/20-wave1-attachment-base64.png)
![Decoded](images/21-wave1-attachment-decoded.png)

**Sender infrastructure**

* `104.47.x.x` = **Microsoft Exchange Online Protection** relays (AS8075). They are the *delivery* hop and must **not** be blocklisted. (One geolocates to Tel Aviv – a geolocation artefact of the Microsoft range.)
* Originating IP in the headers: **`185.83.51.21`**, `smtp12.ymlpsvr.com`, **YMLP BVBA**, Brussels (AS201168) – a commercial mailing-list provider. Header results: **SPF pass** (for YMLP's envelope domain), **DKIM none**, **DMARC none** for `urinalysis.com`.
* Attribution to a person/actor is not possible from this infrastructure; any customer of the service could have sent it.

| | | |
|---|---|---|
| ![](images/11-relay-104.47.38.87.png) | ![](images/12-relay-104.47.42.76.png) | ![](images/13-relay-104.47.37.62.png) |
| ![](images/14-relay-104.47.41.43.png) | ![](images/15-email-header-spf-dkim.png) | ![](images/17-asn-ymlp.png) |

![Origin IP](images/16-ipintel-185.83.51.21.png)
![YMLP](images/18-ymlp-website.png)
![Flow](images/22-phishing-flow-diagram.png)

### 3.4 Finding C – Execution on `wrk-btun`

Searching for `invoice.zip` outside SMTP logs returns 5 events, **all from `wrk-btun`** (Sysmon ×2, Security, WinHostMon, WinRegistry):

| | |
|---|---|
| ![](images/23-invoice-zip-sourcetypes.png) | ![](images/24-invoice-zip-host-wrk-btun.png) |

![Sysmon events](images/25-sysmon-invoice-zip-events.png)

* `20:28:30` – Sysmon EC2 *File Create Time* for the extracted file.
* `20:28:55` – Sysmon EC1: `WINWORD.EXE /n "C:\Users\billy.tun\AppData\Local\Temp\Temp1_invoice.zip\invoice.doc" /o "u"` as `FROTHLY\billy.tun`.
* Registry: Word *reading locations* key records the same path → the user really opened the file.

![Winword cmdline](images/30-winword-commandline.png)
![Registry](images/28-word-registry-reading-location.png)

### 3.5 Finding D – Encoded PowerShell and Empire stager

At **20:29:08 PDT (2017-08-24T03:29:08Z)** Sysmon logs:

```
powershell -noP -sta -w 1 -enc WwBSAEUARgBdAC4AQQBTAFMA…
ParentImage:   C:\Windows\System32\wbem\WmiPrvSE.exe
CurrentDir:    c:\windows\system32\spool\drivers\x64\3\
User:          FROTHLY\billy.tun   (Integrity: Medium)
```
![Sysmon PS event](images/31-encoded-powershell-sysmon-event.png)

Decoded in CyberChef (*From Base64* → *Remove null bytes*):

| Behaviour | Detail |
|---|---|
| AMSI bypass | `[Ref].Assembly.GetType('…AmsiUtils')…SetValue($null,$true)` (`amsiInitFailed`) |
| Evasion | Mixed-case obfuscation, spoofed UA `Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko`, TLS validation callback = `$true` |
| Proxy | Uses default system proxy with default credentials |
| Crypto | RC4-like routine, key `389288edd78e8ea2f54946d3209b16b8`, 4-byte IV |
| C2 | `https://45.77.65.211:443` + `/login/process.php`, cookie `session=jknXpoa7pUA0lDB+nYiQvU9unHg=` |
| Execution | Download → decrypt → `IEX` (second stage in memory) |

![Decoded](images/32-cyberchef-decoded-stager.png)
![Attack flow](images/33-attack-flow-to-c2.png)

**Assessment:** behaviour and structure match **PowerShell Empire**. The parent `WmiPrvSE.exe` indicates the process was created through WMI (typical of Office macro launchers). Macro use is *inferred* from the wave-1 detection `O97M/Donoff` and the Word → PowerShell chain; the wave-2 `invoice.doc` itself was not analysed.

### 3.6 Finding E – Lateral movement over WMI

Query for PowerShell launched by `WmiPrvSE.exe -secured -Embedding` returns three hosts, all with the same encoded launcher:

| Time shown (PDT) | Host | User | PID / PPID |
|---|---|---|---|
| 20:29:08 | `wrk-btun` | `FROTHLY\billy.tun` | 4976 / 2240 |
| 20:55:13 | `wrk-klagerf` | `FROTHLY\service3` | 2936 / 3472 |
| 20:55:14 | `venus` | `FROTHLY\service3` | 2988 / 2140 |

![Three hosts](images/38-encoded-powershell-three-hosts.png)
![Same payload](images/39-cyberchef-decoded-lateral-payload.png)

Correlating `4624 (Logon_Type=3)` with Sysmon EC1 by logon session:

![Transaction](images/36-lateral-movement-transaction.png)

Session timeline on `wrk-klagerf` (logon ID `0xf9b47f`):

| Time shown (PDT) | UTC (08-24) | Event |
|---|---|---|
| 20:55:13 | 03:55:13 | 4624 network logon + 4672 special privileges – `FROTHLY\service3` |
| 20:55:13 | 03:55:13 | `conhost.exe`; `powershell -noP -sta -w 1 -enc` (parent `wmiprvse.exe -secured -Embedding`) |
| 21:00:30 | 04:00:30 | `ftp.exe -i -s:winsys32.dll` (4688) |
| 21:01:33 | 04:01:33 | `whoami.exe /user` (4688) |
| 21:02:54 | 04:02:54 | **4738** User account changed – target `WRK-KLAGERF\svcvnc`, subject `FROTHLY\service3` |

Also observed on both hosts: `schtasks.exe /Create /F /RU system …` (task name/action truncated in the screenshot).

![Session timeline](images/37-wrk-klagerf-session-timeline.png)

An additional search for the legitimate WMI host process on `wrk-klagerf` returns 11 events, with a second activity cluster later on 08-24/25 – worth triaging for continued access.

![WmiPrvSE klagerf](images/34-wmiprvse-activity-wrk-klagerf.png)

---

## 4. Consolidated timeline (UTC unless noted)

| Date / time | Event |
|---|---|
| 2017-08-05 11:15:49 *(Splunk display)* | `85.203.47.86` (ExpressVPN, `NaenaraBrowser` UA) fetches `/files/company_contacts.xlsx` from `www.froth.ly` |
| 2017-08-11 ≈03:24–03:25 | **Wave 1** "Invoice Doc" to 4 users – attachment stripped by gateway (`Trojan.ZVEJ-2`, `O97M/Donoff!rfn`) |
| 2017-08-24 03:27:14–03:27:33 | **Wave 2** "Invoice" + `invoice.zip` delivered to 4 users from `185.83.51.21` |
| 2017-08-24 03:28:30 | `invoice.zip` content written on `wrk-btun` |
| 2017-08-24 03:28:55 | `WINWORD.EXE` opens `Temp1_invoice.zip\invoice.doc` (billy.tun) |
| 2017-08-24 03:29:08 | Encoded PowerShell via `WmiPrvSE.exe` → Empire stager → C2 `45.77.65.211:443` |
| 2017-08-24 03:41:53 | Word writes *reading locations* registry value for the document |
| 2017-08-24 03:55:13–14 | `service3` network logons; WMI → PowerShell on `wrk-klagerf` and `venus` |
| 2017-08-24 04:00:30 | `ftp.exe -i -s:winsys32.dll` |
| 2017-08-24 04:01:33 | `whoami /user` |
| 2017-08-24 04:02:54 | Account change on `WRK-KLAGERF\svcvnc` (4738) |

**Key durations:** delivery → document opened ≈ **1 min 26 s** (btun); document opened → C2 launcher ≈ **13 s**; patient zero → lateral movement ≈ **26 min**.

---

## 5. MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Initial Access | **T1566.001** Spearphishing Attachment | `invoice.zip` to 4 recipients |
| Execution | **T1204.002** User Execution: Malicious File | User opened `invoice.doc` |
| Execution | **T1059.001** PowerShell | `powershell -noP -sta -w 1 -enc` |
| Execution / Lateral Movement | **T1047** WMI | Parent `WmiPrvSE.exe`; remote execution on 2 hosts |
| Defense Evasion | **T1562.001** Impair Defenses (AMSI bypass) | `amsiInitFailed` |
| Defense Evasion | **T1027** Obfuscated Files or Information | Base64 `-enc`, mixed-case code |
| Defense Evasion | **T1036** Masquerading | FTP script named `winsys32.dll` |
| Credential Access / Lateral Mvmt | **T1078.002** Valid Accounts: Domain | `FROTHLY\service3` (how it was obtained is unknown) |
| Discovery | **T1033** System Owner/User Discovery | `whoami /user` |
| Persistence | **T1053.005** Scheduled Task | `schtasks /Create /F /RU system` |
| Persistence *(possible)* | **T1098** Account Manipulation | 4738 on `svcvnc` |
| Command & Control | **T1071.001** Web Protocols; **T1573.001** Symmetric Cryptography | HTTPS to `45.77.65.211`, RC4-like layer |
| Command & Control | **T1105** Ingress Tool Transfer | Stage downloaded then `IEX` |
| Exfiltration *(possible, unconfirmed)* | **T1048** Exfiltration Over Alternative Protocol | `ftp.exe -i -s:` script |

---

## 6. Impact assessment

| Area | Assessment |
|---|---|
| Confidentiality | **High risk.** Three hosts under attacker control; FTP use suggests possible file transfer; contact list possibly exposed (Aug 5). |
| Integrity | **Medium/High.** SYSTEM-level scheduled tasks and a modified local account indicate persistence/config changes. |
| Availability | Low – no destructive activity observed. |
| Account compromise | `billy.tun` (session), `service3` (domain service account, reused across hosts), `svcvnc` (local). |
| Unknowns | Source of `service3` credentials, contents/destination of the FTP script, task names/actions, further hosts. |

---

## 7. Indicators of Compromise (IOCs)

### Network
| Indicator | Context | Action |
|---|---|---|
| `45.77.65.211` : 443 (`45.77.65.211.vultrusercontent.com`) | Empire C2 | **Block**, search 90+ days of proxy/firewall/DNS logs |
| `/login/process.php` | C2 URI | Detect |
| `185.83.51.21` / `smtp12.ymlpsvr.com` | Phishing origin (YMLP) | Block/quarantine mail from this relay for `urinalysis.com` |
| `85.203.47.86` | ExpressVPN exit, Naenara UA | Block / monitor |
| `104.47.37.62, 104.47.38.87, 104.47.41.43, 104.47.42.76` | Microsoft EOP relays | **Do NOT block** – delivery path only |

### E-mail
| Indicator | Value |
|---|---|
| Sender | `jsmith@urinalysis.com` ("Jim Smith") |
| Subjects | `Invoice`, `Invoice Doc` |
| Recipients | btun, fyodor, abungstein, klagerfield `@froth.ly` |

### Files & hashes
| Indicator | Value |
|---|---|
| `invoice.zip` (22,578 B) – MD5 (Splunk `attach_content_md5_hash`) | `20e368e2c9c6e91f24eeddd09369c4aa` |
| `invoice.zip` – MD5 noted in analyst diagram | `0fa0f1b660962d4a4d1cd6782a03db05` *(differs – verify against the sample)* |
| `invoice.doc` | `%LOCALAPPDATA%\Temp\Temp1_invoice.zip\invoice.doc` |
| `Malware Alert Text.txt` (wave 1, 256 B) | MD5 `6d1960c97244622748c5418f6033a3f4` (3 recipients), `9ae97433eb8f79073701a52dfb21fa31` (btun) |
| `winsys32.dll` | FTP command script (non-PE, masquerading name) |
| `C:\Windows\System32\spool\drivers\x64\3\` | Working directory of the first PowerShell |

### Host / behavioural
* `powershell -noP -sta -w 1 -enc …` with parent `WmiPrvSE.exe`
* `ftp.exe -i -s:winsys32.dll`
* `schtasks.exe /Create /F /RU system …`
* Cookie `session=jknXpoa7pUA0lDB+nYiQvU9unHg=`; key `389288edd78e8ea2f54946d3209b16b8`
* UA `Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko` from PowerShell WebClient

---

## 8. Response plan (recommended)

### 8.1 Containment (immediate)
1. **Isolate** `wrk-btun`, `wrk-klagerf`, `venus` from the network (EDR isolation / VLAN quarantine); keep them powered on to preserve memory.
2. **Block** `45.77.65.211` at firewall/proxy/DNS; block `185.83.51.21` and the sender `jsmith@urinalysis.com` on the mail gateway.
3. **Disable and reset `FROTHLY\service3`**, reset `billy.tun`, disable/reset `svcvnc`; revoke Kerberos tickets (double `krbtgt` reset if domain-wide compromise cannot be excluded).
4. **Purge** the wave-2 message (and any look-alike) from all mailboxes via content search; check for forwards.
5. Restrict remote WMI/DCOM and WinRM between workstations at the host firewall.

### 8.2 Investigation – close the open questions
* Capture memory + disk from the three hosts; recover the actual `invoice.doc`, examine macros, and confirm hashes.
* Identify the **content and destination** of `winsys32.dll` (FTP script), enumerate scheduled tasks created with `/RU system`, and review what changed on `svcvnc`.
* Determine **how `service3` credentials were obtained** (credential dumping on `wrk-btun`? weak/shared password?).
* Hunt enterprise-wide for the IOCs above and for any other `WmiPrvSE.exe → powershell.exe -enc` chains.
* Check HTTP status/bytes for the 2017-08-05 `company_contacts.xlsx` request and review the web server for other exposed files.

### 8.3 Eradication
* Remove malicious scheduled tasks, rogue/modified accounts and any dropped files; **rebuild** the three hosts from a known-good image rather than cleaning in place.
* Rotate all secrets that the compromised accounts could access (service credentials, shared passwords, API keys).

### 8.4 Recovery
* Return systems to production only after rebuild, patching and EDR/Sysmon verification; monitor for 30 days for C2 callbacks, `service3` logons and new WMI activity.

---

## 9. Detection & prevention recommendations (lessons learned)

| Area | Recommendation |
|---|---|
| E-mail | Block/sandbox **ZIP-contained Office documents**; enforce **DMARC/DKIM/SPF alignment** checks for inbound mail; treat mail relayed via bulk-mailer services with higher scrutiny; alert on repeat sender after a blocked attempt (wave 1 → wave 2 was 13 days apart). |
| Office | Block macros from the internet (Mark-of-the-Web), ASR rules: *block Office apps from creating child processes*, *block obfuscated scripts*. |
| PowerShell | Enable **Script Block / Module / Transcription logging**, Constrained Language Mode, AMSI integrity monitoring. |
| WMI | Alert on `WmiPrvSE.exe` spawning `powershell.exe`/`cmd.exe`; restrict remote WMI. |
| Identity | Remove interactive/remote privileges from `service3`; use gMSA, unique passwords, tiered admin model; alert on service accounts logging on to workstations (4624 type 3 + 4672). |
| Network | Egress filtering/TLS inspection; alert on PowerShell `WebClient` UA to rare external IPs; block FTP outbound. |
| Web | Remove `company_contacts.xlsx` from the public web root; add auth and monitor for downloads from anonymising VPNs. |
| Awareness | Targeted training for the four recipients; phishing-report button. |

### Suggested detections (Splunk SPL)

```spl
// Encoded PowerShell spawned through WMI
index=botsv2 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" EventCode=1
  ParentImage="*\\WmiPrvSE.exe" Image="*\\powershell.exe" CommandLine="*-enc*"
| table _time host user CommandLine ParentCommandLine
```
```spl
// Network logon followed by process creation in the same logon session (lateral movement)
index=botsv2
 (sourcetype=wineventlog* (EventCode=4624 Logon_Type=3))
 OR (sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" EventCode=1 ParentCommandLine!="*\\svchost.exe")
| eval login=mvindex(Logon_ID,1), session=lower(coalesce(login,LogonId))
| transaction session startswith=(EventCode=4624) mvlist=ParentImage
| search eventcount>1
| table _time dest session host Parent_Process Image CommandLine
```

---

## 10. Limitations & assumptions

* Data come from the public BOTS v2 dataset ([splunk/botsv2](https://github.com/splunk/botsv2)); the repository page could not be opened directly by my tooling, so its description above is taken from search-result excerpts of the upstream README.
* Analysis is based on the analyst's Splunk notebook and screenshots only; no raw logs, PCAP or malware samples were available to this report.
* Screenshot times use the Splunk UI zone (**PDT, UTC−7**); UTC conversion was validated against raw Sysmon `UtcTime` (`2017-08-24 03:29:08.720`). One e-mail table displays UTC+3.
* Macro execution, FTP exfiltration and a link between Finding A and the phishing campaign are **hypotheses**, not confirmed facts.
* IP geolocation/ASN data comes from third-party lookups and can be inaccurate.

---

## Appendix A – SPL queries used

```spl
index=botsv2 sourcetype=stream:http site="www.froth.ly" | stats count by http_user_agent | sort + count

index=botsv2 sourcetype=stream:http site="www.froth.ly" http_user_agent="<NaenaraBrowser UA>" | stats count by src_ip dest_ip
index=botsv2 sourcetype=stream:http site="www.froth.ly" http_user_agent="<NaenaraBrowser UA>" | stats count by host http_content_type
index=botsv2 sourcetype=stream:http site="www.froth.ly" http_user_agent="<NaenaraBrowser UA>"
  http_content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
| table _time, src_ip, dest_ip, http_content_type, uri_path, url

index=botsv2 sourcetype=stream:smtp "attach_filename{}"="invoice.zip"
| spath input=_raw path=src_ip output=src_ip
| spath input=_raw path=content{} output=email_content
| rex field=email_content "(?im)^To:\s*<?(?<receiver>[^>\r\n]+)>?"
| rex field=email_content "(?im)^From:\s*(?<sender>[^\r\n]+)"
| rex field=email_content "(?im)^Subject:\s*(?<subject>[^\r\n]+)"
| table _time src_ip sender receiver subject attach_filename{} attach_type{} attach_size{} attach_content_md5_hash{}

index=botsv2 sourcetype=stream:smtp sender="Jim Smith <jsmith@urinalysis.com>"
| table _time, receiver, sender, src_ip, subject, attach_filename{}, attach_type{}, attach_size{}, attach_content_md5_hash{}

index=botsv2 invoice.zip sourcetype!="stream:smtp"
index=botsv2 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" invoice.zip | table _time, Computer, User, EventCode, EventDescription
index=botsv2 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" host="wrk-btun" | reverse

index=botsv2 sourcetype="xmlwineventlog:microsoft-windows-sysmon/operational" ParentCommandLine="C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding"
| table _time user host ProcessId ParentProcessId CommandLine ParentCommandLine

index=botsv2 ((Logon_ID=0xf9b47f OR LogonId=0xf9b47f) host=wrk-klagerf)
| eval shortCL=substr(CommandLine,1,74) | eval shortPCL=substr(ParentCommandLine,1,74)
| table _time EventCode TaskCategory Account_Name Security_ID Process_Command_Line shortCL shortPCL
| sort + _time
```

## Appendix B – Evidence index

All 40 screenshots are in [`images/`](images/) and numbered in analysis order (01–08 web access, 09–22 phishing, 23–33 patient zero & Empire, 34–40 lateral movement and scope).
