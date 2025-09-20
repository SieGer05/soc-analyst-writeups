# SOC282 — Phishing Alert — Deceptive Mail Detected

> **Owner:** SOC Analyst
> 
> **Rule name:** SOC282 - Phishing Alert - Deceptive Mail Detected
> 
> **Severity:** Medium
> 
> **Alert type:** Exchanged (phishing/malicious email detected in mail flow)
> 
> **Alert generated:** **May 13, 2024 — 09:22 AM**

---

## Executive summary

On **May 13, 2024** a SIEM rule (SOC282) triggered for a suspicious e-mail with subject **"Free Coffee Voucher"** sent from `free@coffeeshooop.com` to `Felix@letsdefend.io`. The message contained a link and a ZIP attachment named similarly to a free coffee offer. The attached binary (`Coffee.exe`) was extracted and uploaded to VirusTotal where it was flagged as malicious (58/72 AV engines) and associated with obfuscation and RAT behavior. Endpoint telemetry shows the user `Felix` downloaded and executed the binary; the process attempted outbound connections to `37.120.233.226:3451`, identified as a C2 (AsyncRAT). The endpoint executed a series of reconnaissance commands (via `cmd.exe`) following execution. The email was delivered and later deleted from the mailbox. Immediate containment actions were taken on the endpoint.

---

## Indicators of Compromise (IOCs)

- **From / To / Subject**
    
    - From: `free@coffeeshooop.com`
        
    - To: `Felix@letsdefend.io`
        
    - Subject: `Free Coffee Voucher`
        
- **SMTP server (originating IP):** `103.80.134.63`
    
- **Malicious URL / Attachment**
    
    - `https://files-ld.s3.us-east-2.amazonaws.com/59cbd215-76ea-434d-93ca-4d6aec3bac98-free-coffee.zip`
        
    - Downloaded ZIP contained `Coffee.exe` (observed filename)
        
- **File hashes (binary / Coffee.exe)**
    
    - MD5: `961d8e0f1ec3c196499bfcbd0a9d19fa`
        
    - SHA-1: `88b7f13c633260a463127ce2ba6fbe38137e856a`
        
    - SHA-256: `cd903ad2211cf7d166646d75e57fb866000f4a3b870b5ec759929be2fd81d334`
        
- **Binary compilation timestamp (as reported):** 2022-04-01 11:47:30 UTC
    
- **Observed C2 / remote IP:** `37.120.233.226` (destination port 3451)
    
- **Endpoint (victim) IP / host**
    
    - Host: `Felix` (device)
        
    - IP: `172.16.20.151`
        
- **VirusTotal / detection summary**
    
    - Detection ratio: **58 / 72** AV engines flagged the sample as malicious
        
    - Behavioral tags: obfuscated; indicators consistent with RAT behavior
        

---

## Evidence & artifacts collected

1. SIEM alert message and metadata (rule SOC282): timestamp, sender, recipient, subject. (Alert generated: **May 13, 2024 — 09:22 AM**)
    
2. Mail headers and SMTP relay logs showing origin IP `103.80.134.63` and delivery status.
    
3. Attachment/URL: `59cbd215-76ea-434d-93ca-4d6aec3bac98-free-coffee.zip` and extracted `Coffee.exe` binary.
    
4. VirusTotal analysis and detection summary for the uploaded binary (58/72 detections; obfuscated; behavioral analysis indicating RAT-like activity).
    
5. Endpoint telemetry from Felix's Windows 10 host:
    
    - Process execution: `C:\Users\Felix\Downloads\Coffee.exe` executed on **May 13, 2024 — 13:00:38** (PID: 6697)
        
    - Image hash: `CD903AD2211CF7D166646D75E57FB866000F4A3B870B5EC759929BE2FD81D334` (SHA-256 uppercased)
        
    - Network connection from the host to `37.120.233.226:3451` at **May 13, 2024 — 13:01:48**
        
    - Browser activity: visited the S3 URL at **May 13, 2024 — 12:59:44** via Chrome
        
    - Post-execution command activity: multiple spawned `cmd.exe` invocations running reconnaissance and enumeration commands (see section below).
        
6. Threat intelligence correlation: `37.120.233.226` mapped to AsyncRAT C2 in TI sources (behavioral match: RAT callbacks, data exfiltration patterns).
    

---

## Timeline (reconstructed)

- **May 13, 2024 — 09:22 AM**: SIEM rule SOC282 triggered for e-mail `Free Coffee Voucher` (sender: `free@coffeeshooop.com`).
    
- **May 13, 2024 — 12:59:44**: `Felix` (172.16.20.151) visited the S3 download URL in Chrome. The ZIP `...-free-coffee.zip` was requested and downloaded.
    
- **May 13, 2024 — 13:00:38**: `Coffee.exe` executed on Felix's Windows 10 host (process PID 6697).
    
- **May 13, 2024 — 13:01:48**: Outbound network connection attempt observed from the host to `37.120.233.226:3451` (presumed C2 callback).
    
- **May 13, 2024 — 13:01:xx**: Host spawned `cmd.exe` processes executing enumeration commands (systeminfo, hostname, net user, tasklist /svc, ipconfig /all, route print, wmic logicaldisk ...), consistent with initial attacker reconnaissance.
    
- **May 13, 2024 — (after detection)**: E-mail removed/deleted from recipient mailbox; containment actions applied to endpoint.
    

---

## Analysis

- The e-mail contains classic phishing indicators: use of enticing keywords ("Free"), urgency/pressure language ("offer expires soon"), a suspicious external URL hosted on an S3 bucket, and an attachment with a ZIP containing an executable.
    
- The extracted binary (`Coffee.exe`) exhibits strong malicious indicators:
    
    - High VirusTotal detection rate (58/72).
        
    - Binary imports `mscoree.dll` which indicates a .NET executable (managed runtime); many commodity RATs are delivered as .NET binaries and often obfuscated.
        
    - Behavioral telemetry shows the sample creates/deletes files and modifies registry keys — consistent with RATs or persistent agents.
        
    - Observed outbound C2 traffic to `37.120.233.226:3451` — correlated to AsyncRAT in threat intelligence.
        
- Post-execution activity on the endpoint shows immediate reconnaissance (systeminfo, hostname, local users, disk list, running processes/services, network config, routing table) — typical early-stage attacker behaviour to profile the host and network for follow-up actions.
    
- Based on the timeline and artifacts, there is high confidence this is a successful phishing-to-malware chain that resulted in a remote-access trojan being executed and contacting a C2 server.
    

---

## Actions taken (Containment / Eradication)

1. **Mailbox action:** The malicious e-mail was removed from the recipient mailbox to prevent further clicks or re-delivery.
    
2. **Endpoint containment:** Felix's device was immediately isolated from the network (quarantine) to prevent further C2 communication and lateral movement.
    
3. **Process termination:** The `Coffee.exe` process and spawned malicious child processes (where possible) were terminated.
    
4. **Network blocking:** Outbound IP `37.120.233.226` and origin SMTP `103.80.134.63` were added to block lists at the perimeter firewall/IDS and mail gateway (temporary block pending TI confirmation).
    
5. **Artifact collection:** Collected memory image, disk copy of `Coffee.exe` (preserve original file), process listing, network connection logs, browser history, and relevant Windows event logs for forensic analysis and potential law enforcement.
    
6. **AV/EDR scan and remediation:** Performed full AV/EDR scans on the host; quarantined and removed identified malicious files; restored modified registries if safe to do so from backups/snapshots.
    

---

## Recommendations & Remediation (next steps)

1. **For the infected host (Felix):**
    
    - Keep the host isolated until full forensic triage is complete.
        
    - Create forensic images (memory + disk) and perform root cause analysis on a forensic workstation.
        
    - Rebuild the host if persistence or unknown backdoors are suspected; if rebuild, ensure credentials that were used on the host are rotated prior to rejoining the network.
        
    - Reset passwords for accounts that logged into the host and any shared service accounts used from the host.
        
2. **Network & Perimeter:**
    
    - Block `37.120.233.226` and other related C2 infrastructure at perimeter firewalls/IDS/IPS.
        
    - Block or mark the originating SMTP server `103.80.134.63` and the S3 URL pattern at the mail gateway and web proxy.
        
3. **E-mail security:**
    
    - Add sender `free@coffeeshooop.com` and the sending domain to quarantine/blacklist rules pending investigation.
        
    - Strengthen mail filters to flag keywords and suspicious links; enable sandboxing of attachments where available.
        
4. **Threat Hunting & TI:**
    
    - Hunt for other hosts communicating with `37.120.233.226` or downloading the same S3 URL across the environment.
        
    - Query logs for other recipients of `free@coffeeshooop.com` and similar S3 URLs.
        
    - Upload indicators to internal threat intel platform and share with trusted TI partners.
        
5. **User awareness & communication:**
    
    - Notify all users about the phishing campaign, providing indicators and guidance (do not click suspicious links, how to report emails).
        
    - Provide targeted training to Felix and users who clicked similar messages.
        
6. **Detection & Controls:**
    
    - Create or tune detection rules for: execution of unsigned binaries from user Downloads folders, suspicious process network connections to port 3451, rapid `cmd.exe` invocation patterns running enumeration commands, and known AsyncRAT characteristics.
        
    - Ensure EDR policies log command-line arguments and collect process memory for triage.
        
7. **Logging & Retention:**
    
    - Preserve SIEM, mail gateway, web proxy, EDR, and firewall logs covering the interval before, during, and after the incident for at least 90 days (or per policy) for investigations.
        

---

## MITRE ATT&CK (examples)

- Initial Access: Phishing (T1566)
    
- Execution: User Execution (T1204)
    
- Persistence: Registry modification (T1547) — observed registry changes
    
- Command and Control: Application Layer Protocol / Custom (T1071) — outbound C2 to custom port 3451
    
- Discovery: System Information Discovery (T1082), Account Discovery (T1087), Network Configuration Discovery (T1016)
    

---

## Appendix — Observed command activity (examples)

Commands observed executed via `cmd.exe` after `Coffee.exe` run:

```
cmd.exe
cmd.exe /c systeminfo
cmd.exe /c hostname
cmd.exe /c wmic logicaldisk get caption,description,...
cmd.exe /c net user
cmd.exe /c tasklist /svc
cmd.exe /c ipconfig /all
cmd.exe /c route print
```

These commands match typical attacker reconnaissance to profile the host and the network.

---

## Closing notes

This incident demonstrates a successful phishing-to-RAT compromise. Immediate containment and evidence preservation were performed. Follow the remediation steps listed above; prioritize the forensic analysis of the infected host to determine scope of access, lateral movement potential, and data exfiltration.

If you want, I can also generate a concise one-page incident report or a timeline CSV for import into your case management system.