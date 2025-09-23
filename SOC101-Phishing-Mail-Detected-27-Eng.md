# SOC101 — Phishing Email Alert - ID: 27

> **Rule name:** SOC102 - Phishing Mail Detected
>
> **Alert type:** Email-based (malicious link, potential exploitation attempt)

---

## Executive Summary

On **October 29, 2020, 07:25 PM**, a suspicious email was detected, sent from **`ndt@zol.co.zw`** to **`susie@letsdefend.io`** with the subject **`UPS Your Packages Status Has Changed`**. While the domain `zol.co.zw` is associated with a legitimate ISP in Zimbabwe, the sender name `ndt` does not indicate UPS or any official service. The email attempts to create urgency by claiming a package status change and uses a mismatched identity (Veterans United Home Loans) in the body.

The email contains a link to a suspicious domain, designed to trick the user into clicking and potentially executing a malicious payload.

**Suspicious URL:** `https[:]//hredoybangladesh[.]com/content/docs/wvoiha4vd1aqty/`

**VirusTotal URL detection:** 11/98 engines flagged it as malicious (Malware/Phishing).

**SMTP IP:** 146.56.209.252 (China, appears clean on VirusTotal)

**Recipient endpoint:** 172.16.17.5 (Windows 10, hostname: SusieHost)

No attachment was executed or opened by the user.

---

## Indicators of Compromise (IOCs)

* **Email details:**

  * Sender: `ndt@zol.co.zw`
  * Recipient: `susie@letsdefend.io`
  * Subject: `UPS Your Packages Status Has Changed`
  * SMTP IP: 146.56.209.252 (China)
  * Delivered to endpoint: 172.16.17.5

* **Suspicious link:**

  * URL: `https://hredoybangladesh.com/content/docs/wvoiha4vd1aqty/`
  * VirusTotal detection: 11/98
  * Cisco Talos Intelligence: flagged as suspicious

* **Observed behavior in sandbox (ANYRUN):**

  * Process: `msdt.exe` (Microsoft Support Diagnostic Tool)
  * Triggered immediately after visiting link
  * Command line: `NetworkDiagnostics (-path …\networking -ep NetworkDiagnosticsWeb)`
  * Created temporary answer file: `NDF3987.tmp`
  * Queried registry settings (certificates + IE)
  * Dropped executable in user\temp directory
  * Attempted registry modifications
  * Connected to IP: 209.197.3.8 (ASN: STACKPATH-CDN, suspicious/malicious)

* **Email delivery and user interaction:**

  * Email was delivered.
  * User did **not** click the link or open any payload.

---

## Evidence & Artifacts Collected

1. Email header and source.
2. Suspicious URL (`hredoybangladesh.com`).
3. Sandbox analysis logs from ANYRUN.
4. Endpoint host log verification (no interaction with link).
5. Network logs showing attempted connections to 209.197.3.8.

---

## Timeline (reconstructed)

* **2020-10-29 07:25 PM:** Phishing email delivered.
* **2020-10-29 07:30 PM:** Email inspected; URL analyzed in sandbox.
* **Sandbox observation:** Visiting URL triggers `msdt.exe`, creates temp files, queries registry, attempts to drop payload.
* **Endpoint check:** 172.16.17.5 shows no user interaction with link.
* **Containment:** Email deleted from mailbox; endpoint secured.

---

## Analysis

* Phishing email attempts to impersonate UPS but uses unrelated sender domain.
* Email body references Veterans United Home Loans, creating a context mismatch and raising suspicion.
* Urgent deadline to click the link is a classic social engineering tactic.
* URL leads to a suspicious domain and triggers potential MSDT exploit (similar to Follina) in sandbox, demonstrating risk of remote code execution.
* No interaction by the user prevented any compromise.
* Network connection attempts to 209.197.3.8 further confirm malicious intent.
* Overall, this is a **true positive** phishing detection.

---

## Actions Taken (Containment / Eradication)

1. **Email deletion:** Removed phishing email from recipient mailbox.
2. **Endpoint verification:** Confirmed no link clicked; no execution observed.
3. **Network monitoring:** IP 209.197.3.8 blocked in firewall and SIEM.
4. **Artifact preservation:** Collected email header and sandbox reports.

---

## Recommendations & Remediation

1. **User awareness:**

   * Reinforce phishing identification and suspicious link recognition.
   * Advise against clicking unsolicited links even if email seems legitimate.

2. **Endpoint protection:**

   * Ensure Windows updates and security patches are applied.
   * Monitor MSDT and other known LOLBINs for suspicious execution.

3. **Network defense:**

   * Block known malicious IPs/domains.
   * Alert on outbound HTTP connections to suspicious sites.

4. **Detection engineering:**

   * Implement SIEM rules for suspicious URL patterns in emails.
   * Monitor MSDT process execution initiated via web browsers or Office documents.

---

## MITRE ATT\&CK (examples)

* Initial Access: Spearphishing Link (T1566.002)
* Execution: User Execution via Phishing Link (T1204.002)
* Execution: Exploitation for Client Execution (T1203)
* Command and Control: Web Protocols (T1071.001)
* Defense Evasion: Masquerading (T1036)

---

## Appendix — Observed Behaviors

* Visiting phishing URL triggers `msdt.exe` (Microsoft Support Diagnostic Tool).
* Creation of temporary files and registry queries.
* Attempted payload execution (LOLBIN abuse, similar to Follina).
* Outbound connection to malicious IP 209.197.3.8.
* No user interaction on endpoint prevented compromise.

---

## Closing Notes

This incident underscores the persistent risk of phishing emails exploiting trust and urgency, combined with potential MSDT exploitation. Immediate containment, user awareness, and monitoring of suspicious processes and network activity are critical to prevent compromise.
