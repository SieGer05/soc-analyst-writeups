# SOC101 — Phishing Email Alert

> **Rule name:** SOC101 - Phishing Mail Detected
>
> **Alert type:** Email-based (malicious attachment, potential macro malware)

---

## Executive Summary

On **August 29, 2020, 11:05 PM**, a suspicious email was detected, sent from **`info@nexoiberica.com`** to **`mark@letsdefend.io`** with the subject **`UPS Express`**. The sender domain does not correspond to UPS, making the email inherently suspicious. The email body is minimal: "Hi Mark, Check your UPS express packet details. Have a good day." It lacks expected shipment details such as tracking numbers, invoices, or formal company signatures.

The email contained a **ZIP attachment** with a macro-enabled Word document inside, named **`PTD-080120 ZGO-082920.doc`**, which was subsequently analyzed in a sandbox and submitted to VirusTotal.

**VirusTotal results:** 48/63 AV detections, tagged with `macros`, `auto-open`, `hide-app`.

**Hashes:**

* MD5: `21b3a9b03027779dc3070481a468b211`
* SHA-1: `6cbaadce0d5e96e9183d01363e26ea7fe8c6cc62`
* SHA-256: `7dc9821a27cbc29bddb4bb3c708aad0b24a82d9beb1a2df9caeabf7ea6bd8e06`

**Creation timestamp:** 2020-08-28 23:30:00 UTC.

The document attempts to connect to multiple suspicious URLs and IP addresses and contains **malicious macros** designed to download, write, and execute further payloads.

---

## Indicators of Compromise (IOCs)

* **Email details:**

  * Sender: `info@nexoiberica.com`
  * Recipient: `mark@letsdefend.io`
  * Subject: `UPS Express`
  * SMTP IP: `63.35.133.186`
  * Delivered to endpoint: `172.16.17.14` (Windows 10, hostname: MikeComputer)

* **Malicious attachment:**

  * Filename: `PTD-080120 ZGO-082920.doc`
  * MD5: `21b3a9b03027779dc3070481a468b211`
  * SHA-1: `6cbaadce0d5e96e9183d01363e26ea7fe8c6cc62`
  * SHA-256: `7dc9821a27cbc29bddb4bb3c708aad0b24a82d9beb1a2df9caeabf7ea6bd8e06`
  * Creation timestamp: `2020-08-28 23:30:00 UTC`
  * VirusTotal detection: 48/63

* **Contacted URLs / payload retrieval:**

  * `http://162.241.242.173:8080/1pI7ninv/`
  * `http://www.weblabor.com.br/avisos/QIU9/`
  * `http://qstride.com/img/0/`
  * `http://162.241.242.173:8080/z1GoVa/rVQZyam/HRDLnRHPaP8CAEsA8/5SdxrEXFzwv6AgpSQ/jMM2urJXfRFW/`
  * `http://viniciusrangel.com/experimental/VIhMh1/`
  * `http://westvac.com/wp-content/GOYx/`
  * `https://dc.services.visualstudio.com/v2/track`
  * `https://viewall.eu/cgi-bin/SbhZP9X/`
  * `http://tskgear.com/wp-content/uploads/2015/06/pz/`
  * `http://vermasiyaahi.com/cgi-bin/8/`

* **Malicious domains:**

  * `qstride.com`
  * `tskgear.com`
  * `vermasiyaahi.com`
  * `viewall.eu`
  * `viniciusrangel.com`

* **Malicious IPs:**

  * `3.140.13.188` (US)
  * `209.197.3.8` (US)
  * `3.130.204.160` (US)
  * `18.119.154.66` (US)
  * `162.241.242.173` (US)
  * `103.133.215.103` (IN)

* **Suspicious bundled file:**

  * Filename: `H3wkjv081x4co0vat.frm`
  * SHA-256: `faad58367c819c4459dbadcf36a5cc784de8327fbcbc43fe6767dfda4df5bf99`
  * Likely a malicious VBA payload.

* **Endpoint process activity:**

  * `rasser.exe` attempted POST to `http://67[.]68[.]210[.]95/HX8tpawYAxLaiFMTGa1/1dG3m5wmqVifrhsZXsG/`.

---

## Evidence & Artifacts Collected

1. Email header and source for forensic verification.
2. Suspicious attachment: `PTD-080120 ZGO-082920.doc`.
3. VirusTotal report confirming 48/63 detections.
4. Network connections to suspicious URLs and IPs.
5. Dropped/created files on the endpoint, including `H3wkjv081x4co0vat.frm`.
6. Powershell command sequences attempting to execute remote payloads.

---

## Timeline (reconstructed)

* **2020-08-28 23:30 UTC:** Malicious document created.
* **2020-08-29 10:32 PM:** Endpoint `172.16.17.14` downloads attachment; `rasser.exe` initiates POST request to malicious IP.
* **2020-08-29 11:05 PM:** Email delivered to recipient.
* **Attachment execution:** Powershell executed encoded commands attempting file download, execution, and registry modifications.
* **Investigation & containment:** Endpoint isolated, email deleted, IOCs collected.

---

## Analysis

* The phishing email impersonates UPS but originates from an unrelated domain.
* The attached Word document contains **malicious macros** with obfuscated code, base64 decoding, and auto-execution (`Auto_Open()` subroutine).
* Macros attempt persistence by modifying macro security settings, disabling alerts, and writing to Windows registry.
* Payloads downloaded and executed include .exe files from multiple suspicious IPs/domains.
* Observed behavior indicates **trojan-like activity**, potential lateral movement, and data exfiltration.
* The bundled `.frm` file represents a known VBA-based malware payload.
* Overall, the macros and execution patterns are consistent with **malicious phishing campaigns delivering malware**.

---

## Actions Taken (Containment / Eradication)

1. **Endpoint isolation:** Blocked further execution and network activity.
2. **Email deletion:** Removed the phishing email from the recipient's mailbox.
3. **Network blocking:** Added IPs and domains to firewall blocklists.
4. **Artifact preservation:** Collected malicious Word document, logs, and dropped files for further analysis.
5. **EDR/AV updates:** Updated detection rules for macro-enabled Word documents and known malicious VBA payloads.

---

## Recommendations & Remediation

1. **Endpoint protection:**

   * Restrict macro execution from untrusted Office documents.
   * Ensure Windows and Office patches are up to date.

2. **Network defense:**

   * Monitor and block requests to observed malicious IPs and domains.
   * Alert on suspicious Powershell activity and outbound HTTP requests from endpoints.

3. **Threat hunting:**

   * Search for activity tied to SHA-256 `7dc9821a27cbc29bddb4bb3c708aad0b24a82d9beb1a2df9caeabf7ea6bd8e06`.
   * Investigate historical connections to listed domains/IPs in the environment.

4. **Awareness training:**

   * Reinforce phishing identification skills.
   * Educate users on risks of opening unsolicited attachments and links.

5. **Detection engineering:**

   * Implement SIEM rules to detect suspicious Word macro execution.
   * Add YARA/EDR rules for `.frm` files associated with known VBA malware.

---

## MITRE ATT\&CK (examples)

* Initial Access: Spearphishing Attachment (T1566.001)
* Execution: Malicious Macro (T1204.002)
* Persistence: Registry Modification / Macro Auto-Execution (T1547.001)
* Command and Control: Web Protocols (T1071.001)
* Defense Evasion: Obfuscated Files or Information (T1027)
* Discovery: File and Directory Discovery (T1083)
* Impact: Data Manipulation / Exfiltration (T1565)

---

## Appendix — Observed Behaviors

* Execution of `Auto_Open()` macro.
* Powershell encoded command executed, attempting file download and registry changes.
* Multiple HTTP GET/POST requests to malicious IPs and domains.
* Creation and manipulation of local files, including `.frm` VBA payloads.

---

## Closing Notes

This incident highlights the dangers of phishing emails with malicious macro-enabled Word documents. Immediate containment and remediation actions, including endpoint isolation, macro restrictions, and network blocking, are essential to prevent infection and propagation of trojan payloads.