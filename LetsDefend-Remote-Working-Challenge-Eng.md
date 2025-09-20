# Malware Alert — Malicious Excel File Detected

> **Rule name:** Malware Alert - Malicious Excel File Detected
>
> **Alert type:** File-based (macro-enabled Excel document with exploit)

---

## Executive summary

A suspicious file named **`ORDER SHEET & SPEC.xlsm`** was extracted from `ORDER_SHEET_SPEC.zip` located on a Linux host. The file was uploaded to VirusTotal for analysis, where it received **47/66 detections**, flagged as malicious. The Excel file leverages **macros** and the well-known **CVE-2017-11882** exploit to download and execute a remote payload. Further investigation shows the document attempts to retrieve an executable (`Podaliri4.exe`) from a compromised Brazilian domain (`multiwaretecnologia[.]com[.]br`) and communicates with a dynamic DNS domain (`wealthybillionaire[.]ddns[.]net`). The malware also drops additional files, including a malicious **EMF (image1.emf)** file. The file was identified as **Trojan.GenericKD.36266294** by Bitdefender. The malicious behavior includes HTTP requests, file dropping, and execution of external binaries.

---

## Indicators of Compromise (IOCs)

* **File (Excel macro-enabled document)**

  * Filename: `ORDER SHEET & SPEC.xlsm`
  * MD5: `7ccf88c0bbe3b29bf19d877c4596a8d4`
  * SHA-1: `23f0506d857d38c3cd5354b80afc725b5f034744`
  * SHA-256: `7bcd31bd41686c32663c7cabf42b18c50399e3b3b4533fc2ff002d9f2e058813`
  * Compilation timestamp: `2020-02-01 18:28:07 UTC`
  * First VT submission: `2021-01-28 14:07:33 UTC`

* **Malicious URLs / Payloads**

  * `https://multiwaretecnologia[.]com[.]br/js/Podaliri4[.]exe`

* **Malicious domains**

  * `wealthybillionaire[.]ddns[.]net` (registered with No-IP / Vitalwerks Internet Solutions)

* **Observed IPs**

  * `204.79.197.203`
  * `209.197.3.8`

* **Dropped file (EMF image)**

  * Path: `xl/media/image1.emf`
  * SHA-256: `979dde2aed02f077c16ae53546c6df9eed40e8386d6db6fc36aee9f966d2cb82`
  * Detected as malicious

* **AV detection summary**

  * Detection ratio: **47/66**
  * Example: Bitdefender — `Trojan.GenericKD.36266294`

---

## Evidence & artifacts collected

1. **Suspicious file:** `ORDER SHEET & SPEC.xlsm` extracted from ZIP archive.
2. **VirusTotal analysis:** 47/66 AV engines flagged the file; tags include *macros*, *exploit*, *CVE-2017-11882*, *exe-pattern*.
3. **Payload activity:** HTTP GET request to `multiwaretecnologia[.]com[.]br/js/Podaliri4.exe`.
4. **Network infrastructure:** Communication with `wealthybillionaire[.]ddns[.]net`, IPs `204.79.197.203` and `209.197.3.8`.
5. **File dropping behavior:** 34 bundled files, 26 dropped; includes `image1.emf` flagged as malicious.

---

## Timeline (reconstructed)

* **File extraction:** `ORDER_SHEET_SPEC.zip` unzipped, revealing `ORDER SHEET & SPEC.xlsm`.
* **Analysis step:** File hashed (SHA-256: `7bcd31bd...e058813`) and uploaded to VirusTotal.
* **VirusTotal results:** High detection rate (47/66) — tagged as malicious.
* **Execution behavior (sandbox analysis):**

  * Malicious macros / exploit triggered (CVE-2017-11882).
  * Download attempt of external payload `Podaliri4.exe`.
  * Contact with dynamic DNS `wealthybillionaire[.]ddns[.]net`.
  * Dropped malicious EMF (`image1.emf`) alongside additional files.

---

## Analysis

* The malicious Excel file is weaponized with macros and exploits CVE-2017-11882 (Microsoft Equation Editor vulnerability) to execute arbitrary code.
* It downloads and attempts to execute `Podaliri4.exe` from a compromised domain. Such behavior is consistent with common **dropper malware**.
* The dynamic DNS domain (`wealthybillionaire.ddns.net`) suggests attacker use of free dynamic DNS services for persistence and flexible C2 infrastructure.
* Dropped EMF file (`image1.emf`) is also malicious — embedded images can be used for staging secondary payloads or obfuscation.
* The relatively high detection rate and historic first-seen date (2021) confirm this is a **well-known malware sample** still active in the wild.

---

## Actions taken (Containment / Eradication)

1. **Quarantine:** Isolated the malicious file from execution environments.
2. **Network blocking:** Blocked domains and IPs (`multiwaretecnologia[.]com[.]br`, `wealthybillionaire[.]ddns[.]net`, `204.79.197.203`, `209.197.3.8`).
3. **Artifact collection:** Preserved malicious Excel file, dropped EMF, and network logs for forensic analysis.
4. **Threat intelligence correlation:** Cross-referenced IOCs with existing TI sources; confirmed overlap with known malicious campaigns.
5. **EDR/AV response:** Updated detection rules to block `.xlsm` files containing macros from untrusted sources.

---

## Recommendations & Remediation (next steps)

1. **Endpoint protection:**

   * Disable or restrict Office macros execution from untrusted documents.
   * Ensure all Microsoft Office patches are applied, specifically addressing CVE-2017-11882.

2. **Network defense:**

   * Monitor and block requests to `multiwaretecnologia[.]com[.]br` and `wealthybillionaire[.]ddns[.]net`.
   * Alert on Office applications spawning network connections or executable downloads.

3. **Threat hunting:**

   * Search for activity tied to SHA-256 hash `7bcd31bd...e058813` and dropped `image1.emf`.
   * Investigate any prior contact with the listed domains/IPs across the environment.

4. **Awareness training:**

   * Reinforce user training on phishing and malicious attachments.
   * Highlight risks of opening macro-enabled files received via email.

5. **Detection engineering:**

   * Create SIEM rules to detect suspicious `.xlsm` execution with macro activity.
   * Add YARA/EDR rules to detect EMF-based malicious payloads.

---

## MITRE ATT\&CK (examples)

* Initial Access: Spearphishing Attachment (T1566.001)
* Execution: Malicious Macro (T1204.002)
* Exploitation for Client Execution: CVE-2017-11882 (T1203)
* Persistence: Office Application Startup (T1137)
* Command and Control: Application Layer Protocol (T1071)
* Defense Evasion: Obfuscated/Encrypted File (T1027)
* Discovery: File and Directory Discovery (T1083)

---

## Appendix — Observed behaviors

* File execution triggered Office macro and exploit code.
* HTTP GET request:

  ```
  GET https://multiwaretecnologia[.]com[.]br/js/Podaliri4[.]exe
  ```
* Dropped EMF file used as additional malicious payload.

---

## Closing notes

This incident highlights the risks posed by macro-enabled Office documents exploiting known vulnerabilities (CVE-2017-11882). The malicious Excel file functions as a dropper, pulling down additional malware from compromised infrastructure. Immediate containment and remediation actions are required, with emphasis on disabling macros, patching Office applications, and blocking malicious infrastructure.
