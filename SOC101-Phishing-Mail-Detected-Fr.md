# SOC101 — Alerte Email de Phishing

> **Nom de la règle :** SOC101 - Email de Phishing Détecté
>
> **Type d'alerte :** Basée sur l'email (pièce jointe malveillante, potentiel malware par macro)

---

## Résumé Exécutif

Le **29 août 2020 à 23:05**, un email suspect a été détecté, envoyé depuis **`info@nexoiberica.com`** vers **`mark@letsdefend.io`** avec le sujet **`UPS Express`**. Le domaine de l'expéditeur ne correspond pas à UPS, rendant l'email intrinsèquement suspect. Le corps de l'email est minimal : "Hi Mark, Check your UPS express packet details. Have a good day." Il ne contient pas les informations attendues comme numéro de suivi, facture ou signature officielle.

L'email contenait une **pièce jointe ZIP** avec un document Word macro activé à l'intérieur, nommé **`PTD-080120 ZGO-082920.doc`**, qui a été analysé en sandbox et soumis à VirusTotal.

**Résultats VirusTotal :** 48/63 détections AV, étiqueté avec `macros`, `auto-open`, `hide-app`.

**Hashes :**

* MD5: `21b3a9b03027779dc3070481a468b211`
* SHA-1: `6cbaadce0d5e96e9183d01363e26ea7fe8c6cc62`
* SHA-256: `7dc9821a27cbc29bddb4bb3c708aad0b24a82d9beb1a2df9caeabf7ea6bd8e06`

**Date de création :** 28 août 2020, 23:30 UTC.

Le document tente de se connecter à plusieurs URLs et adresses IP suspectes et contient des **macros malveillantes** conçues pour télécharger, écrire et exécuter d'autres charges utiles.

---

## Indicateurs de Compromission (IOCs)

* **Détails de l'email :**

  * Expéditeur : `info@nexoiberica.com`
  * Destinataire : `mark@letsdefend.io`
  * Sujet : `UPS Express`
  * IP SMTP : `63.35.133.186`
  * Livré sur endpoint : `172.16.17.14` (Windows 10, hostname : MikeComputer)

* **Pièce jointe malveillante :**

  * Nom : `PTD-080120 ZGO-082920.doc`
  * MD5 : `21b3a9b03027779dc3070481a468b211`
  * SHA-1 : `6cbaadce0d5e96e9183d01363e26ea7fe8c6cc62`
  * SHA-256 : `7dc9821a27cbc29bddb4bb3c708aad0b24a82d9beb1a2df9caeabf7ea6bd8e06`
  * Date de création : `28 août 2020 23:30 UTC`
  * Détection VirusTotal : 48/63

* **URLs contactées / récupération de payload :**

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

* **Domaines malveillants :**

  * `qstride.com`
  * `tskgear.com`
  * `vermasiyaahi.com`
  * `viewall.eu`
  * `viniciusrangel.com`

* **IPs malveillantes :**

  * `3.140.13.188` (US)
  * `209.197.3.8` (US)
  * `3.130.204.160` (US)
  * `18.119.154.66` (US)
  * `162.241.242.173` (US)
  * `103.133.215.103` (IN)

* **Fichier suspect inclus :**

  * Nom : `H3wkjv081x4co0vat.frm`
  * SHA-256 : `faad58367c819c4459dbadcf36a5cc784de8327fbcbc43fe6767dfda4df5bf99`
  * Probablement un payload VBA malveillant.

* **Activité du processus sur endpoint :**

  * `rasser.exe` a tenté un POST vers `http://67[.]68[.]210[.]95/HX8tpawYAxLaiFMTGa1/1dG3m5wmqVifrhsZXsG/`.

---

## Preuves & Artefacts Collectés

1. En-têtes et source de l'email pour vérification.
2. Pièce jointe suspecte : `PTD-080120 ZGO-082920.doc`.
3. Rapport VirusTotal confirmant 48/63 détections.
4. Connexions réseau vers URLs et IPs suspectes.
5. Fichiers créés ou modifiés sur l'endpoint, y compris `H3wkjv081x4co0vat.frm`.
6. Séquences de commandes Powershell tentant d'exécuter des payloads distants.

---

## Chronologie (reconstituée)

* **28 août 2020 23:30 UTC :** Création du document malveillant.
* **29 août 2020 22:32 :** Endpoint `172.16.17.14` télécharge la pièce jointe ; `rasser.exe` initie un POST vers l'IP malveillante.
* **29 août 2020 23:05 :** Email livré au destinataire.
* **Exécution de la pièce jointe :** Commande Powershell exécutée, tentant le téléchargement, l'exécution et la modification du registre.
* **Investigation & confinement :** Endpoint isolé, email supprimé, IOCs collectés.

---

## Analyse

* L'email de phishing imite UPS mais provient d'un domaine non lié.
* Le document Word contient des **macros malveillantes** avec code obfusqué, décodage base64 et exécution automatique (`Auto_Open()`).
* Les macros tentent la persistance via la modification de la sécurité des macros, la désactivation des alertes et l'écriture dans le registre Windows.
* Les payloads téléchargés et exécutés incluent des fichiers .exe depuis plusieurs IPs/domaines suspects.
* Le fichier `.frm` inclus représente un payload VBA connu.
* Ces comportements sont cohérents avec des activités de **trojan**, mouvements latéraux et exfiltration de données.
* Les macros et les patterns d'exécution confirment qu'il s'agit d'une **campagne de phishing malveillante**.

---

## Actions Entreprises (Confinement / Éradication)

1. **Isolation de l'endpoint :** Blocage de l'exécution et de l'activité réseau.
2. **Suppression de l'email :** Email de phishing retiré de la boîte du destinataire.
3. **Blocage réseau :** Ajout des IPs et domaines aux listes de blocage du firewall.
4. **Préservation des artefacts :** Collection du document Word, des logs et des fichiers créés.
5. **Mise à jour EDR/AV :** Règles de détection pour documents Word macro activés et payloads VBA connus.

---

## Recommandations & Remédiation

1. **Protection des endpoints :**

   * Restreindre l'exécution des macros sur documents Office non fiables.
   * Maintenir Windows et Office à jour.

2. **Défense réseau :**

   * Surveiller et bloquer les requêtes vers les IPs et domaines malveillants.
   * Alerter sur les activités Powershell suspectes et requêtes HTTP sortantes.

3. **Chasse aux menaces :**

   * Rechercher l'activité liée au SHA-256 `7dc9821a27cbc29bddb4bb3c708aad0b24a82d9beb1a2df9caeabf7ea6bd8e06`.
   * Investiguer les connexions historiques vers les domaines/IPs listés.

4. **Sensibilisation :**

   * Renforcer la formation des utilisateurs sur l'identification du phishing.
   * Eduquer sur les risques d'ouverture de pièces jointes ou liens non sollicités.

5. **Ingénierie de détection :**

   * Implémenter des règles SIEM pour détecter l'exécution de macros Word suspectes.
   * Ajouter des règles YARA/EDR pour fichiers `.frm` associés à des malwares VBA connus.

---

## MITRE ATT\&CK (exemples)

* Accès Initial : Pièce jointe Spearphishing (T1566.001)
* Exécution : Macro malveillante (T1204.002)
* Persistance : Modification du registre / Exécution automatique des macros (T1547.001)
* Command & Control : Protocoles Web (T1071.001)
* Évasion de Défense : Fichiers ou informations obfusqués (T1027)
* Découverte : Découverte de fichiers et répertoires (T1083)
* Impact : Manipulation / Exfiltration de données (T1565)

---

## Annexe — Comportements Observés

* Exécution de la macro `Auto_Open()`.
* Commande Powershell encodée exécutée pour télécharger et modifier le registre.
* Multiples requêtes HTTP GET/POST vers des IPs et domaines malveillants.
* Création et manipulation de fichiers locaux, y compris payloads `.frm` VBA.

---

## Notes de Clôture

Cet incident souligne les risques liés aux emails de phishing contenant des documents Word macro activés. Les actions de confinement et de remédiation immédiates, incluant l'isolation des endpoints, la restriction des macros et le blocage réseau, sont essentielles pour prévenir l'infection et la propagation de payloads trojans.
