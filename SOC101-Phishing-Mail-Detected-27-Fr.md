# SOC101 — Alerte Email de Phishing - ID: 27

> **Nom de la règle :** SOC101 - Détection de Mail de Phishing
>
> **Type d'alerte :** Basée sur l'e-mail (lien malveillant, tentative d'exploitation potentielle)

---

## Résumé Exécutif

Le **29 octobre 2020 à 19:25**, un e-mail suspect a été détecté, envoyé depuis **`ndt@zol.co.zw`** à **`susie@letsdefend.io`** avec pour objet **`UPS Your Packages Status Has Changed`**. Bien que le domaine `zol.co.zw` soit associé à un fournisseur d'accès légitime au Zimbabwe, le nom de l'expéditeur `ndt` ne correspond à aucun service officiel UPS. L'e-mail tente de créer un sentiment d'urgence en indiquant un changement de statut de colis et utilise une identité incohérente (Veterans United Home Loans) dans le corps du message.

L'e-mail contient un lien vers un domaine suspect, conçu pour inciter l'utilisateur à cliquer et potentiellement exécuter une charge utile malveillante.

**URL suspecte :** `https://hredoybangladesh.com/content/docs/wvoiha4vd1aqty/`

**Détection VirusTotal :** 11/98 moteurs ont signalé l'URL comme malveillante (Malware/Phishing).

**IP SMTP :** 146.56.209.252 (Chine, semble propre sur VirusTotal)

**Poste du destinataire :** 172.16.17.5 (Windows 10, nom d'hôte : SusieHost)

Aucune pièce jointe n'a été exécutée ou ouverte par l'utilisateur.

---

## Indicateurs de Compromission (IOC)

* **Détails de l'e-mail :**

  * Expéditeur : `ndt@zol.co.zw`
  * Destinataire : `susie@letsdefend.io`
  * Objet : `UPS Your Packages Status Has Changed`
  * IP SMTP : 146.56.209.252 (Chine)
  * Livré sur le poste : 172.16.17.5

* **Lien suspect :**

  * URL : `https://hredoybangladesh.com/content/docs/wvoiha4vd1aqty/`
  * Détection VirusTotal : 11/98
  * Cisco Talos Intelligence : signalé comme suspect

* **Comportement observé dans le sandbox (ANYRUN) :**

  * Processus : `msdt.exe` (Outil de Diagnostic Microsoft Support)
  * Déclenché immédiatement après la visite du lien
  * Ligne de commande : `NetworkDiagnostics (-path …\networking -ep NetworkDiagnosticsWeb)`
  * Création d'un fichier temporaire : `NDF3987.tmp`
  * Consultation des paramètres du registre (certificats + IE)
  * Dépose d'exécutable dans le répertoire user\temp
  * Tentative de modification du registre
  * Connexion à l'IP : 209.197.3.8 (ASN : STACKPATH-CDN, suspect/malveillant)

* **Livraison de l'e-mail et interaction utilisateur :**

  * L'e-mail a été livré.
  * L'utilisateur n'a **pas** cliqué sur le lien ou ouvert la charge utile.

---

## Preuves & Artéfacts Collectés

1. En-tête et source de l'e-mail.
2. URL suspecte (`hredoybangladesh.com`).
3. Journaux d'analyse sandbox de ANYRUN.
4. Vérification des journaux du poste (aucune interaction avec le lien).
5. Journaux réseau montrant des tentatives de connexion à 209.197.3.8.

---

## Chronologie (reconstituée)

* **29/10/2020 19:25 :** E-mail de phishing livré.
* **29/10/2020 19:30 :** E-mail inspecté ; URL analysée dans le sandbox.
* **Observation sandbox :** La visite du lien déclenche `msdt.exe`, création de fichiers temporaires, consultation du registre et tentative de dépôt de charge utile.
* **Vérification du poste :** 172.16.17.5 montre aucune interaction utilisateur avec le lien.
* **Confinement :** E-mail supprimé de la boîte de réception ; poste sécurisé.

---

## Analyse

* L'e-mail de phishing tente d'usurper l'identité de UPS mais utilise un domaine non lié.
* Le corps de l'e-mail mentionne Veterans United Home Loans, créant un décalage de contexte et levant un drapeau rouge.
* L'urgence pour cliquer sur le lien est une technique classique de manipulation psychologique.
* L'URL mène à un domaine suspect et déclenche une possible exploitation MSDT (similaire à Follina) dans le sandbox, démontrant un risque d'exécution de code à distance.
* Aucune interaction utilisateur empêche toute compromission.
* Tentatives de connexion au réseau vers 209.197.3.8 confirment l'intention malveillante.
* Dans l'ensemble, il s'agit d'une **détection positive réelle**.

---

## Actions Entreprises (Confinement / Éradication)

1. **Suppression de l'e-mail :** E-mail de phishing retiré de la boîte du destinataire.
2. **Vérification du poste :** Aucune interaction avec le lien ; aucune exécution observée.
3. **Surveillance réseau :** IP 209.197.3.8 bloquée dans le pare-feu et SIEM.
4. **Préservation des artéfacts :** En-tête de l'e-mail et rapports sandbox collectés.

---

## Recommandations & Remédiation

1. **Sensibilisation des utilisateurs :**

   * Renforcer la reconnaissance des e-mails de phishing et des liens suspects.
   * Conseiller de ne pas cliquer sur des liens non sollicités même si l'e-mail semble légitime.

2. **Protection des postes :**

   * Assurer que Windows et les correctifs de sécurité sont à jour.
   * Surveiller MSDT et autres LOLBIN connus pour exécutions suspectes.

3. **Défense réseau :**

   * Bloquer les IPs/domaine malveillants connus.
   * Alerter sur les connexions HTTP sortantes vers des sites suspects.

4. **Ingénierie de détection :**

   * Implémenter des règles SIEM pour détecter les modèles de liens suspects dans les e-mails.
   * Surveiller l'exécution du processus MSDT initiée via navigateur ou documents Office.

---

## MITRE ATT\&CK (exemples)

* Accès Initial : Lien de spearphishing (T1566.002)
* Exécution : Exécution par l'utilisateur via lien de phishing (T1204.002)
* Exécution : Exploitation pour exécution client (T1203)
* Commande et Contrôle : Protocoles Web (T1071.001)
* Évasion de Défense : Déguisement/Masquage (T1036)

---

## Annexe — Comportements Observés

* Visite de l'URL de phishing déclenchant `msdt.exe` (Outil de Diagnostic Microsoft Support).
* Création de fichiers temporaires et consultation du registre.
* Tentative d'exécution de charge utile (abus de LOLBIN, similaire à Follina).
* Connexion sortante vers IP malveillante 209.197.3.8.
* Absence d'interaction de l'utilisateur empêchant toute compromission.

---

## Notes de Clôture

Cet incident souligne le risque persistant des e-mails de phishing exploitant la confiance et l'urgence, combiné à une exploitation potentielle MSDT. La mise en quarantaine immédiate, la sensibilisation des utilisateurs et la surveillance des processus et activités réseau suspectes sont essentielles pour prévenir toute compromission.
