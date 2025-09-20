# Alerte Malware — Fichier Excel Malveillant Détecté

> **Nom de la règle :** Alerte Malware - Fichier Excel Malveillant Détecté
> **Type d’alerte :** Basée sur un fichier (document Excel avec macros et exploit)

---

## Résumé exécutif

Un fichier suspect nommé **`ORDER SHEET & SPEC.xlsm`** a été extrait de l’archive `ORDER_SHEET_SPEC.zip` présente sur un hôte Linux. Le fichier a été soumis à VirusTotal pour analyse, où il a obtenu **47/66 détections**, le signalant comme malveillant. Le fichier Excel exploite des **macros** et la vulnérabilité **CVE-2017-11882** afin de télécharger et exécuter une charge utile distante. L’enquête a montré que le document tente de récupérer un exécutable (`Podaliri4.exe`) depuis un domaine brésilien compromis (`multiwaretecnologia[.]com[.]br`) et communique avec un domaine DNS dynamique (`wealthybillionaire[.]ddns[.]net`). Le malware dépose également d’autres fichiers, dont une image **EMF (image1.emf)** malveillante. Le fichier a été identifié comme **Trojan.GenericKD.36266294** par Bitdefender. Le comportement malveillant inclut des requêtes HTTP, le dépôt de fichiers et l’exécution de binaires externes.

---

## Indicateurs de compromission (IoCs)

* **Fichier (document Excel avec macros)**

  * Nom : `ORDER SHEET & SPEC.xlsm`
  * MD5 : `7ccf88c0bbe3b29bf19d877c4596a8d4`
  * SHA-1 : `23f0506d857d38c3cd5354b80afc725b5f034744`
  * SHA-256 : `7bcd31bd41686c32663c7cabf42b18c50399e3b3b4533fc2ff002d9f2e058813`
  * Horodatage de compilation : `2020-02-01 18:28:07 UTC`
  * Première soumission VT : `2021-01-28 14:07:33 UTC`

* **URLs / Charges utiles malveillantes**

  * `https://multiwaretecnologia[.]com[.]br/js/Podaliri4[.]exe`

* **Domaines malveillants**

  * `wealthybillionaire[.]ddns[.]net` (enregistré via No-IP / Vitalwerks Internet Solutions)

* **IPs observées**

  * `204.79.197.203`
  * `209.197.3.8`

* **Fichier déposé (image EMF)**

  * Chemin : `xl/media/image1.emf`
  * SHA-256 : `979dde2aed02f077c16ae53546c6df9eed40e8386d6db6fc36aee9f966d2cb82`
  * Détecté comme malveillant

* **Résumé des détections AV**

  * Ratio de détection : **47/66**
  * Exemple : Bitdefender — `Trojan.GenericKD.36266294`

---

## Preuves & artefacts collectés

1. **Fichier suspect :** `ORDER SHEET & SPEC.xlsm` extrait de l’archive ZIP.
2. **Analyse VirusTotal :** 47/66 moteurs AV ont signalé le fichier ; tags incluant *macros*, *exploit*, *CVE-2017-11882*, *exe-pattern*.
3. **Activité de la charge utile :** Requête HTTP GET vers `multiwaretecnologia[.]com[.]br/js/Podaliri4.exe`.
4. **Infrastructure réseau :** Communication avec `wealthybillionaire[.]ddns[.]net`, IPs `204.79.197.203` et `209.197.3.8`.
5. **Comportement de dépôt de fichiers :** 34 fichiers regroupés, 26 déposés ; inclut `image1.emf` détecté comme malveillant.

---

## Chronologie (reconstituée)

* **Extraction du fichier :** `ORDER_SHEET_SPEC.zip` décompressé, révélant `ORDER SHEET & SPEC.xlsm`.
* **Étape d’analyse :** Fichier haché (SHA-256 : `7bcd31bd...e058813`) et soumis à VirusTotal.
* **Résultats VT :** Taux élevé de détection (47/66) — identifié comme malveillant.
* **Comportement à l’exécution (sandbox) :**

  * Macros malveillantes / exploit déclenché (CVE-2017-11882).
  * Tentative de téléchargement de `Podaliri4.exe`.
  * Contact avec le domaine dynamique `wealthybillionaire[.]ddns[.]net`.
  * Dépôt d’un fichier EMF malveillant (`image1.emf`) avec d’autres fichiers.

---

## Analyse

* Le fichier Excel malveillant est armé de macros et exploite CVE-2017-11882 (Equation Editor) pour exécuter du code arbitraire.
* Il télécharge et tente d’exécuter `Podaliri4.exe` depuis un domaine compromis. Ce comportement correspond à un **dropper** classique.
* Le domaine dynamique (`wealthybillionaire.ddns.net`) indique l’utilisation de services DNS gratuits pour la persistance et l’infrastructure C2.
* Le fichier EMF déposé (`image1.emf`) est également malveillant — les images intégrées peuvent être utilisées pour préparer des charges secondaires ou masquer du code.
* Le taux de détection élevé et la première observation en 2021 confirment qu’il s’agit d’un **échantillon connu de malware** encore actif.

---

## Actions entreprises (Confinement / Éradication)

1. **Quarantaine :** Isolement du fichier malveillant.
2. **Blocage réseau :** Blocage des domaines et IPs (`multiwaretecnologia[.]com[.]br`, `wealthybillionaire[.]ddns[.]net`, `204.79.197.203`, `209.197.3.8`).
3. **Collecte d’artefacts :** Conservation du fichier Excel, de l’EMF déposé et des journaux réseau.
4. **Corrélation TI :** Vérification des IoCs avec les sources de Threat Intel, recoupement confirmé.
5. **Réponse EDR/AV :** Mise à jour des règles pour bloquer les fichiers `.xlsm` contenant des macros non approuvées.

---

## Recommandations & Remédiation

1. **Protection des postes :**

   * Désactiver ou restreindre l’exécution de macros dans Office.
   * Appliquer tous les correctifs Office, en particulier CVE-2017-11882.

2. **Défense réseau :**

   * Surveiller et bloquer les requêtes vers `multiwaretecnologia[.]com[.]br` et `wealthybillionaire[.]ddns[.]net`.
   * Détecter les connexions réseau initiées par Office ou des téléchargements exécutables.

3. **Threat hunting :**

   * Rechercher l’activité liée au hash SHA-256 `7bcd31bd...e058813` et au fichier `image1.emf`.
   * Vérifier tout contact antérieur avec les domaines/IPs listés.

4. **Sensibilisation :**

   * Former les utilisateurs sur les risques des fichiers avec macros.
   * Mettre en avant les dangers des pièces jointes douteuses.

5. **Détection avancée :**

   * Créer des règles SIEM pour repérer l’exécution de `.xlsm` avec macros.
   * Ajouter des règles YARA/EDR pour détecter les charges malveillantes EMF.

---

## MITRE ATT\&CK (exemples)

* Initial Access : Spearphishing Attachment (T1566.001)
* Execution : Malicious Macro (T1204.002)
* Exploitation for Client Execution : CVE-2017-11882 (T1203)
* Persistence : Office Application Startup (T1137)
* Command and Control : Application Layer Protocol (T1071)
* Defense Evasion : Obfuscated/Encrypted File (T1027)
* Discovery : File and Directory Discovery (T1083)

---

## Annexe — Comportements observés

* L’exécution du fichier déclenche les macros et l’exploit.

* Requête HTTP GET :

  ```
  GET https://multiwaretecnologia[.]com[.]br/js/Podaliri4[.]exe
  ```

* Dépôt d’un fichier EMF utilisé comme charge malveillante supplémentaire.

---

## Conclusion

Cet incident illustre les risques liés aux documents Office avec macros exploitant des vulnérabilités connues (CVE-2017-11882). Le fichier Excel agit comme un dropper, téléchargeant d’autres malwares depuis une infrastructure compromise. Des mesures de confinement immédiates et une remédiation rapide sont nécessaires : désactivation des macros, mise à jour d’Office et blocage des infrastructures malveillantes.
