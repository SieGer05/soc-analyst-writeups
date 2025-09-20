# SOC282 — Alerte Phishing — Courriel Trompeur Détecté

> **Propriétaire :** Analyste SOC
>
> **Nom de la règle :** SOC282 - Alerte Phishing - Courriel Trompeur Détecté
>
> **Gravité :** Moyenne
>
> **Type d’alerte :** Échange (courriel de phishing/malveillant détecté dans le flux mail)
>
> **Date de génération de l’alerte :** **13 mai 2024 — 09:22 AM**

---

## Résumé exécutif

Le **13 mai 2024**, une règle SIEM (SOC282) s’est déclenchée pour un courriel suspect ayant pour objet **"Free Coffee Voucher"**, envoyé de `free@coffeeshooop.com` à `Felix@letsdefend.io`. Le message contenait un lien et une pièce jointe ZIP se présentant comme une offre de café gratuit. Le binaire attaché (`Coffee.exe`) a été extrait et soumis à VirusTotal, où il a été signalé comme malveillant (58/72 moteurs AV) avec des indicateurs d’obfuscation et de comportement RAT. La télémétrie de l’endpoint montre que l’utilisateur `Felix` a téléchargé et exécuté le binaire ; le processus a tenté des connexions sortantes vers `37.120.233.226:3451`, identifié comme un serveur C2 (AsyncRAT). L’endpoint a exécuté une série de commandes de reconnaissance (via `cmd.exe`) après exécution. Le courriel a été livré puis supprimé de la boîte aux lettres. Des actions de confinement immédiates ont été appliquées sur l’endpoint.

---

## Indicateurs de compromission (IOCs)

* **Expéditeur / Destinataire / Objet**

  * From : `free@coffeeshooop.com`
  * To : `Felix@letsdefend.io`
  * Sujet : `Free Coffee Voucher`

* **Serveur SMTP (IP source) :** `103.80.134.63`

* **URL / Pièce jointe malveillante**

  * `https://files-ld.s3.us-east-2.amazonaws.com/59cbd215-76ea-434d-93ca-4d6aec3bac98-free-coffee.zip`
  * Le ZIP téléchargé contenait `Coffee.exe`

* **Empreintes du fichier (Coffee.exe)**

  * MD5 : `961d8e0f1ec3c196499bfcbd0a9d19fa`
  * SHA-1 : `88b7f13c633260a463127ce2ba6fbe38137e856a`
  * SHA-256 : `cd903ad2211cf7d166646d75e57fb866000f4a3b870b5ec759929be2fd81d334`

* **Horodatage de compilation du binaire :** 01 avril 2022 — 11:47:30 UTC

* **C2 / IP distante observée :** `37.120.233.226` (port destination 3451)

* **Endpoint (victime)**

  * Hôte : `Felix`
  * IP : `172.16.20.151`

* **VirusTotal / Résumé détection**

  * Ratio : **58 / 72** moteurs AV
  * Tags comportementaux : obfuscation ; comportement RAT

---

## Preuves & artefacts collectés

1. Message et métadonnées de l’alerte SIEM (SOC282) : horodatage, expéditeur, destinataire, sujet.
2. En-têtes mail et journaux SMTP montrant l’IP source `103.80.134.63` et le statut de livraison.
3. Pièce jointe/URL : `...free-coffee.zip` et binaire extrait `Coffee.exe`.
4. Analyse VirusTotal (58/72 détections ; obfuscation ; comportement RAT).
5. Télémétrie endpoint de l’hôte Windows 10 de Felix :

   * Exécution du processus `Coffee.exe` le **13 mai 2024 — 13:00:38** (PID : 6697)
   * Connexion sortante vers `37.120.233.226:3451` le **13 mai 2024 — 13:01:48**
   * Activité navigateur : téléchargement du ZIP via Chrome à **12:59:44**
   * Commandes exécutées via `cmd.exe` pour reconnaissance système et réseau.
6. Corrélation TI : `37.120.233.226` identifié comme C2 AsyncRAT.

---

## Chronologie (reconstituée)

* **09:22** : Déclenchement alerte SOC282 pour le mail "Free Coffee Voucher".
* **12:59:44** : Téléchargement du ZIP via Chrome.
* **13:00:38** : Exécution de `Coffee.exe` (PID 6697).
* **13:01:48** : Connexion sortante vers `37.120.233.226:3451`.
* **13:01\:xx** : Exécution de commandes de reconnaissance via `cmd.exe`.
* **Après détection** : Courriel supprimé ; confinement appliqué.

---

## Analyse

* Courriel présentant des indicateurs classiques de phishing : mot-clé alléchant ("Free"), lien S3 suspect, pièce jointe ZIP contenant un exécutable.
* `Coffee.exe` fortement malveillant :

  * Détection VirusTotal élevée (58/72).
  * Exécutable .NET (import `mscoree.dll`), typique des RATs obfusqués.
  * Télémétrie : création/suppression de fichiers, modification de registre.
  * Trafic sortant C2 AsyncRAT (`37.120.233.226:3451`).
* Activité post-exécution : reconnaissance système/réseau.
* Conclusion : chaîne phishing → exécution RAT réussie.

---

## Actions entreprises (Confinement / Éradication)

1. **Courriel** : suppression du mail malveillant.
2. **Endpoint** : isolement du poste de Felix.
3. **Processus** : terminaison de `Coffee.exe` et de ses processus enfants.
4. **Blocage réseau** : IP `37.120.233.226` et SMTP `103.80.134.63` bloqués.
5. **Collecte d’artefacts** : image mémoire, copie disque de `Coffee.exe`, logs réseau et système.
6. **Scan AV/EDR** : quarantaines, suppression fichiers, restauration registre.

---

## Recommandations & Remédiation

* **Hôte infecté (Felix)** : rester isolé, collecte forensique, reconstruction si nécessaire, réinitialisation des mots de passe.
* **Réseau/Périmètre** : blocage des IOC (IP, domaine, SMTP, URL).
* **Sécurité mail** : mise en quarantaine expéditeur/domaines ; filtrage renforcé.
* **Threat hunting** : recherche d’autres hôtes/contact IOC ; partage TI.
* **Sensibilisation** : communication aux utilisateurs ; formation ciblée.
* **Détection/Contrôles** : règles SIEM/EDR pour exécutions suspectes, connexions vers port 3451, schémas AsyncRAT.
* **Journalisation** : conservation logs SIEM, proxy, EDR, firewall ≥90 jours.

---

## MITRE ATT\&CK (exemples)

* Initial Access : Phishing (T1566)
* Execution : User Execution (T1204)
* Persistence : Modification du registre (T1547)
* Command & Control : Protocole applicatif personnalisé (T1071)
* Discovery : Découverte infos système (T1082), comptes (T1087), configuration réseau (T1016)

---

## Annexe — Commandes observées

```
cmd.exe /c systeminfo
cmd.exe /c hostname
cmd.exe /c wmic logicaldisk get caption,description,...
cmd.exe /c net user
cmd.exe /c tasklist /svc
cmd.exe /c ipconfig /all
cmd.exe /c route print
```

---

## Conclusion

Incident illustrant un phishing menant à l’exécution d’un RAT (AsyncRAT). Containment et collecte d’artefacts réalisés. Étapes de remédiation à suivre (forensic complet, rotation des credentials, blocage IOC).