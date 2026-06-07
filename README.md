# LAB-6-Analyse-statique-d-un-APK-avec-MobSF-dans-la-VM-Mobexler

# Rapport d'Analyse Statique — Application F-Droid

## Métadonnées du rapport

- **Date d'exécution :** 17 mai 2026
- **Analyste responsable :** Malika
- **Fichier examiné :** F-Droid.apk — SHA-256 : `985f5181d48bb6bafd54083a048b391271e0ab28385881cc41294fb01a222762`
- **Version de l'application :** 1.23.2 (code interne : 1023052)
- **Identifiant de paquet :** `org.fdroid.fdroid`
- **Plateforme d'analyse :** MobSF v4.5.0
- **Indice de sécurité obtenu :** 62/100 — Niveau de risque faible (Grade A)
- **Traceurs publicitaires identifiés :** 1 sur 432 (ACRA — outil de rapport de plantage)

---

## Synthèse générale

L'examen statique de F-Droid version 1.23.2 positionne cette application dans une catégorie de risque modéré à faible, avec un score global de 62 sur 100. Plusieurs points de vigilance ont été mis en évidence : la politique réseau autorise des échanges non chiffrés vers l'ensemble des domaines, l'application accepte les certificats installés manuellement par l'utilisateur, et sa signature repose sur SHA-1, un algorithme cryptographiquement compromis. S'y ajoutent des composants accessibles sans contrôle d'accès, l'emploi de fonctions de hachage obsolètes (MD5, SHA-1) et le recours à un générateur d'aléatoire insuffisamment robuste. Ces constats, courants dans les gestionnaires de paquets open-source, appellent des corrections dans les prochaines versions.

---

## Catalogue des vulnérabilités identifiées

### 1. Politique réseau permissive — trafic HTTP non chiffré

- **Criticité :** Élevée
- **Référence MASVS :** MSTG-NETWORK-2
- **Description :** Le fichier de configuration réseau de base (`network_security_config.xml`) ne pose aucune restriction sur le trafic HTTP, autorisant des échanges en clair vers tout domaine sans distinction. Cette permissivité ouvre la voie à des attaques par interception de flux (Man-in-the-Middle).
- **Indicateur :** Règle réseau n°1 — la configuration de base autorise le trafic non chiffré sans restriction de domaine.
- **Conséquences potentielles :** Écoute du trafic applicatif, vol de données transitant en clair, injection de contenu frauduleux dans les réponses HTTP.
- **Correction recommandée :** Appliquer `android:cleartextTrafficPermitted="false"` à la configuration globale, en définissant des exceptions explicites uniquement pour les domaines fonctionnellement indispensables.

---

### 2. Confiance accordée aux certificats installés par l'utilisateur

- **Criticité :** Élevée
- **Référence MASVS :** MSTG-NETWORK-3
- **Description :** La configuration réseau de base intègre les certificats ajoutés manuellement dans son magasin de confiance. Un attaquant disposant d'un accès physique à l'appareil pourrait installer un certificat frauduleux et déchiffrer le trafic TLS de l'application.
- **Indicateur :** Règle n°3 — la configuration de base inclut les certificats utilisateur dans sa chaîne de confiance.
- **Conséquences potentielles :** Interception et manipulation des sessions TLS, possibilité de substitution d'APK lors des téléchargements.
- **Correction recommandée :** Limiter la confiance aux seuls certificats système via `<trust-anchors><certificates src="system"/></trust-anchors>`, et activer l'épinglage de certificats sur les points d'accès sensibles.

---

### 3. Signature basée sur SHA-1 — exposition à la faille Janus

- **Criticité :** Moyenne
- **Référence MASVS :** MSTG-CODE-1
- **Description :** L'APK utilise le schéma de signature v1 (JAR Signing) reposant sur SHA-1, un algorithme pour lequel des attaques par collision ont été démontrées. Sur Android 5.0 à 8.0, ce schéma expose l'application à la vulnérabilité Janus. Même associé aux schémas v2/v3, le schéma v1 reste problématique sur Android 5.0 à 7.0.
- **Indicateur :** Analyse du certificat — présence du schéma de signature v1 avec l'algorithme SHA1withRSA.
- **Conséquences potentielles :** Injection de code arbitraire dans l'APK sans invalidation de la signature (CVE-2017-13156).
- **Correction recommandée :** Adopter exclusivement les schémas v2/v3/v4, remplacer SHA-1 par SHA-256, et envisager de porter le `minSdk` à 28 ou supérieur pour se passer du schéma v1.

---

### 4. Version Android minimale trop ancienne

- **Criticité :** Élevée
- **Référence MASVS :** MSTG-PLATFORM-1
- **Description :** Le `minSdk` est défini à 23, correspondant à Android 6.0, une version hors support de sécurité depuis plusieurs années et affectée par de nombreuses failles non corrigées.
- **Indicateur :** Analyse du manifeste — l'application peut s'installer sur Android 6.0–6.0.1 (minSdk=23), versions sans correctifs de sécurité actifs.
- **Conséquences potentielles :** Exposition des utilisateurs sur d'anciennes versions à des vulnérabilités système documentées et non patchées.
- **Correction recommandée :** Hausser le `minSdk` à 29 (Android 10) au minimum, seuil en dessous duquel la couverture de sécurité de Google est insuffisante.

---

### 5. Composants Activity exportés sans restriction d'accès

- **Criticité :** Moyenne
- **Référence MASVS :** MSTG-PLATFORM-3
- **Description :** Plusieurs composants `Activity` déclarés avec `android:exported=true` ne sont protégés par aucune permission, les rendant invocables par n'importe quelle application installée sur le même appareil.
- **Indicateur :** Analyse du manifeste — composants concernés :
  - `org.fdroid.fdroid.panic.PanicPreferencesActivity`
  - `org.fdroid.fdroid.panic.PanicResponderActivity`
  - `org.fdroid.fdroid.views.repos.AddRepoActivity`
  - `org.fdroid.fdroid.views.AppDetailsActivity`
  - `org.fdroid.fdroid.views.main.MainActivity`
- **Conséquences potentielles :** Une application tierce malveillante pourrait déclencher ces composants, ajouter des dépôts non autorisés ou perturber le fonctionnement normal de F-Droid.
- **Correction recommandée :** Associer une permission personnalisée à chaque composant sensible, ou basculer à `exported=false` pour ceux ne nécessitant pas d'accessibilité externe.

---

### 6. Primitives cryptographiques dépréciées (MD5, SHA-1)

- **Criticité :** Moyenne
- **Référence MASVS :** MSTG-CRYPTO-4
- **Description :** Des appels à MD5 et SHA-1 apparaissent dans plusieurs modules du code source. Ces algorithmes sont considérés comme insuffisants pour tout usage lié à l'intégrité ou à la sécurité.
- **Indicateur :** Analyse de code — présence dans `kellinwood/security/zipsigner/ZipSigner.java` et `org/fdroid/index/IndexUtils.java` pour MD5 ; dans `kellinwood/security/zipsigner/ZipSigner.java` pour SHA-1.
- **Conséquences potentielles :** Risque de falsification de l'intégrité des fichiers dont la vérification repose sur ces empreintes.
- **Correction recommandée :** Migrer vers SHA-256 ou SHA-3 pour l'ensemble des opérations de hachage et de vérification d'intégrité.

---

### 7. Générateur de nombres aléatoires non cryptographique

- **Criticité :** Moyenne
- **Référence MASVS :** MSTG-CRYPTO-6
- **Description :** Plusieurs modules emploient `java.util.Random`, un générateur pseudo-aléatoire non conçu pour des usages cryptographiques, à la place de `java.security.SecureRandom`.
- **Indicateur :** Analyse de code — occurrences dans `javax/jmdns/impl/DNSRecord.java`, `javax/jmdns/impl/JmDNSImpl.java`, `org/fdroid/fdroid/FDroidApp.java`, entre autres.
- **Conséquences potentielles :** Prévisibilité des valeurs produites, pouvant compromettre la robustesse des identifiants, jetons ou nonces générés.
- **Correction recommandée :** Substituer `java.util.Random` par `java.security.SecureRandom` dans tous les contextes à caractère sécuritaire.

---

## Observations complémentaires

- **Sauvegarde ADB autorisée** (`android:allowBackup=true`) : le contenu applicatif est extractible via USB par tout utilisateur ayant activé le mode débogage (MASVS MSTG-STORAGE-1).
- **Fichiers temporaires** : certains composants génèrent des fichiers temporaires ; des données sensibles ne doivent en aucun cas y être stockées (CWE-276).
- **Accès au stockage externe** : des opérations de lecture/écriture sur le stockage externe permettent à d'autres applications d'accéder aux données concernées (CWE-276).
- **Journaux potentiellement verbeux** : plusieurs modules émettent des traces pouvant contenir des informations sensibles (CWE-532, MSTG-STORAGE-3).
- **Accès au presse-papiers** : `org/fdroid/fdroid/Utils.java` écrit dans le presse-papiers système, partagé entre toutes les applications (MSTG-STORAGE-10).
- **Valeurs codées en dur** : des chaînes potentiellement sensibles sont présentes en dur dans le code source (CWE-312).
- **Adresses IP exposées** : des adresses IP apparaissent directement dans le code (CWE-200).
- **Masquage d'icône** : `org/fdroid/fdroid/panic/HidingManager.java` peut dissimuler l'icône de l'application — comportement intentionnel lié à la fonctionnalité Panic de F-Droid, mais méritant d'être documenté.
- **Détection d'environnement** : des vérifications de `Build.FINGERPRINT`, `Build.MANUFACTURER` et `Debug.isDebuggerConnected()` sont présentes dans les fichiers DEX — attendues dans un gestionnaire de paquets, mais à documenter explicitement.
- **Bibliothèques natives non durcies** : les bibliothèques `.so` analysées ne bénéficient pas de la fortification compilateur (`-D_FORTIFY_SOURCE=2`).
- **Certificat de signature** : émis au nom de Ciaran Gultnieks, valable jusqu'au 8 décembre 2037 ; algorithme de hachage SHA-1 (voir point n°3).

---

## Plan d'action recommandé

1. **Désactiver le trafic HTTP non chiffré** : appliquer `cleartextTrafficPermitted="false"` globalement et documenter toute exception nécessaire.
2. **Augmenter le SDK minimum à 29** : abandonner la compatibilité avec Android 6.0 pour réduire la surface d'attaque.
3. **Passer à la signature v3/v4 uniquement** : retirer le schéma v1 basé sur SHA-1 pour neutraliser la vulnérabilité Janus.
4. **Contrôler l'accès aux composants exportés** : assigner des permissions ou désactiver l'export des activités non destinées à un accès externe.
5. **Moderniser les fonctions cryptographiques** : remplacer MD5 et SHA-1 par SHA-256 ou supérieur, et adopter `SecureRandom` en lieu et place de `Random`.
6. **Désactiver la sauvegarde automatique** : passer `allowBackup` à `false` ou définir des règles de sauvegarde granulaires.
7. **Auditer les données codées en dur** : identifier et supprimer ou externaliser toute information sensible intégrée en dur dans le code.

---

## Annexes techniques

### A. Permissions à risque élevé déclarées

| Permission Android | Usage associé |
|---|---|
| `BLUETOOTH_CONNECT` | Établissement de connexions avec des appareils Bluetooth jumelés |
| `BLUETOOTH_SCAN` | Découverte et appairage Bluetooth |
| `READ_EXTERNAL_STORAGE` | Lecture de fichiers sur le stockage partagé |
| `WRITE_EXTERNAL_STORAGE` | Écriture de fichiers sur le stockage partagé |
| `MANAGE_EXTERNAL_STORAGE` | Accès étendu au stockage externe (contournement du scoped storage) |
| `WRITE_SETTINGS` | Modification de paramètres système globaux |
| `REQUEST_INSTALL_PACKAGES` | Déclenchement d'installations de paquets |
| `POST_NOTIFICATIONS` | Envoi de notifications à l'utilisateur |
| `CAMERA` | Accès au module caméra |
| `ACCESS_COARSE_LOCATION` | Obtention de la position approximative via le réseau |

### B. Composants exposés à des applications tierces

| Type | Nom complet du composant |
|---|---|
| Activity | `org.fdroid.fdroid.panic.PanicPreferencesActivity` |
| Activity | `org.fdroid.fdroid.panic.PanicResponderActivity` |
| Activity | `org.fdroid.fdroid.views.repos.AddRepoActivity` |
| Activity | `org.fdroid.fdroid.views.AppDetailsActivity` |
| Activity | `org.fdroid.fdroid.views.main.MainActivity` |
| Service | `androidx.work.impl.background.systemjob.SystemJobService` (protégé par `BIND_JOB_SERVICE`) |
| Receiver | `androidx.work.impl.diagnostics.DiagnosticsReceiver` (protégé par `DUMP`) |
| Receiver | `androidx.profileinstaller.ProfileInstallReceiver` (protégé par `DUMP`) |

### C. Points de terminaison réseau répertoriés

| Domaine | Localisation géographique |
|---|---|
| `fdroid.link` | Pays-Bas (Amsterdam) |
| `f-droid.org` / `www.f-droid.org` | Allemagne (Gunzenhausen) |
| `github.com` | États-Unis (San Francisco) |
| `githubusercontent.com` | États-Unis |
| `gitlab.com` / `gitlab.io` | — |
| `amazonaws.com` | — |
| `gateway.ipfs.io` | États-Unis (San Francisco) |
| `guardianproject.info` | États-Unis (New York) |
| `briarproject.org` | Allemagne |
| `microg.org` | Allemagne (Francfort) |
| `apt.izzysoft.de` | Allemagne (Nuremberg) |
| `metrics.cleaninsights.org` | États-Unis (Seattle) |
| `en.wikipedia.org` | Pays-Bas (Amsterdam) |
| `www.amazon.com` | Royaume-Uni (Manchester) |
| `liberapay.com` / `opencollective.com` / `flattr.com` | États-Unis |

### D. Traceur détecté

| Nom du traceur | Catégorie fonctionnelle | Référence |
|---|---|---|
| ACRA | Collecte de rapports de plantage | https://reports.exodus-privacy.eu.org/trackers/444 |

---

*Document produit sur la base des données issues de MobSF v4.5.0 — Analyse conduite le 17 mai 2026.*
