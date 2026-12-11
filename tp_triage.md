# TP DevSecOps (Partie 6) : Développer un Algorithme de Triage Automatisé SCA (P0 à P4)
# TP DevSecOps (Partie 8) : Développer un Algorithme de Triage Automatisé SCA (P0 à P4)
 
> ⚡ **Mise en situation industrielle (Groupe Bancaire & Systèmes Critiques)** :  
> *En tant qu'ingénieur DevSecOps, votre rôle n'est PAS de trier manuellement 200 alertes de dépendances sur un tableur Excel chaque lundi matin. Votre mission est de **coder l'intelligence d'arbitrage** pour que votre pipeline CI/CD trie automatiquement les vulnérabilités selon leur risque opérationnel réel.*
 
---
 
## Objectifs pédagogiques
 
* Sortir de l'illusion du "tout CVSS 9+ est urgent" et comprendre l'équation de priorisation industrielle :  
  $$\text{Score} = \text{Contexte de l'Actif (1 à 3)} \times \text{Sévérité CVSS (1 à 3)} \times \text{Exploitabilité CISA KEV (0 à 3)}$$
* Développer un script Python autonome capable de parser et d'évaluer les résultats d'un scan de vulnérabilités (ex: sortie JSON de Trivy ou alertes SCA du TP 7).
* Classifier automatiquement les failles sur l'échelle de criticité bancaire **P0 à P4** avec attribution des **SLAs contractuels associés**.
* Intégrer la notion de **Reachability Analysis** dans l'algorithme : démontrer comment un composant critique (CVSS 9.8) non atteignable par le code est automatiquement requalifié en P4 (score 0), évitant de réveiller inutilement l'astreinte.
 
---
 
## Étape 1 : Comprendre la Matrice de Priorisation Industrielle
 
Dans une organisation mature, la priorité d'une alerte de sécurité ne dépend pas uniquement de sa note théorique NVD/CVSS. Elle est pondérée selon 3 axes standardisés :
 
### 1. Contexte d'exposition de l'Actif (Pondération 1 à 3)
| Niveau | Description opérationnelle | Valeur |
| :--- | :--- | :---: |
| **INTERNET_FACING_CRITICAL** | API publique, passerelle de paiement, portail d'authentification | **3** |
| **INTERNAL_SENSITIVE** | Réseau interne hébergeant des données sensibles (RGPD, bancaires) | **2** |
| **INTERNAL_BATCH** | Script batch interne isolé, tâche cron de reporting RH | **1** |
 
### 2. Sévérité intrinsèque CVSS (Pondération 1 à 3)
| Niveau | Plage de score CVSS v3/v4 | Valeur |
| :--- | :--- | :---: |
| **CRITICAL** | Score CVSS entre 9.0 et 10.0 | **3** |
| **HIGH** | Score CVSS entre 7.0 et 8.9 | **2** |
| **MEDIUM / LOW** | Score CVSS inférieur à 7.0 | **1** |
 
### 3. Exploitabilité & Renseignement sur la Menace (Pondération 0 à 3)
| Statut CTI / Exploitabilité | Source de renseignement | Valeur |
| :--- | :--- | :---: |
| **CISA_KEV_EXPLOITED** | Présent dans le catalogue officiel CISA KEV (arme active dans la nature) | **3** |
| **PUBLIC_POC** | Preuve de concept (PoC) fonctionnelle publique sur GitHub ou Exploit-DB | **2** |
| **NO_KNOWN_EXPLOIT** | Vulnérabilité théorique sans PoC public connu | **1** |
| **UNREACHABLE** | Méthode non appelée dans le graphe d'exécution (*Reachability* négative) | **0** |
 
---
 
## Étape 2 : L'Échelle de Priorité et les SLAs Industriels
 
Le calcul du produit $\text{Score} = \text{Contexte} \times \text{Sévérité} \times \text{Exploitabilité}$ produit un score entier entre **0 et 27** :
 
| Priorité | Plage de Score | SLA Contractuel | Action DevSecOps Attendue |
| :---: | :---: | :---: | :--- |
| **🚨 P0** | **$\ge$ 18** | **< 24 Heures** | Déclenchement de l'astreinte, blocage de la CI/CD, WAF virtuel ou patch d'urgence. |
| **🔥 P1** | **12 à 17** | **7 Jours** | Intégration obligatoire dans le sprint de développement en cours. |
| **⚠️ P2** | **6 à 11** | **30 Jours** | Remédiation planifiée pour la prochaine release logicielle majeure. |
| **💤 P3** | **2 à 5** | **90 Jours** | Traitement lors d'un sprint d'assainissement de dette technique. |
| **✅ P4** | **0 ou 1** | **Aucun (Clôturé)** | Faux positif ou composant non atteignable : ticket archivé avec justification. |
 
---
 
## Étape 3 : Challenge — Développer votre script de triage (`triage_engine.py`)
 
Créez un script Python `triage_engine.py` sur votre machine ou dans votre dépôt de travail.
 
### Cahier des charges à implémenter :
1. Définir une structure de données (ex: `@dataclass VulnerabilityAlert` ou dictionnaire) contenant :
   * `cve_id` (ex: `CVE-2021-44228`)
   * `package` et `installed_version`
   * `asset_name` et `asset_context`
   * `severity` et `cvss_score`
   * `exploitability`
2. Développer la fonction `evaluate_vulnerability(vuln)` qui :
   * Récupère les coefficients associés.
   * Calcule le score global.
   * Assigne la priorité (`P0`, `P1`, `P2`, `P3`, `P4`), le SLA et l'action recommandée.
3. Développer la fonction `run_triage_engine(alerts)` qui :
   * Calcule les scores pour toute la liste d'alertes.
   * **Trie les alertes par score décroissant** (afin que les alertes critiques P0 s'affichent tout en haut).
   * Affiche un tableau formaté et aligné dans le terminal.
4. Intégrer un jeu de données représentatif incluant notamment :
   * Une faille critique présente dans CISA KEV sur une API publique (cas d'urgence P0).
   * Une faille critique avec CVSS 9.8 mais **non atteignable** (`UNREACHABLE`) dans le code (démontrant la requalification en P4).
   * Des failles de sévérité moyenne ou interne (P2 et P3).
 
---
 
## Étape 4 : Tester et Valider le script
 
Exécutez votre script dans votre terminal :
 
```bash
python3 triage_engine.py
```
 
### Exemple de sortie console attendue :
 
```text
===================================================================================================================
🛡️  MOTEUR DE TRIAGE AUTOMATISÉ DEVSECOPS (SCA RISK ENGINE)
===================================================================================================================
CVE              | PACKAGE                   | SCORE | PRIORITÉ | SLA            | ACTION INDUSTRIELLE
-------------------------------------------------------------------------------------------------------------------
CVE-2021-44228   | log4j-core@2.14.1         | 27    | 🚨 P0    | < 24 Heures    | Blocage pipeline immédiat, WAF virtuel ou patch d'extrême urgence.
CVE-2022-22965   | spring-beans@5.3.17       | 12    | 🔥 P1    | 7 Jours        | Intégration obligatoire dans le sprint de dev en cours.
CVE-2020-8203    | lodash@4.17.15            | 6     | ⚠️ P2    | 30 Jours       | Remédiation lors de la prochaine release majeure.
CVE-2023-45857   | axios@1.5.0               | 1     | ✅ P4    | Aucun (Clôturé)| Faux positif ou code non atteignable : ticket archivé avec justification.
CVE-2023-35116   | jackson-databind@2.14.0   | 0     | ✅ P4    | Aucun (Clôturé)| Faux positif ou code non atteignable : ticket archivé avec justification.
===================================================================================================================
```
 
---
 
## Étape 5 : Parsing Automatisé des Sorties Trivy (SARIF vs JSON natif)
 
Une question clé se pose en ingénierie DevSecOps : **Quel format de sortie de Trivy le script doit-il consommer ?**
 
### Comparatif des deux formats de Trivy :
 
1. **Le format SARIF (`trivy-results.sarif`) :**
   * Format standardisé OASIS utilisé par GitHub pour alimenter l'onglet **Security > Code scanning**.
   * Structure normalisée : `runs[0].results[]` avec `ruleId` (CVE), `message.text`, `locations` et les règles dans `runs[0].tool.driver.rules[]`.
2. **Le format JSON natif (`trivy-report.json`) :**
   * Format brut de Trivy (`--format json`), beaucoup plus direct et riche pour le scripting Python (`Results[].Vulnerabilities[]` contenant directement `VulnerabilityID`, `PkgName`, `InstalledVersion`, `Severity`, `CVSS`).
 
Le script de triage prend en charge les deux modes :
* **En mode simulation :** via une liste d'objets `VulnerabilityAlert` pour tester la formule mathématique.
* **En mode production CI/CD :** via une fonction de parsing capable de lire directement le fichier **JSON** ou **SARIF** généré par Trivy au TP 7 !
 
```bash
# Pour générer le fichier JSON natif dans votre pipeline ou en local :
trivy fs --format json --output trivy-report.json .
 
# Ou pour générer le fichier SARIF :
trivy fs --format sarif --output trivy-results.sarif .
```
 
---
 
### Questions d'analyse :
 
1. **L'illusion du CVSS brut :** Observez la vulnérabilité `CVE-2023-35116` (`jackson-databind`) dans les résultats. Elle possède un score CVSS officiel critique de **9.8/10**. Pourquoi votre algorithme l'a-t-il classée en **P4 (Score 0)** ? Quel aurait été l'impact humain et business si vous vous étiez basé uniquement sur le score NVD brut ?
2. **CISA KEV vs Exploitabilité théorique :** Pourquoi l'inscription d'une CVE au catalogue **CISA KEV** justifie-t-elle à elle seule le déclenchement d'un SLA strict (< 24h ou 48h) dans le secteur financier et les Opérateurs d'Importance Vitale (OIV) ?
3. **Automatisation CI/CD vs Excel :** Pourquoi le fait d'exécuter ce script directement à la fin du job CI/CD de Trivy permet-il d'éliminer la "friction" entre les équipes de sécurité (AppSec) et les développeurs ?
 
---
 
### Livrable attendu
 
* Le code source complet de votre fichier `triage_engine.py`.
* Une capture d'écran du terminal montrant l'exécution du script et le tableau des vulnérabilités classées par ordre de priorité décroissante.
* Les réponses rédigées aux 3 questions d'analyse.
 