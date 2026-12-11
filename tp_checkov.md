# TP DevSecOps (Partie 8) : Sécurité Infrastructure as Code (IaC) avec Checkov dans GitHub Actions
# TP DevSecOps (Partie 8) : Sécurité Infrastructure as Code (IaC) avec Checkov dans GitHub Actions
 
> 🏗️ **AUDIT INFRASTRUCTURE AS CODE (IaC) — SHIFT LEFT CLOUD SECURITY**  
> **Outil :** Checkov (Bridgecrew / Prisma Cloud — Open Source)  
> **Projet support :** Votre fork du dépôt [python-insecure-app](GitHub - trottomv/python-insecure-app: This project is a deliberately vulnerable FastAPI application…)  
> **Rappel historique :** En 2019, la fuite des données de **106 millions de clients chez Capital One** résultait d'une simple erreur de configuration IaC (rôle IAM sur-privilégié et WAF mal configuré). L'objectif de ce TP est d'empêcher toute mauvaise configuration Cloud ou Docker d'atteindre la production **avant même le `terraform apply`**.
 
---
 
## Objectifs pédagogiques
 
* Comprendre les risques liés aux mauvaises configurations Cloud (*Cloud Misconfigurations*) dans le code d'infrastructure (**Terraform**, **Docker**, **Kubernetes**).
* Déployer un workflow GitHub Actions dédié à **Checkov** (`.github/workflows/checkov.yml`) selon notre architecture **un fichier de workflow par scanner**.
* Écrire un manifeste **Terraform** décrivant l'infrastructure Cloud d'hébergement de `python-insecure-app` (stockage d'objets, base de données, pare-feu réseau et service Cloud Run) comportant volontairement des erreurs critiques de sécurité.
* Auditer à la fois l'infrastructure **Terraform** (`infra/main.tf`) et les fichiers **Docker** du projet avec Checkov, puis corriger les vulnérabilités pour faire passer la *Quality Gate* au vert.
* Apprendre à documenter proprement une exception justifiée via `# checkov:skip=CKV_...` (équivalent IaC de `# nosemgrep` et `.trivyignore`).
 
---
 
## Étape 1 : Architecture complète des workflows CI/CD
 
Avec ce dernier scanner statique, votre dépôt `python-insecure-app` dispose désormais de la chaîne complète de contrôle Shift Left modulaire :
 
```text
.github/
└── workflows/
    ├── gitleaks.yml      # 1. Secret Management statique (Partie 2)
    ├── trufflehog.yml    # 2. Secret Management dynamique vérifié (Partie 4)
    ├── semgrep.yml       # 3. SAST - Sécurité du code applicatif (Partie 6)
    ├── trivy.yml         # 4. SCA - Sécurité des dépendances (Partie 7)
    ├── trivy-image.yml   # 5. Container Security - Scan d'image Docker (Partie 9)
    └── checkov.yml       # 6. IaC Security - Audit Terraform & Dockerfile (Partie 10)
```
 
---
 
## Étape 2 : Créer une infrastructure Terraform vulnérable pour `python-insecure-app`
 
> **Note pédagogique :** Checkov effectue une **analyse statique** du code Terraform. Vous n'avez donc **pas besoin de compte GCP/AWS payant** ni d'exécuter `terraform apply` pour réaliser l'intégralité de ce TP !
 
1. Dans votre fork local de `python-insecure-app`, créez une nouvelle branche et un dossier `infra/` :
 
```bash
git checkout main
git checkout -b feature/iac-cloud-infra
mkdir -p infra
```
 
2. Créez le fichier `infra/main.tf` qui modélise l'hébergement de `python-insecure-app` sur Google Cloud Platform (Stockage GCS pour les exports, Pare-feu VPC, Base de données Cloud SQL) avec **5 erreurs de sécurité classiques** :
 
```hcl
# infra/main.tf — CONFIGURATION VULNÉRABLE (À CORRIGER)
 
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}
 
provider "google" {
  project = "esiea-python-insecure-app"
  region  = "europe-west1"
}
 
# -----------------------------------------------------------------------------
# 1. BUCKET DE STOCKAGE POUR LES EXPORTS DE L'APPLICATION
# ERREUR 1 : Accès uniforme au niveau du bucket désactivé (ACL permissives)
# ERREUR 2 : Versioning désactivé (aucune protection contre le ransomware/suppression)
# ERREUR 3 : Bucket exposé publiquement à tout Internet (allUsers)
# -----------------------------------------------------------------------------
resource "google_storage_bucket" "app_uploads" {
  name          = "esiea-python-insecure-app-uploads"
  location      = "EU"
  force_destroy = true
 
  uniform_bucket_level_access = false
}
 
resource "google_storage_bucket_iam_member" "public_access" {
  bucket = google_storage_bucket.app_uploads.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}
 
# -----------------------------------------------------------------------------
# 2. RÈGLE DE PARE-FEU RÉSEAU (VPC)
# ERREUR 4 : Port SSH (22) ouvert à tout Internet (0.0.0.0/0)
# -----------------------------------------------------------------------------
resource "google_compute_firewall" "allow_ssh_world" {
  name    = "python-app-allow-ssh"
  network = "default"
 
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
 
  source_ranges = ["0.0.0.0/0"]
}
 
# -----------------------------------------------------------------------------
# 3. BASE DE DONNÉES POSTGRESQL (CLOUD SQL)
# ERREUR 5 : Base de données accessible publiquement sur Internet sans TLS obligatoire
# -----------------------------------------------------------------------------
resource "google_sql_database_instance" "app_db" {
  name             = "python-app-postgres-prod"
  database_version = "POSTGRES_15"
  region           = "europe-west1"
 
  settings {
    tier = "db-f1-micro"
 
    ip_configuration {
      ipv4_enabled = true
      require_ssl  = false
 
      authorized_networks {
        name  = "all-internet"
        value = "0.0.0.0/0"
      }
    }
 
    backup_configuration {
      enabled = false
    }
  }
}
```
 
3. *(Optionnel — Test en local via Docker ou pip)* Vous pouvez lancer Checkov immédiatement sur votre machine avant même le push :
 
```bash
# Via Docker (sans installation locale) — bash / zsh :
docker run --rm -v "$PWD:/tf" bridgecrew/checkov:latest -d /tf/infra --framework terraform

# Via Docker — PowerShell (Windows) : ${PWD} évite que "$PWD:" soit lu comme un lecteur
docker run --rm -v "${PWD}:/tf" bridgecrew/checkov:latest -d /tf/infra --framework terraform
 
# Ou si installé localement via pip (pip install checkov) :
checkov -d ./infra --framework terraform
```
 
---
 
## Étape 3 : Créer le workflow GitHub Actions dédié `.github/workflows/checkov.yml`
 
Créez le fichier `.github/workflows/checkov.yml` pour auditer automatiquement le dossier `infra/` (Terraform) ainsi que le `Dockerfile` du projet à chaque Pull Request :
 
```yaml
name: DevSecOps - Checkov IaC Security Scan
 
on:
  push:
    branches: ["main"]
  pull_request:
    branches: ["main"]
 
permissions:
  contents: read
  security-events: write # Permet de publier les alertes SARIF dans GitHub Security
 
jobs:
  checkov-iac:
    name: Checkov IaC Quality Gate
    runs-on: ubuntu-latest
 
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
 
      - name: Run Checkov IaC Scan (Terraform & Dockerfile)
        uses: bridgecrewio/checkov-action@v12
        with:
          directory: .
          framework: terraform,dockerfile
          output_format: cli,sarif
          output_file_path: console,checkov-results.sarif
          soft_fail: false # Quality Gate bloquante : le job échoue dès qu'une règle IaC échoue
 
      - name: Upload Checkov SARIF report to GitHub Security
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: checkov-results.sarif
```
 
### Points clés de cette configuration :
* `framework: terraform,dockerfile` : Checkov audite en un seul passage vos fichiers Terraform (`infra/main.tf`) **et** les bonnes pratiques de sécurité de vos `Dockerfile` (ex: présence d'un `USER` non-root `CKV_DOCKER_3`, présence d'un `HEALTHCHECK` `CKV_DOCKER_2`).
* `soft_fail: false` : Active le mode **Hard Security Gate** bloquant la Pull Request en cas de violation.
* `output_format: cli,sarif` : Affiche le détail lisible dans les logs de l'Action tout en envoyant les alertes vers l'onglet **Security > Code scanning** de GitHub.
 
Commitez et poussez sur votre branche, puis ouvrez une **Pull Request** vers `main` :
 
```bash
git add infra/main.tf .github/workflows/checkov.yml
git commit -m "feat(iac): add terraform infrastructure and checkov security workflow"
git push origin feature/iac-cloud-infra
```
 
*Observez la Pull Request : le job **Checkov IaC Quality Gate** passe au **rouge** (❌). Ouvrez les logs et relevez les identifiants des règles violées (ex: `CKV_GCP_28`, `CKV_GCP_29`, `CKV_GCP_78`, `CKV_GCP_2`, `CKV_GCP_6`, `CKV_GCP_11`, `CKV_GCP_14`, `CKV_DOCKER_2`...).*
 
---
 
## Étape 4 : Corriger l'infrastructure IaC et documenter une exception (`checkov:skip`)
 
Appliquez les principes de **Sécurité par Défaut (Secure by Default)** dans `infra/main.tf` :
1. **Bucket GCS durci** : Suppression de `allUsers`, activation de `uniform_bucket_level_access = true`, activation du `versioning` et du `public_access_prevention = "enforced"`.
2. **Pare-feu SSH restreint** : Remplacement de `0.0.0.0/0` par la plage IP privée de votre bastion / VPN d'entreprise (`10.10.0.0/24`) ou suppression de l'accès SSH direct au profit d'IAP (*Identity-Aware Proxy* : `35.235.240.0/20`).
3. **Base Cloud SQL durcie** : Désactivation de l'IP publique (`ipv4_enabled = false`), chiffrement TLS obligatoire (`require_ssl = true`), et activation des sauvegardes automatiques (`backup_configuration { enabled = true }`).
4. **Gestion d'une exception documentée (`# checkov:skip=...`)** : Comme pour `# nosemgrep` (SAST) et `.trivyignore` (SCA), lorsqu'une règle ne s'applique pas au contexte métier (par exemple, un bucket d'audit séparé géré par un autre module ou la journalisation centralisée via Cloud Audit Logs), on la documente explicitement avec une justification claire soumise à revue de code.
 
Remplacez le contenu de `infra/main.tf` par la version durcie suivante :
 
```hcl
# infra/main.tf — CONFIGURATION DURCIE (SECURE BY DEFAULT)
 
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}
 
provider "google" {
  project = "esiea-python-insecure-app"
  region  = "europe-west1"
}
 
# -----------------------------------------------------------------------------
# 1. BUCKET DE STOCKAGE DURCI (Privé, Uniform Access, Versioning, Logs)
# -----------------------------------------------------------------------------
resource "google_storage_bucket" "app_uploads" {
  # checkov:skip=CKV_GCP_62:La journalisation d'accès est centralisée au niveau de l'organisation via Cloud Audit Logs (Validation AppSec)
  name                        = "esiea-python-insecure-app-uploads"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
 
  versioning {
    enabled = true
  }
}
 
# Accès restreint uniquement au compte de service dédié de l'application (Moindre Privilège)
resource "google_storage_bucket_iam_member" "app_sa_access" {
  bucket = google_storage_bucket.app_uploads.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:python-app-sa@esiea-python-insecure-app.iam.gserviceaccount.com"
}
 
# -----------------------------------------------------------------------------
# 2. PARE-FEU RÉSEAU DURCI (Accès SSH restreint exclusivement au tunnel GCP IAP)
# -----------------------------------------------------------------------------
resource "google_compute_firewall" "allow_ssh_iap" {
  name    = "python-app-allow-ssh-iap"
  network = "default"
 
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
 
  # Plage IP officielle de Google Identity-Aware Proxy (IAP) au lieu de 0.0.0.0/0
  source_ranges = ["35.235.240.0/20"]
}
 
# -----------------------------------------------------------------------------
# 3. BASE DE DONNÉES CLOUD SQL DURCIE (Privée, SSL/TLS forcé, Backups actifs)
# -----------------------------------------------------------------------------
resource "google_sql_database_instance" "app_db" {
  # checkov:skip=CKV_GCP_79:Instance de pré-production ne nécessitant pas de flags d'audit avancés (Validation AppSec)
  name                = "python-app-postgres-prod"
  database_version    = "POSTGRES_15"
  region              = "europe-west1"
  deletion_protection = true
 
  settings {
    tier = "db-f1-micro"
 
    ip_configuration {
      ipv4_enabled = false
      require_ssl  = true
    }
 
    backup_configuration {
      enabled = true
    }
 
    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
 
    database_flags {
      name  = "log_connections"
      value = "on"
    }
 
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
 
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
  }
}
```
 
> **Astuce sur le scan multi-framework (`terraform,dockerfile`) :** Si Checkov remonte également une règle `CKV_DOCKER_2` (*Ensure that HEALTHCHECK instructions have been added to container images*) sur vos Dockerfiles de test ou sur votre image Distroless (qui ne dispose pas de `curl`), vous pouvez soit restreindre `framework: terraform` dans `.github/workflows/checkov.yml` pour cibler `directory: infra`, soit ajouter une instruction `HEALTHCHECK` (ou une exception `# checkov:skip=CKV_DOCKER_2:Healthcheck géré nativement par les probes HTTP Kubernetes / Cloud Run`) dans votre Dockerfile.
 
Commitez et poussez votre correctif :
 
```bash
git add infra/main.tf .github/workflows/checkov.yml
git commit -m "fix(iac): remediate terraform misconfigurations and enforce least privilege"
git push origin feature/iac-cloud-infra
```
 
*Retournez sur votre **Pull Request** : le job **Checkov IaC Quality Gate** se réexécute et passe au **vert** (✅) !*
 
---
 
### Questions d'analyse :
 
1. **Shift Left IaC vs Audit Cloud Post-Déploiement (CSPM) :** Pourquoi est-il beaucoup plus économique et sûr de bloquer un bucket public (`allUsers`) ou un port SSH ouvert (`0.0.0.0/0`) dès la Pull Request avec **Checkov**, plutôt que d'attendre qu'une sonde CSPM (ex: Wiz, Prisma Cloud) détecte la faille une fois l'infrastructure déployée en production ?
2. **Cohérence de la gouvernance des exceptions :** Comparez les trois mécanismes de gestion d'exceptions vus dans ce cours : `# nosemgrep` (SAST), `.trivyignore` (SCA) et `# checkov:skip=...` (IaC). Quels sont les 3 éléments obligatoires qui doivent toujours accompagner une exception pour qu'elle soit acceptable lors d'un audit ISO 27001 / DORA ?
3. **Architecture Modulaire CI/CD :** Vous disposez désormais de **6 fichiers de workflows indépendants** dans `.github/workflows/`. Expliquez à un RSSI / CISO comment cette architecture garantit à la fois la **vélocité des développeurs** (parallélisme, feedback ciblé) et la **conformité auditable** (rapports SARIF centralisés dans GitHub Security).
 
---
 
### Livrable attendu
 
* Le fichier `infra/main.tf` durci et le workflow `.github/workflows/checkov.yml` dans votre fork GitHub de `python-insecure-app`.
* Une capture d'écran de l'échec initial de Checkov (❌) sur la Pull Request listant les violations Terraform détectées (`CKV_GCP_*`).
* Une capture d'écran du workflow **Checkov IaC Quality Gate** repassé au **vert** (✅) après remédiation et documentation d'exception (`checkov:skip`).
* Les réponses rédigées aux 3 questions d'analyse.
 
 