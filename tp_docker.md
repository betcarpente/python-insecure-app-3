TP DevSecOps (Partie 7) : Durcissement Dockerfile & Scan d'Image Conteneur avec Trivy
 
> 🐳 **DURCISSEMENT DOCKERFILE & SCAN D'IMAGE**  
> **Outils :** Docker Multi-Stage + Images Google Distroless + Trivy Image Scanner  
> **Projet support :** Votre fork du dépôt [python-insecure-app](GitHub - trottomv/python-insecure-app: This project is a deliberately vulnerable FastAPI application…) (utilisé dès la Partie 7)
 
---
 
## Objectifs pédagogiques
 
* Identifier et corriger **les 3 erreurs critiques en conteneurisation** :
  1. **Faire tourner le conteneur en `root`** : en cas de faille RCE ou de *Container Breakout*, l'attaquant hérite des privilèges administrateur (`UID 0`).
  2. **Embarquer des outils d'attaque dans l'image de production** : laisser `bash`, `sh`, `curl`, `wget`, `gcc`, `netcat` ou `apt` offre à l'attaquant une boîte à outils prête à l'emploi (*Living-off-the-Land*) pour télécharger des malwares ou pivoter sur le réseau.
  3. **Déployer des images obèses non optimisées** : utiliser une image complète (ex: `python:3.13` > 1 Go, contenant des centaines de paquets système et de CVEs OS) au lieu d'une image **Multi-Stage + Google Distroless** (~100 Mo, sans shell, surface d'attaque minimale).
* Mettre en place un workflow GitHub Actions dédié au scan d'image Docker (`.github/workflows/trivy-image.yml`), dans le respect de l'architecture **un fichier de workflow par scanner**.
* Mesurer concrètement l'impact du durcissement sur la taille de l'image, la présence de binaires dangereux et le nombre de vulnérabilités détectées par **Trivy Image Scanner**.
 
---
 
## Étape 1 : Architecture modulaire des workflows CI/CD
 
Nous conservons la séparation stricte des scanners dans `.github/workflows/` afin de distinguer le scan des dépendances applicatives (**Trivy FS**, Partie 7) du scan complet de l'image conteneur (**Trivy Image**, Partie 9) :
 
```text
.github/
└── workflows/
    ├── gitleaks.yml      # Scan de secrets statique (Partie 2)
    ├── trufflehog.yml    # Scan & vérification dynamique de secrets (Partie 4)
    ├── semgrep.yml       # Analyse statique SAST du code source (Partie 6)
    ├── trivy.yml         # Audit SCA des dépendances applicatives - FS (Partie 7)
    └── trivy-image.yml   # Build & Audit sécurité de l'image Docker (Partie 9)
```
 
---
 
## Étape 2 : Simuler les 3 erreurs critiques (`Dockerfile.vulnerable`) et auditer en local
 
Placez-vous dans votre fork local du projet `python-insecure-app` et créez une nouvelle branche :
 
```bash
cd python-insecure-app
git checkout -b feature/container-hardening
```
 
1. Créez un fichier `Dockerfile.vulnerable` qui accumule volontairement **les 3 erreurs critiques** de conteneurisation :
 
```dockerfile
# Dockerfile.vulnerable — NE JAMAIS UTILISER EN PRODUCTION
# ERREUR 3 : Image complète obèse (~1 Go) embarquant des centaines de paquets OS et compilateurs
FROM python:3.13
 
WORKDIR /app
 
# ERREUR 2 : Installation / conservation d'outils d'attaque (curl, wget, netcat, bash, gcc déjà présents)
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    netcat-openbsd \
    vim
 
COPY requirements.txt .
RUN pip install -r requirements.txt
 
COPY app ./app
 
# ERREUR 1 : Aucune directive USER -> Le conteneur s'exécute en tant que root (UID 0) !
EXPOSE 1337
CMD ["python3", "-m", "fastapi", "run", "app/main.py", "--port", "1337"]
```
 
2. Construisez cette image vulnérable en local et inspectez ses caractéristiques :
 
```bash
docker build -f Dockerfile.vulnerable -t python-insecure-app:vulnerable .
 
# 1. Constater la taille obèse de l'image
docker images python-insecure-app:vulnerable
 
# 2. Constater l'exécution en root (Erreur 1)
docker run --rm --entrypoint whoami python-insecure-app:vulnerable
 
# 3. Constater la présence des outils d'attaque (Erreur 2)
docker run --rm --entrypoint /bin/sh python-insecure-app:vulnerable -c "which bash curl wget gcc nc"
```
 
3. Scannez l'image avec **Trivy Image** (en local ou via Docker) :
 
```bash
# En local (si Trivy est installé) :
trivy image --severity HIGH,CRITICAL python-insecure-app:vulnerable
 
# Ou via Docker (sans installation locale) :
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
  aquasec/trivy:latest image --severity HIGH,CRITICAL python-insecure-app:vulnerable
```
 
> **Constat :** Notez soigneusement la **taille de l'image** (plus d'1 Go), l'utilisateur (`root`), la présence de `bash`/`curl`/`wget`/`gcc`/`nc` et le **nombre total de CVEs `HIGH` et `CRITICAL`** remontées par Trivy sur les bibliothèques OS Debian.
 
---
 
## Étape 3 : Créer le workflow GitHub Actions dédié `.github/workflows/trivy-image.yml`
 
Créez le fichier `.github/workflows/trivy-image.yml` pour automatiser le build et le scan de votre image à chaque `push` ou `pull_request` :
 
```yaml
name: DevSecOps - Trivy Container Image Scan
 
on:
  push:
    branches: ["main"]
  pull_request:
    branches: ["main"]
 
permissions:
  contents: read
  security-events: write # Permet de publier les alertes SARIF dans l'onglet Security de GitHub
 
jobs:
  docker-build-and-scan:
    name: Build & Scan Docker Image (Trivy)
    runs-on: ubuntu-latest
 
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
 
      - name: Build Docker image
        run: |
          docker build -f Dockerfile.vulnerable -t python-insecure-app:${{ github.sha }} .
 
      - name: Run Trivy Vulnerability Scanner (Image Mode)
        uses: aquasecurity/trivy-action@master
        with:
          image-ref: "python-insecure-app:${{ github.sha }}"
          format: "sarif"
          output: "trivy-image-results.sarif"
          severity: "HIGH,CRITICAL"
          exit-code: "1" # Quality Gate bloquante si une faille HIGH/CRITICAL corrigeable est présente
          ignore-unfixed: true
 
      - name: Upload Trivy Image SARIF report to GitHub Security
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: "trivy-image-results.sarif"
 
      - name: Upload Trivy Image Report Artifact
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: trivy-image-results.sarif
          path: trivy-image-results.sarif
          retention-days: 14
```
 
### Points clés de cette configuration :
* **Build + Scan dans le même job** : L'image est construite localement sur le runner (`python-insecure-app:${{ github.sha }}`), puis immédiatement auditée par Trivy avant même d'être poussée vers un registre (Docker Hub, GHCR, Artifact Registry).
* `image-ref` : Indique à Trivy d'auditer l'image complète (couches OS + bibliothèques système + paquets Python), et non plus uniquement les fichiers sources.
* `exit-code: "1"` + `ignore-unfixed: true` : Bloque la Pull Request dès qu'une vulnérabilité `HIGH` ou `CRITICAL` disposant d'un correctif est détectée dans l'image.
 
Commitez et poussez sur votre branche, puis ouvrez une **Pull Request** vers `main` :
 
```bash
git add Dockerfile.vulnerable .github/workflows/trivy-image.yml
git commit -m "ci: add trivy image scan workflow with vulnerable dockerfile baseline"
git push origin feature/container-hardening
```
 
*Observez la Pull Request : le job **Build & Scan Docker Image (Trivy)** passe au **rouge** (❌) à cause des vulnérabilités embarquées dans l'image complète.*
 
---
 
## Étape 4 : Durcir le Dockerfile (Multi-Stage + Google Distroless Non-Root)
 
Pour corriger simultanément **les 3 erreurs critiques**, nous utilisons une architecture **Multi-Stage Build** couplée à une image finale **Google Distroless** :
 
* **Stage 1 (`builder`)** : Image légère `python:3.13-slim` utilisée uniquement pour compiler/installer les dépendances dans un environnement virtuel isolé (`/opt/venv`). Tous les outils de build (`pip`, `gcc`, caches) restent confinés dans ce stage jetable.
* **Stage 2 (`runtime`)** : Image `gcr.io/distroless/python3-debian13:nonroot` qui ne contient **ni shell (`sh`/`bash`), ni gestionnaire de paquets (`apt`), ni `curl`, ni `wget`, ni `gcc`**, et qui s'exécute nativement sous l'utilisateur non privilégié **`nonroot` (`UID 65532`)**.
 
> **Astuce :** Le dépôt `python-insecure-app` inclut déjà un exemple avancé dans `Dockerfile.distroless` (basé sur `uv`). Ci-dessous, vous allez créer `Dockerfile.hardened` compatible directement avec votre fichier `requirements.txt` assaini au TP 7.
 
1. Créez le fichier `Dockerfile.hardened` :
 
```dockerfile
# syntax=docker/dockerfile:1
 
# =============================================================================
# STAGE 1 : BUILDER (Installation isolée des dépendances Python dans /opt/venv)
# =============================================================================
FROM python:3.13-slim-trixie AS builder
 
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/opt/venv
 
WORKDIR /app
 
RUN python3 -m venv ${VIRTUAL_ENV}
ENV PATH="${VIRTUAL_ENV}/bin:${PATH}"
 
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt
 
# =============================================================================
# STAGE 2 : RUNTIME DISTROLESS NON-ROOT (Zéro shell, zéro outil d'attaque)
# =============================================================================
FROM gcr.io/distroless/python3-debian13:nonroot AS runtime
 
LABEL project="Python Insecure App" \
      service="FastAPI" \
      security.hardened="distroless-nonroot"
 
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:/usr/local/bin:/usr/bin:/bin"
 
WORKDIR /app
 
# On copie UNIQUEMENT l'environnement virtuel et le code applicatif depuis le builder
COPY --from=builder --chown=nonroot:nonroot /opt/venv /opt/venv
COPY --chown=nonroot:nonroot app ./app
 
# Exécution strictement non-root (UID 65532)
USER nonroot:nonroot
 
EXPOSE 1337
ENTRYPOINT ["/opt/venv/bin/python3", "-m", "fastapi", "run", "app/main.py", "--port", "1337"]
```
 
2. Construisez et vérifiez localement que les 3 erreurs critiques ont disparu :
 
```bash
docker build -f Dockerfile.hardened -t python-insecure-app:hardened .
 
# 1. Comparer la taille des deux images (Réduction massive !)
docker images python-insecure-app
 
# 2. Vérifier l'absence totale de shell / outils d'attaque (doit ÉCHOUER !)
docker run --rm --entrypoint /bin/sh python-insecure-app:hardened
# Résultat attendu : error: exec: "/bin/sh": stat /bin/sh: no such file or directory
 
# 3. Vérifier l'utilisateur configuré dans les métadonnées de l'image
docker inspect --format='{{.Config.User}}' python-insecure-app:hardened
# Résultat attendu : nonroot:nonroot
 
# 4. Relancer Trivy Image sur l'image durcie
trivy image --severity HIGH,CRITICAL --ignore-unfixed python-insecure-app:hardened
```
 
---
 
## Étape 5 : Basculer la CI/CD sur l'image durcie et valider la Pull Request
 
1. Modifiez `.github/workflows/trivy-image.yml` pour construire l'image avec `Dockerfile.hardened` :
 
```yaml
      - name: Build Docker image
        run: |
          docker build -f Dockerfile.hardened -t python-insecure-app:${{ github.sha }} .
```
 
2. Supprimez `Dockerfile.vulnerable` (pour ne pas laisser un Dockerfile non sécurisé dans le dépôt), puis commitez et poussez :
 
```bash
git rm Dockerfile.vulnerable
git add Dockerfile.hardened .github/workflows/trivy-image.yml
git commit -m "fix(docker): harden container with multi-stage distroless non-root image"
git push origin feature/container-hardening
```
 
3. Retournez sur votre **Pull Request** : le job **Build & Scan Docker Image (Trivy)** se relance et passe au **vert** (✅) !
 
---
 
### Questions d'analyse :
 
1. **Privilèges `root` & Container Breakout :** Pourquoi le fait d'exécuter un processus FastAPI en `root` (`UID 0`) dans un conteneur Docker aggrave-t-il dramatiquement les conséquences d'une faille RCE (ex: injection de commande), même si le processus est isolé par des *namespaces* Linux ?
2. **Distroless & Post-Exploitation :** En quoi l'absence de `/bin/sh`, `curl`, `wget` et `gcc` dans une image Google Distroless freine-t-elle un attaquant après compromission ? Comment les équipes Ops/SRE diagnostiquent-elles un bug en production sur un conteneur Distroless sans shell ? *(Indice : conteneurs éphémères `kubectl debug`, logs structurés, métriques Prometheus).*
3. **Trivy FS (Partie 7) vs Trivy Image (Partie 9) :** Pourquoi le scan SCA du dépôt Git (`trivy fs`) ne suffit-il pas à sécuriser un déploiement conteneurisé ? Quelles catégories de vulnérabilités seul `trivy image` est-il capable de révéler ?
 
---
 
### Livrable attendu
 
* Un **tableau comparatif avant / après** entre `python-insecure-app:vulnerable` et `python-insecure-app:hardened` indiquant : la taille (Mo), l'utilisateur (`UID`), la présence d'un shell/`curl`/`gcc` et le nombre de CVEs `HIGH`/`CRITICAL`.
* Une capture d'écran du terminal prouvant que `docker run --rm --entrypoint /bin/sh python-insecure-app:hardened` est rejeté (absence de shell).
* Une capture d'écran du workflow **Trivy Container Image Scan** en échec (❌) puis repassé au **vert** (✅) sur votre Pull Request GitHub.
* Les réponses rédigées aux 3 questions d'analyse.