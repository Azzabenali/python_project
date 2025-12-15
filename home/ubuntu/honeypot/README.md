# Projet 12 - Honeypot HTTP Avancé

![Python](https://img.shields.io/badge/Python-3.11+-blue.svg) ![Flask](https://img.shields.io/badge/Flask-2.3-black.svg) ![SQLite](https://img.shields.io/badge/SQLite-3-blue.svg)

## 1. Introduction

Ce projet présente un **Honeypot HTTP** avancé, développé avec le micro-framework **Flask**. Conçu comme un leurre, il simule une application web vulnérable afin d'attirer, de détecter et d'analyser les tentatives d'attaques automatisées et manuelles. Toutes les interactions sont méticuleusement enregistrées, fournissant des informations précieuses pour le renseignement sur les menaces (Threat Intelligence).

Le système intègre une base de données **SQLite** pour un stockage persistant des logs, une interface d'administration sécurisée pour la visualisation et l'analyse des données, ainsi que des mécanismes de détection de comportements suspects.

## 2. Concepts de Sécurité Abordés

- **Honeypots** : Utilisation de systèmes pièges pour attirer les attaquants et étudier leurs méthodes sans exposer de systèmes de production réels.
- **Renseignement sur les Menaces (Threat Intelligence)** : Collecte et analyse de données sur les acteurs malveillants, leurs outils et leurs infrastructures pour anticiper et contrer les menaces futures.
- **Journalisation et Audit de Sécurité** : Enregistrement détaillé de tous les événements pour permettre une analyse forensique, la détection d'anomalies et la compréhension des vecteurs d'attaque.
- **Analyse Comportementale** : Identification de requêtes suspectes basées sur des signatures (patterns d'injection SQL, XSS, etc.) et des comportements anormaux (scans de ports, utilisation d'outils automatisés).

## 3. Fonctionnalités Clés

| Catégorie | Fonctionnalité | Description |
| :--- | :--- | :--- |
| **Capture** | Serveur Leurre Multi-Routes | Écoute sur un port configurable et capture toutes les requêtes, y compris vers des chemins inexistants. |
| | Enregistrement Détaillé | Journalise l'adresse IP, la méthode, le chemin, les en-têtes, les paramètres, le corps de la requête et les cookies. |
| | Détection de Patterns d'Attaque | Identifie les tentatives de **SQL Injection**, **XSS**, **Path Traversal**, et **Remote Code Execution (RCE)**. |
| | Identification de Scanners | Détecte les User-Agents connus d'outils de scan de vulnérabilités (sqlmap, nikto, nmap). |
| **Administration** | Interface d'Administration Sécurisée | Accès protégé par mot de passe pour la consultation des données collectées. |
| | Tableau de Bord Synthétique | Visualisation des statistiques clés : nombre total de requêtes, requêtes suspectes, IPs uniques, etc. |
| | Consultation des Logs | Interface pour visualiser, filtrer et inspecter en détail chaque requête enregistrée. |
| | Analyse des Adresses IP | Classement des adresses IP les plus actives pour identifier les sources d'attaques récurrentes. |
| **Gestion** | Exportation des Données | Exporte les logs aux formats **JSON**, **CSV** ou **TXT** pour une analyse externe. |
| | Scripts de Gestion | Fournit des scripts pour l'installation, le démarrage, l'arrêt et le nettoyage des logs. |
| | Configuration Flexible | Utilise un fichier `.env` pour une configuration simple et sécurisée de l'environnement. |

## 4. Structure du Projet

Le projet est organisé de manière modulaire pour faciliter la maintenance et l'évolution.

```
honeypot/
├── app.py                    # Point d'entrée de l'application Flask et routes principales
├── config.py                 # Chargement de la configuration depuis les variables d'environnement
├── database.py               # Gestionnaire de la base de données SQLite (création, insertion, lecture)
├── utils.py                  # Fonctions utilitaires (détection de suspicion, parsing, etc.)
├── requirements.txt          # Liste des dépendances Python
├── install.sh                # Script d'installation automatisée
├── start.sh                  # Script de démarrage du serveur
├── stop.sh                   # Script d'arrêt du serveur
├── test_honeypot.py          # Script pour simuler des requêtes et tester le honeypot
├── generate_report.py        # Script pour générer un rapport d'analyse des attaques
├── cleanup_logs.py           # Script pour purger les anciens logs
├── templates/                # Templates HTML pour l'interface d'administration
│   ├── base.html             # Template de base (layout)
│   ├── login.html            # Page de connexion
│   └── admin/
│       ├── dashboard.html    # Tableau de bord
│       ├── ips.html          # Vue des Top IPs
│       ├── logs.html         # Vue de tous les logs
│       └── suspicious.html   # Vue des logs suspects
├── static/                   # Fichiers statiques (CSS, JS)
│   └── css/style.css
└── README.md                 # Cette documentation
```

## 5. Installation et Déploiement

Suivez ces étapes pour installer et lancer le honeypot dans un environnement sécurisé.

### Prérequis

- Un système d'exploitation de type Linux (Ubuntu 22.04 recommandé).
- **Python 3.11** ou une version supérieure.
- `git` pour cloner le projet.

### Procédure d'Installation

1.  **Clonez le projet** (si vous utilisez git) ou extrayez les fichiers dans un répertoire `honeypot`.

2.  **Rendez le script d'installation exécutable** :
    ```bash
    chmod +x install.sh
    ```

3.  **Lancez le script d'installation** :
    Ce script va créer un environnement virtuel, installer les dépendances et initialiser la configuration.
    ```bash
    ./install.sh
    ```

### Configuration

L'installation crée un fichier `.env`. Vous pouvez modifier ce fichier pour ajuster la configuration. Les identifiants par défaut pour l'interface d'administration sont `admin` / `admin123`.

```dotenv
# Fichier .env (exemple)
HONEYPOT_HOST=0.0.0.0
HONEYPOT_PORT=8080
HONEYPOT_ADMIN_USER=admin
HONEYPOT_ADMIN_PASS=supersecretpassword
# ... autres configurations
```

## 6. Utilisation

### Démarrage et Arrêt

Des scripts sont fournis pour gérer facilement le cycle de vie du serveur.

-   **Pour démarrer le serveur** en arrière-plan :
    ```bash
    ./start.sh
    ```
    Le serveur sera accessible sur `http://<votre_ip>:8080`. Les logs de l'application sont redirigés vers `honeypot.log`.

-   **Pour arrêter le serveur** :
    ```bash
    ./stop.sh
    ```

### Interface d'Administration

Une fois le serveur démarré, accédez à l'interface d'administration via l'URL :
`http://<votre_ip>:8080/admin`

Utilisez les identifiants configurés dans le fichier `.env` pour vous connecter.

### Simulation et Test

Pour vérifier que le honeypot fonctionne correctement, vous pouvez utiliser le script de test fourni. Ce script enverra une série de requêtes, y compris des requêtes potentiellement malveillantes.

```bash
source venv/bin/activate
python3 test_honeypot.py
```

Après avoir exécuté ce script, consultez l'interface d'administration pour voir les logs apparaître.

## 7. Défis Techniques et Sécurité

-   **Crédibilité du Leurre** : Le honeypot doit paraître suffisamment réaliste pour tromper les outils automatisés. Les réponses simulées et les faux endpoints (`/login`, `/wp-admin`, etc.) contribuent à cette crédibilité.

-   **Sécurisation du Honeypot** : Un honeypot mal configuré peut devenir une porte d'entrée pour un attaquant. Ce projet limite les risques en :
    -   N'exécutant aucun code provenant des requêtes.
    -   Sanitisant les données avant de les stocker et de les afficher.
    -   Utilisant un framework robuste (Flask) et des pratiques de codage sécurisées.

-   **Gestion des Logs** : Les logs peuvent rapidement devenir volumineux. Un script de nettoyage (`cleanup_logs.py`) est fourni pour purger les enregistrements anciens.

> ⚠️ **AVERTISSEMENT IMPORTANT**
> Ce projet est un outil à but éducatif. Ne le déployez **jamais** sur un réseau de production ou un réseau public non sécurisé sans une isolation et une surveillance appropriées. L'utilisation d'un conteneur (Docker) ou d'une machine virtuelle dédiée est fortement recommandée.

## 8. Licence

Ce projet est fourni à titre éducatif. Aucune garantie n'est offerte. L'auteur ne peut être tenu responsable de toute utilisation abusive ou de tout dommage résultant de l'utilisation de ce logiciel.
