#!/bin/bash

# Script d'installation du Honeypot HTTP

echo "========================================"
echo "Installation du Honeypot HTTP"
echo "========================================"

echo ""
echo "[1/5] Vérification de Python..."
if ! command -v python3 &> /dev/null; then
    echo "Erreur: Python3 n'est pas installé"
    exit 1
fi

python_version=$(python3 --version)
echo "Python: $python_version"

if ! python3 -c "import sys; exit(1 if sys.version_info < (3, 11) else 0)"; then
    echo "Erreur: Python 3.11 ou supérieur requis"
    exit 1
fi

echo ""
echo "[2/5] Création de l'environnement virtuel..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo "Environnement virtuel créé"
else
    echo "Environnement virtuel déjà existant"
fi

echo ""
echo "[3/5] Installation des dépendances..."
source venv/bin/activate
pip install -r requirements.txt

if [ $? -eq 0 ]; then
    echo "Dépendances installées avec succès"
else
    echo "Erreur lors de l'installation des dépendances"
    exit 1
fi

echo ""
echo "[4/5] Initialisation de la base de données..."
python3 app.py 2>&1 | head -20

echo ""
echo "[5/5] Création des fichiers de configuration..."

cat > .env << 'EOF'
# Configuration du Honeypot
HONEYPOT_HOST=0.0.0.0
HONEYPOT_PORT=8080
HONEYPOT_DEBUG=False

# Base de données
HONEYPOT_DB_PATH=honeypot.db

# Sécurité
HONEYPOT_MAX_BODY_SIZE=1048576
HONEYPOT_LOG_SENSITIVE=False

# Interface admin
HONEYPOT_ADMIN_USER=admin
HONEYPOT_ADMIN_PASS=admin123

# Liste blanche/noire
HONEYPOT_WHITELIST=127.0.0.1
HONEYPOT_BLACKLIST=

# Clé secrète
HONEYPOT_SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_hex(24))")
EOF

echo "Fichier .env créé"

echo ""
echo "========================================"
echo "Installation terminée avec succès!"
echo "========================================"
echo ""
echo "Pour démarrer le honeypot:"
echo "  source venv/bin/activate"
echo "  python3 app.py"
echo ""
echo "Accès à l'interface admin: http://localhost:8080/admin"
echo "Identifiants: admin / admin123"
echo ""
