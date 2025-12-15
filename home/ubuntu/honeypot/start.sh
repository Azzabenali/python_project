#!/bin/bash

# Script de démarrage du Honeypot HTTP

echo "========================================"
echo "Démarrage du Honeypot HTTP"
echo "========================================"

echo ""
echo "[1/3] Activation de l'environnement virtuel..."
source venv/bin/activate

echo ""
echo "[2/3] Vérification de la base de données..."
if [ ! -f "honeypot.db" ]; then
    echo "Initialisation de la base de données..."
    python3 app.py 2>&1 | head -10
fi

echo ""
echo "[3/3] Démarrage du serveur..."
echo ""

# Démarrer le serveur en arrière-plan
nohup python3 app.py > honeypot.log 2>&1 &
PID=$!

echo "Serveur démarré (PID: $PID)"
echo "Logs: honeypot.log"
echo ""
echo "Accès: http://localhost:8080"
echo "Interface admin: http://localhost:8080/admin"
echo ""

echo "========================================"
echo "Honeypot démarré avec succès!"
echo "========================================"
