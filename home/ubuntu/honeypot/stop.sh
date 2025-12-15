#!/bin/bash

# Script d'arrêt du Honeypot HTTP

echo "========================================"
echo "Arrêt du Honeypot HTTP"
echo "========================================"

echo ""
echo "[1/2] Recherche du processus..."
PID=$(ps aux | grep "python3 app.py" | grep -v grep | awk '{print $2}')

if [ -z "$PID" ]; then
    echo "Aucun processus trouvé"
    exit 0
fi

echo "Processus trouvé (PID: $PID)"

echo ""
echo "[2/2] Arrêt du processus..."
kill $PID

echo "Processus arrêté"
echo ""

echo "========================================"
echo "Honeypot arrêté avec succès!"
echo "========================================"
