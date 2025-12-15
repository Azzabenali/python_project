"""
Script de test pour le Honeypot HTTP
"""

import requests
import time
from datetime import datetime

print("=" * 60)
print("Test du Honeypot HTTP")
print("=" * 60)

BASE_URL = "http://localhost:8080"

# Test 1: Requête GET normale
print("\n[Test 1] Requête GET sur /test")
try:
    response = requests.get(f"{BASE_URL}/test")
    print(f"  Status: {response.status_code}")
    print(f"  Content: {response.text[:100]}...")
except Exception as e:
    print(f"  Erreur: {e}")

# Test 2: Requête POST avec données
print("\n[Test 2] Requête POST sur /login")
try:
    response = requests.post(f"{BASE_URL}/login", data={
        'username': 'admin',
        'password': 'password123'
    })
    print(f"  Status: {response.status_code}")
    print(f"  Content: {response.text[:100]}...")
except Exception as e:
    print(f"  Erreur: {e}")

# Test 3: Requête avec paramètres de requête
print("\n[Test 3] Requête GET avec paramètres")
try:
    response = requests.get(f"{BASE_URL}/search?q=test&page=1")
    print(f"  Status: {response.status_code}")
    print(f"  Content: {response.text[:100]}...")
except Exception as e:
    print(f"  Erreur: {e}")

# Test 4: Requête suspecte (tentative SQL Injection)
print("\n[Test 4] Requête suspecte (SQL Injection)")
try:
    response = requests.get(f"{BASE_URL}/search?q=' OR '1'='1")
    print(f"  Status: {response.status_code}")
    print(f"  Content: {response.text[:100]}...")
except Exception as e:
    print(f"  Erreur: {e}")

# Test 5: Requête avec User-Agent suspect
print("\n[Test 5] Requête avec User-Agent suspect")
try:
    headers = {'User-Agent': 'sqlmap/1.4.9#stable (http://sqlmap.org)'}
    response = requests.get(f"{BASE_URL}/admin", headers=headers)
    print(f"  Status: {response.status_code}")
    print(f"  Content: {response.text[:100]}...")
except Exception as e:
    print(f"  Erreur: {e}")

# Test 6: Requête vers endpoint leurre
print("\n[Test 6] Requête vers endpoint leurre (/wp-admin)")
try:
    response = requests.get(f"{BASE_URL}/wp-admin")
    print(f"  Status: {response.status_code}")
    print(f"  Content: {response.text[:100]}...")
except Exception as e:
    print(f"  Erreur: {e}")

# Test 7: Requête avec headers
print("\n[Test 7] Requête avec headers")
try:
    headers = {
        'X-Forwarded-For': '192.168.1.100',
        'Referer': 'http://evil.com'
    }
    response = requests.get(f"{BASE_URL}/", headers=headers)
    print(f"  Status: {response.status_code}")
    print(f"  Content: {response.text[:100]}...")
except Exception as e:
    print(f"  Erreur: {e}")

print("\n" + "=" * 60)
print("Tests terminés")
print("=" * 60)
