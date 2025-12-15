"""
Script pour générer des rapports d'attaque à partir des logs
"""

import json
from datetime import datetime
from database import DatabaseManager
from utils import generate_attack_report

print("=" * 60)
print("Génération de Rapport d'Attaque")
print("=" * 60)

# Initialiser la base de données
db_manager = DatabaseManager()

# Récupérer tous les logs
print("\n[Récupération des logs...]", end=" ")
logs = db_manager.get_all_requests(limit=1000)
print(f"{len(logs)} logs récupérés")

# Générer le rapport
d = "\n[Génération du rapport...]", end=" ")
report = generate_attack_report(logs)
print("Rapport généré")

# Afficher le rapport
print("\n" + "=" * 60)
print("STATISTIQUES DU HONEYPOT")
print("=" * 60)

print(f"\nTotal des requêtes: {report['total_requests']}")
print(f"Requêtes suspectes: {report['suspicious_requests']}")
print(f"Pourcentage suspect: {report['suspicious_requests'] / report['total_requests'] * 100:.2f}%")

print("\n" + "=" * 60)
print("TYPES D'ATTAQUE")
print("=" * 60)
for attack_type, count in report['attack_types'].items():
    print(f"  {attack_type}: {count}")

print("\n" + "=" * 60)
print("NIVEAUX DE SÉVÉRITÉ")
print("=" * 60)
for severity, count in report['severity_levels'].items():
    print(f"  {severity}: {count}")

print("\n" + "=" * 60)
print("TOP 10 IPS")
print("=" * 60)
for ip, count in list(report['top_ips'].items())[:10]:
    print(f"  {ip}: {count} requêtes")

print("\n" + "=" * 60)
print("TOP 10 CHEMINS")
print("=" * 60)
for path, count in list(report['top_paths'].items())[:10]:
    print(f"  {path}: {count} requêtes")

# Sauvegarder le rapport en JSON
report_filename = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
with open(report_filename, 'w', encoding='utf-8') as f:
    json.dump(report, f, indent=2, default=str)

print(f"\n" + "=" * 60)
print(f"Rapport sauvegardé dans: {report_filename}")
print("=" * 60)
