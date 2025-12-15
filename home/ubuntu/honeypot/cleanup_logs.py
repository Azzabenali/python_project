"""
Script pour nettoyer les logs anciens
"""

from datetime import datetime
from database import DatabaseManager

print("=" * 60)
print("Nettoyage des Logs Anciens")
print("=" * 60)

# Initialiser la base de données
db_manager = DatabaseManager()

# Purger les logs anciens (30 jours)
print("\n[Nettoyage des logs anciens...]", end=" ")
db_manager.purge_old_logs(days=30)
print("Nettoyage terminé")

# Afficher les statistiques actuelles
stats = db_manager.get_statistics()
print("\n" + "=" * 60)
print("STATISTIQUES ACTUELLES")
print("=" * 60)
print(f"Total des requêtes: {stats.get('total_requests', 0)}")
print(f"Requêtes suspectes: {stats.get('suspicious_requests', 0)}")
print(f"IPs uniques: {stats.get('unique_ips', 0)}")

print("\n" + "=" * 60)
print("Nettoyage terminé")
print("=" * 60)
