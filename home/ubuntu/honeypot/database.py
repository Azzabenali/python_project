"""
Gestion de la base de données SQLite pour le Honeypot
"""

import sqlite3
import os
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from config import DATABASE_PATH


class DatabaseManager:
    """Gestionnaire de base de données pour le honeypot"""
    
    def __init__(self, db_path: str = DATABASE_PATH):
        """
        Initialisation du gestionnaire de base de données
        
        Args:
            db_path: Chemin vers le fichier de base de données
        """
        self.db_path = db_path
        self._ensure_database()
    
    def _ensure_database(self):
        """Crée la base de données et les tables si elles n'existent pas"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            # Création de la table des logs de requêtes
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS request_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    ip_address TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    user_agent TEXT,
                    referer TEXT,
                    headers TEXT,
                    query_params TEXT,
                    post_data TEXT,
                    cookies TEXT,
                    response_status INTEGER,
                    response_size INTEGER,
                    is_suspicious INTEGER DEFAULT 0,
                    attack_type TEXT,
                    severity TEXT DEFAULT 'low'
                )
            ''')
            
            # Création de la table des statistiques
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS statistics (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    metric_name TEXT UNIQUE NOT NULL,
                    metric_value TEXT NOT NULL,
                    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            
            # Création de la table des tentatives de connexion
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS login_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    ip_address TEXT NOT NULL,
                    username TEXT,
                    password TEXT,
                    success INTEGER NOT NULL,
                    user_agent TEXT
                )
            ''')
            
            # Création de la table des patterns d'attaque
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS attack_patterns (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pattern_name TEXT NOT NULL,
                    pattern_description TEXT,
                    count INTEGER DEFAULT 1,
                    first_seen DATETIME,
                    last_seen DATETIME,
                    severity TEXT DEFAULT 'low'
                )
            ''')
            
            # Création de la table des adresses IP
            cursor.execute('''
                CREATE TABLE IF NOT EXISTS ip_addresses (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    first_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP,
                    request_count INTEGER DEFAULT 1,
                    suspicious_count INTEGER DEFAULT 0,
                    is_blacklisted INTEGER DEFAULT 0,
                    is_whitelisted INTEGER DEFAULT 0,
                    country TEXT,
                    city TEXT
                )
            ''')
            
            conn.commit()
            conn.close()
            
            print(f"[INFO] Database initialized at {self.db_path}")
            
        except Exception as e:
            print(f"[ERROR] Failed to initialize database: {e}")
            raise
    
    def log_request(self, request_data: Dict) -> int:
        """
        Enregistre une requête dans la base de données
        
        Args:
            request_data: Dictionnaire contenant les données de la requête
            
        Returns:
            ID de l'enregistrement créé
        """
        try:
            conn = sqlite3.connect(self.db_path) 
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO request_logs (
                    timestamp, ip_address, method, path, user_agent, referer,
                    headers, query_params, post_data, cookies, response_status,
                    response_size, is_suspicious, attack_type, severity
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                request_data.get('timestamp', datetime.now().strftime('%Y-%m-%d %H:%M:%S')),
                request_data.get('ip_address', ''),
                request_data.get('method', ''),
                request_data.get('path', ''),
                request_data.get('user_agent', ''),
                request_data.get('referer', ''),
                request_data.get('headers', ''),
                request_data.get('query_params', ''),
                request_data.get('post_data', ''),
                request_data.get('cookies', ''),
                request_data.get('response_status', 200),
                request_data.get('response_size', 0),
                request_data.get('is_suspicious', 0),
                request_data.get('attack_type', ''),
                request_data.get('severity', 'low')
            ))
            
            request_id = cursor.lastrowid
            conn.commit()
            conn.close()
            
            # Mettre à jour les statistiques
            self._update_statistics('total_requests', 1)
            
            return request_id
            
        except Exception as e:
            print(f"[ERROR] Failed to log request: {e}")
            return -1
    
    def log_login_attempt(self, ip_address: str, username: str, password: str, success: bool, user_agent: str) -> int:
        """
        Enregistre une tentative de connexion
        
        Args:
            ip_address: Adresse IP de l'attaquant
            username: Nom d'utilisateur
            password: Mot de passe
            success: Si la connexion a réussi
            user_agent: User-Agent du navigateur
            
        Returns:
            ID de l'enregistrement créé
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO login_attempts (
                    timestamp, ip_address, username, password, success, user_agent
                ) VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                ip_address,
                username,
                password,
                int(success),
                user_agent
            ))
            
            attempt_id = cursor.lastrowid
            conn.commit()
            conn.close()
            
            # Mettre à jour les statistiques
            if success:
                self._update_statistics('successful_logins', 1)
            else:
                self._update_statistics('failed_logins', 1)
            
            return attempt_id
            
        except Exception as e:
            print(f"[ERROR] Failed to log login attempt: {e}")
            return -1
    
    def get_all_requests(self, limit: int = 100) -> List[Dict]:
        """
        Récupère toutes les requêtes enregistrées
        
        Args:
            limit: Nombre maximum de requêtes à retourner
            
        Returns:
            Liste des requêtes
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM request_logs 
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (limit,))
            
            rows = cursor.fetchall()
            columns = [description[0] for description in cursor.description]
            
            requests = []
            for row in rows:
                requests.append(dict(zip(columns, row)))
            
            conn.close()
            return requests
            
        except Exception as e:
            print(f"[ERROR] Failed to retrieve requests: {e}")
            return []
    
    def get_suspicious_requests(self, limit: int = 50) -> List[Dict]:
        """
        Récupère les requêtes suspectes
        
        Args:
            limit: Nombre maximum de requêtes à retourner
            
        Returns:
            Liste des requêtes suspectes
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM request_logs 
                WHERE is_suspicious = 1 
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (limit,))
            
            rows = cursor.fetchall()
            columns = [description[0] for description in cursor.description]
            
            requests = []
            for row in rows:
                requests.append(dict(zip(columns, row)))
            
            conn.close()
            return requests
            
        except Exception as e:
            print(f"[ERROR] Failed to retrieve suspicious requests: {e}")
            return []
    
    def get_login_attempts(self, limit: int = 50) -> List[Dict]:
        """
        Récupère les tentatives de connexion
        
        Args:
            limit: Nombre maximum de tentatives à retourner
            
        Returns:
            Liste des tentatives de connexion
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM login_attempts 
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (limit,))
            
            rows = cursor.fetchall()
            columns = [description[0] for description in cursor.description]
            
            attempts = []
            for row in rows:
                attempts.append(dict(zip(columns, row)))
            
            conn.close()
            return attempts
            
        except Exception as e:
            print(f"[ERROR] Failed to retrieve login attempts: {e}")
            return []
    
    def get_statistics(self) -> Dict:
        """
        Récupère les statistiques du honeypot
        
        Returns:
            Dictionnaire des statistiques
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('SELECT * FROM statistics')
            rows = cursor.fetchall()
            
            stats = {}
            for row in rows:
                stats[row[1]] = row[2]
            
            # Ajouter des statistiques calculées
            cursor.execute('SELECT COUNT(*) FROM request_logs')
            stats['total_requests'] = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM request_logs WHERE is_suspicious = 1')
            stats['suspicious_requests'] = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM login_attempts WHERE success = 1')
            stats['successful_logins'] = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(*) FROM login_attempts WHERE success = 0')
            stats['failed_logins'] = cursor.fetchone()[0]
            
            cursor.execute('SELECT COUNT(DISTINCT ip_address) FROM request_logs')
            stats['unique_ips'] = cursor.fetchone()[0]
            
            cursor.execute('''
                SELECT COUNT(*) FROM request_logs 
                WHERE timestamp > datetime('now', '-1 hour')
            ''')
            stats['requests_last_hour'] = cursor.fetchone()[0]
            
            conn.close()
            return stats
            
        except Exception as e:
            print(f"[ERROR] Failed to retrieve statistics: {e}")
            return {}
    
    def get_attack_patterns(self) -> List[Dict]:
        """
        Récupère les patterns d'attaque identifiés
        
        Returns:
            Liste des patterns d'attaque
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT * FROM attack_patterns 
                ORDER BY count DESC
            ''')
            
            rows = cursor.fetchall()
            columns = [description[0] for description in cursor.description]
            
            patterns = []
            for row in rows:
                patterns.append(dict(zip(columns, row)))
            
            conn.close()
            return patterns
            
        except Exception as e:
            print(f"[ERROR] Failed to retrieve attack patterns: {e}")
            return []
    
    def get_top_ips(self, limit: int = 10) -> List[Dict]:
        """
        Récupère les adresses IP les plus actives
        
        Args:
            limit: Nombre maximum d'IPs à retourner
            
        Returns:
            Liste des adresses IP
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT ip_address, COUNT(*) as request_count
                FROM request_logs
                GROUP BY ip_address
                ORDER BY request_count DESC
                LIMIT ?
            ''', (limit,))
            
            rows = cursor.fetchall()
            
            ips = []
            for row in rows:
                ips.append({
                    'ip_address': row[0],
                    'request_count': row[1]
                })
            
            conn.close()
            return ips
            
        except Exception as e:
            print(f"[ERROR] Failed to retrieve top IPs: {e}")
            return []
    
    def _update_statistics(self, metric_name: str, increment: int = 1):
        """
        Met à jour une statistique
        
        Args:
            metric_name: Nom de la métrique
            increment: Valeur à ajouter
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO statistics (metric_name, metric_value)
                VALUES (?, ?)
                ON CONFLICT(metric_name) DO UPDATE SET 
                    metric_value = CAST(metric_value AS INTEGER) + ?,
                    updated_at = CURRENT_TIMESTAMP
            ''', (metric_name, increment, increment))
            
            conn.commit()
            conn.close()
            
        except Exception as e:
            print(f"[ERROR] Failed to update statistics: {e}")
    
    def purge_old_logs(self, days: int = 30):
        """
        Supprime les logs anciens
        
        Args:
            days: Nombre de jours à conserver
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            
            cursor.execute('''
                DELETE FROM request_logs 
                WHERE timestamp < datetime('now', ?)
            ''', (f'-{days} days',))
            
            deleted_count = cursor.rowcount
            conn.commit()
            conn.close()
            
            print(f"[INFO] Purged {deleted_count} old logs older than {days} days")
            
        except Exception as e:
            print(f"[ERROR] Failed to purge old logs: {e}")
    
    def export_logs(self, format: str = 'json') -> str:
        """
        Exporte les logs dans un format spécifié
        
        Args:
            format: Format d'export ('json', 'csv', 'txt')
            
        Returns:
            Chemin du fichier exporté
        """
        import json
        import csv
        from datetime import datetime
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        filename = f'honeypot_export_{timestamp}.{format}'
        filepath = os.path.join(os.path.dirname(self.db_path), 'exports', filename)
        
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        
        try:
            if format == 'json':
                logs = self.get_all_requests(limit=1000)
                with open(filepath, 'w', encoding='utf-8') as f:
                    json.dump(logs, f, indent=2, default=str)
            
            elif format == 'csv':
                logs = self.get_all_requests(limit=1000)
                if logs:
                    with open(filepath, 'w', newline='', encoding='utf-8') as f:
                        writer = csv.DictWriter(f, fieldnames=logs[0].keys())
                        writer.writeheader()
                        writer.writerows(logs)
            
            elif format == 'txt':
                logs = self.get_all_requests(limit=1000)
                with open(filepath, 'w', encoding='utf-8') as f:
                    for log in logs:
                        f.write(f"[{log['timestamp']}] {log['ip_address']} {log['method']} {log['path']}\n")
                        f.write(f"  User-Agent: {log['user_agent']}\n")
                        f.write(f"  Status: {log['response_status']}\n")
                        if log['is_suspicious']:
                            f.write(f"  Attack: {log['attack_type']} ({log['severity']})\n")
                        f.write("\n")
            
            print(f"[INFO] Logs exported to {filepath}")
            return filepath
            
        except Exception as e:
            print(f"[ERROR] Failed to export logs: {e}")
            return ""
