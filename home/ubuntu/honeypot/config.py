"""
Configuration du Honeypot HTTP
"""

import os
from datetime import datetime

# Configuration du serveur
HOST = os.getenv('HONEYPOT_HOST', '0.0.0.0')
PORT = int(os.getenv('HONEYPOT_PORT', 8080))
DEBUG = os.getenv('HONEYPOT_DEBUG', 'False').lower() == 'true'

# Configuration de la base de données
DATABASE_PATH = os.getenv('HONEYPOT_DB_PATH', 'honeypot.db')

# Configuration de sécurité
MAX_REQUEST_BODY_SIZE = int(os.getenv('HONEYPOT_MAX_BODY_SIZE', 1024 * 1024))  # 1MB
LOG_SENSITIVE_DATA = os.getenv('HONEYPOT_LOG_SENSITIVE', 'False').lower() == 'true'

# Configuration de l'interface admin
ADMIN_USERNAME = os.getenv('HONEYPOT_ADMIN_USER', 'admin')
ADMIN_PASSWORD = os.getenv('HONEYPOT_ADMIN_PASS', 'admin123')

# Configuration des routes leurre
FAKE_ENDPOINTS = [
    '/login',
    '/admin',
    '/wp-admin',
    '/phpmyadmin',
    '/api/v1/users',
    '/api/v2/auth',
    '/dashboard',
    '/panel',
    '/cgi-bin/admin.cgi',
    '/.git',
    '/.env',
    '/backup.zip',
    '/database.sql',
    '/config.php',
    '/server-status',
]

# Configuration des réponses simulées
SIMULATED_RESPONSES = {
    'login': {
        'status': 200,
        'content': '<html><body><h1>Login Form</h1><form><input type="text" name="username"><input type="password" name="password"><input type="submit"></form></body></html>',
    },
    '404': {
        'status': 404,
        'content': '<html><body><h1>404 - Not Found</h1><p>Page not found</p></body></html>',
    },
    '500': {
        'status': 500,
        'content': '<html><body><h1>500 - Internal Server Error</h1><p>Something went wrong</p></body></html>',
    },
}

# Configuration de journalisation
LOG_LEVEL = os.getenv('HONEYPOT_LOG_LEVEL', 'INFO')
LOG_FILE = os.getenv('HONEYPOT_LOG_FILE', 'honeypot.log')

# Configuration des alertes
ALERT_ON_SUSPICIOUS_ACTIVITY = os.getenv('HONEYPOT_ALERT_ENABLED', 'False').lower() == 'true'
ALERT_THRESHOLD = int(os.getenv('HONEYPOT_ALERT_THRESHOLD', 10))  # Nombre de requêtes suspectes avant alerte

# Configuration de l'interface
SECRET_KEY = os.getenv('HONEYPOT_SECRET_KEY', os.urandom(24).hex())
SESSION_TIMEOUT = int(os.getenv('HONEYPOT_SESSION_TIMEOUT', 3600))  # 1 heure en secondes

# Configuration de la liste blanche
WHITELISTED_IPS = os.getenv('HONEYPOT_WHITELIST', '').split(',') if os.getenv('HONEYPOT_WHITELIST') else []

# Configuration de la liste noire
BLACKLISTED_IPS = os.getenv('HONEYPOT_BLACKLIST', '').split(',') if os.getenv('HONEYPOT_BLACKLIST') else []

# Configuration de l'analyse des patterns
ENABLE_PATTERN_ANALYSIS = os.getenv('HONEYPOT_PATTERN_ANALYSIS', 'True').lower() == 'true'
MIN_PATTERN_COUNT = int(os.getenv('HONEYPOT_MIN_PATTERN_COUNT', 5))

# Configuration de l'export
EXPORT_FORMAT = os.getenv('HONEYPOT_EXPORT_FORMAT', 'json')
EXPORT_PATH = os.getenv('HONEYPOT_EXPORT_PATH', 'exports/')

# Configuration de la rotation des logs
LOG_ROTATION_ENABLED = os.getenv('HONEYPOT_LOG_ROTATION', 'True').lower() == 'true'
LOG_ROTATION_DAYS = int(os.getenv('HONEYPOT_LOG_ROTATION_DAYS', 7))

# Configuration de la suppression automatique des logs anciens
AUTO_PURGE_ENABLED = os.getenv('HONEYPOT_AUTO_PURGE', 'True').lower() == 'true'
AUTO_PURGE_DAYS = int(os.getenv('HONEYPOT_AUTO_PURGE_DAYS', 30))

# Configuration de la notification par email
EMAIL_NOTIFICATION_ENABLED = os.getenv('HONEYPOT_EMAIL_ENABLED', 'False').lower() == 'true'
EMAIL_SMTP_SERVER = os.getenv('HONEYPOT_EMAIL_SMTP', 'localhost')
EMAIL_SMTP_PORT = int(os.getenv('HONEYPOT_EMAIL_PORT', 25))
EMAIL_FROM = os.getenv('HONEYPOT_EMAIL_FROM', 'honeypot@localhost')
EMAIL_TO = os.getenv('HONEYPOT_EMAIL_TO', 'admin@localhost')

print(f"[INFO] Honeypot configuration loaded at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
print(f"[INFO] Server running on {HOST}:{PORT}")
print(f"[INFO] Database: {DATABASE_PATH}")
print(f"[INFO] Admin credentials: {ADMIN_USERNAME}/{ADMIN_PASSWORD}")
