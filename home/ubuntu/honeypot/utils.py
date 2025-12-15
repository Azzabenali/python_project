"""
Fonctions utilitaires pour le Honeypot
"""

import re
import json
from typing import Dict, List, Tuple, Optional
from datetime import datetime
import ipaddress


def is_suspicious_request(request_data: Dict) -> Tuple[bool, str, str]:
    """
    Analyse une requête pour détecter les comportements suspects
    
    Args:
        request_data: Dictionnaire contenant les données de la requête
        
    Returns:
        Tuple (est_suspect, type_d_attaque, niveau_de_sévérité)
    """
    ip_address = request_data.get('ip_address', '')
    path = request_data.get('path', '')
    method = request_data.get('method', '')
    headers = request_data.get('headers', '')
    post_data = request_data.get('post_data', '')
    query_params = request_data.get('query_params', '')
    
    # Liste des patterns d'attaque connus
    attack_patterns = {
        'sql_injection': {
            'patterns': [
                r'\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|TRUNCATE)\b',
                r'\b(UNION|JOIN|FROM|WHERE|ORDER BY)\b',
                r'\b(OR|AND|XOR)\b',
                r'\b(1=1|1=2)\b',
                r'\b(\'\"|\"\')\b',
                r'\b(\b\w+\b\s*=\s*\b\w+\b)\b',
            ],
            'severity': 'high'
        },
        'xss': {
            'patterns': [
                r'<script>',
                r'javascript:',
                r'on\w+\s*=\s*\"',
                r'\b(alert|confirm|prompt)\b',
                r'\b(eval|document\.cookie)\b',
            ],
            'severity': 'medium'
        },
        'path_traversal': {
            'patterns': [
                r'\.\./',
                r'/etc/passwd',
                r'/etc/shadow',
                r'/root/',
                r'/proc/',
            ],
            'severity': 'high'
        },
        'rce': {
            'patterns': [
                r'\b(curl|wget|ping|nc|netcat|telnet|ssh|ftp|bash|sh|cmd)\b',
                r'\b(/bin/|/usr/bin/|/usr/local/bin/)\b',
                r'\b(;|&&|\|\||\||\$\(|`|\$\{)\b',
            ],
            'severity': 'critical'
        },
        'directory_listing': {
            'patterns': [
                r'/\?\*\*',
                r'/\?\*\*\*\*',
            ],
            'severity': 'low'
        },
        'brute_force': {
            'patterns': [
                r'/login',
                r'/admin',
                r'/wp-login',
            ],
            'severity': 'medium'
        },
        'file_inclusion': {
            'patterns': [
                r'\b(include|require|include_once|require_once)\b',
                r'\b(file_get_contents|fopen|readfile)\b',
            ],
            'severity': 'high'
        },
        'csrf': {
            'patterns': [
                r'\b(csrf_token|csrfmiddlewaretoken|anticsrf)\b',
            ],
            'severity': 'medium'
        },
    }
    
    # Vérifier si l'IP est dans la liste blanche
    whitelisted_ips = []  # À configurer via config.py
    if ip_address in whitelisted_ips:
        return False, '', 'low'
    
    # Vérifier si l'IP est dans la liste noire
    blacklisted_ips = []  # À configurer via config.py
    if ip_address in blacklisted_ips:
        return True, 'blacklisted_ip', 'critical'
    
    # Analyser le chemin
    if path in ['/admin', '/wp-admin', '/phpmyadmin', '/.git', '/.env']:
        return True, 'directory_access', 'medium'
    
    # Analyser les headers
    if headers:
        if re.search(r'\b(Cookie|Authorization)\b:\s*\w{32,}', headers, re.IGNORECASE):
            return True, 'token_stealing', 'high'
    
    # Analyser les paramètres de requête
    if query_params:
        for attack_type, config in attack_patterns.items():
            for pattern in config['patterns']:
                if re.search(pattern, query_params, re.IGNORECASE):
                    return True, attack_type, config['severity']
    
    # Analyser les données POST
    if post_data:
        for attack_type, config in attack_patterns.items():
            for pattern in config['patterns']:
                if re.search(pattern, post_data, re.IGNORECASE):
                    return True, attack_type, config['severity']
    
    # Vérifier les méthodes HTTP suspectes
    if method not in ['GET', 'POST', 'PUT', 'DELETE', 'HEAD']:
        return True, 'invalid_method', 'medium'
    
    # Vérifier les User-Agent suspects
    user_agent = request_data.get('user_agent', '')
    if user_agent:
        suspicious_agents = [
            'sqlmap',
            'nikto',
            'nmap',
            'hydra',
            'medusa',
            'bruteforce',
            'scanner',
            'crawler',
        ]
        if any(agent in user_agent.lower() for agent in suspicious_agents):
            return True, 'scanner_detection', 'medium'
    
    return False, '', 'low'


def extract_ip_from_request(request) -> str:
    """
    Extrait l'adresse IP du client à partir de la requête
    
    Args:
        request: Objet de requête Flask
        
    Returns:
        Adresse IP du client
    """
    try:
        # Vérifier si l'IP est dans le header X-Forwarded-For
        if request.headers.get('X-Forwarded-For'):
            ip = request.headers.get('X-Forwarded-For').split(',')[0].strip()
            return ip
        
        # Vérifier si l'IP est dans le header X-Real-IP
        if request.headers.get('X-Real-IP'):
            return request.headers.get('X-Real-IP').strip()
        
        # Retourner l'IP du client direct
        return request.remote_addr
        
    except Exception as e:
        print(f"[ERROR] Failed to extract IP: {e}")
        return '0.0.0.0'


def format_bytes(bytes_count: int) -> str:
    """
    Formate un nombre d'octets en une chaîne lisible
    
    Args:
        bytes_count: Nombre d'octets
        
    Returns:
        Chaîne formatée (ex: "1.5 MB")
    """
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_count < 1024:
            return f"{bytes_count:.2f} {unit}"
        bytes_count /= 1024
    return f"{bytes_count:.2f} PB"


def parse_user_agent(user_agent: str) -> Dict:
    """
    Analyse un User-Agent et extrait les informations
    
    Args:
        user_agent: Chaîne User-Agent
        
    Returns:
        Dictionnaire avec les informations du navigateur
    """
    if not user_agent:
        return {'browser': 'Unknown', 'version': 'Unknown', 'os': 'Unknown'}
    
    # Détecter le navigateur
    browser = 'Unknown'
    version = 'Unknown'
    os = 'Unknown'
    
    if 'Chrome' in user_agent:
        browser = 'Chrome'
        match = re.search(r'Chrome/(\d+\.\d+\.\d+\.\d+)', user_agent)
        if match:
            version = match.group(1)
    elif 'Firefox' in user_agent:
        browser = 'Firefox'
        match = re.search(r'Firefox/(\d+\.\d+)', user_agent)
        if match:
            version = match.group(1)
    elif 'Safari' in user_agent and 'Chrome' not in user_agent:
        browser = 'Safari'
        match = re.search(r'Version/(\d+\.\d+)', user_agent)
        if match:
            version = match.group(1)
    elif 'MSIE' in user_agent or 'Trident' in user_agent:
        browser = 'Internet Explorer'
        match = re.search(r'(MSIE \d+\.\d+|rv:(\d+\.\d+))', user_agent)
        if match:
            version = match.group(1)
    elif 'Edge' in user_agent:
        browser = 'Edge'
        match = re.search(r'Edg/(\d+\.\d+)', user_agent)
        if match:
            version = match.group(1)
    
    # Détecter le système d'exploitation
    if 'Windows' in user_agent:
        os = 'Windows'
    elif 'Mac' in user_agent:
        os = 'macOS'
    elif 'Linux' in user_agent:
        os = 'Linux'
    elif 'Android' in user_agent:
        os = 'Android'
    elif 'iPhone' in user_agent or 'iPad' in user_agent:
        os = 'iOS'
    
    return {
        'browser': browser,
        'version': version,
        'os': os
    }


def is_valid_ip(ip: str) -> bool:
    """
    Vérifie si une adresse IP est valide
    
    Args:
        ip: Adresse IP à vérifier
        
    Returns:
        True si l'IP est valide, False sinon
    """
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def generate_attack_report(logs: List[Dict]) -> Dict:
    """
    Génère un rapport d'attaque à partir des logs
    
    Args:
        logs: Liste des logs de requêtes
        
    Returns:
        Dictionnaire avec les statistiques d'attaque
    """
    report = {
        'total_requests': len(logs),
        'suspicious_requests': 0,
        'attack_types': {},
        'severity_levels': {},
        'top_ips': {},
        'top_paths': {},
        'timeline': {}
    }
    
    for log in logs:
        # Compter les requêtes suspectes
        if log.get('is_suspicious', 0):
            report['suspicious_requests'] += 1
        
        # Compter les types d'attaque
        attack_type = log.get('attack_type', 'unknown')
        if attack_type != 'unknown':
            report['attack_types'][attack_type] = report['attack_types'].get(attack_type, 0) + 1
        
        # Compter les niveaux de sévérité
        severity = log.get('severity', 'low')
        report['severity_levels'][severity] = report['severity_levels'].get(severity, 0) + 1
        
        # Compter les IPs
        ip = log.get('ip_address', 'unknown')
        report['top_ips'][ip] = report['top_ips'].get(ip, 0) + 1
        
        # Compter les chemins
        path = log.get('path', 'unknown')
        report['top_paths'][path] = report['top_paths'].get(path, 0) + 1
        
        # Compter par heure
        timestamp = log.get('timestamp', '')
        hour = timestamp.split(':')[0] if ':' in timestamp else timestamp
        report['timeline'][hour] = report['timeline'].get(hour, 0) + 1
    
    # Trier les résultats
    report['attack_types'] = dict(sorted(report['attack_types'].items(), key=lambda x: x[1], reverse=True))
    report['severity_levels'] = dict(sorted(report['severity_levels'].items(), key=lambda x: x[1], reverse=True))
    report['top_ips'] = dict(sorted(report['top_ips'].items(), key=lambda x: x[1], reverse=True)[:10])
    report['top_paths'] = dict(sorted(report['top_paths'].items(), key=lambda x: x[1], reverse=True)[:10])
    report['timeline'] = dict(sorted(report['timeline'].items()))
    
    return report


def format_timestamp(timestamp: str) -> str:
    """
    Formate un timestamp pour l'affichage
    
    Args:
        timestamp: Timestamp à formater
        
    Returns:
        Timestamp formaté
    """
    try:
        dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        return dt.strftime('%Y-%m-%d %H:%M:%S')
    except:
        return timestamp


def sanitize_input(input_str: str) -> str:
    """
    Nettoie une chaîne d'entrée pour éviter les injections
    
    Args:
        input_str: Chaîne à nettoyer
        
    Returns:
        Chaîne nettoyée
    """
    if not input_str:
        return ''
    
    # Supprimer les caractères de contrôle
    import html
    return html.escape(input_str)


def detect_threat_level(log: Dict) -> str:
    """
    Détecte le niveau de menace d'une requête
    
    Args:
        log: Dictionnaire du log
        
    Returns:
        Niveau de menace ('low', 'medium', 'high', 'critical')
    """
    severity = log.get('severity', 'low')
    
    # Si la requête est marquée comme suspecte, retourner la sévérité
    if log.get('is_suspicious', 0):
        return severity
    
    # Sinon, analyser la requête pour déterminer le niveau de menace
    path = log.get('path', '')
    method = log.get('method', '')
    post_data = log.get('post_data', '')
    
    # Requêtes vers des endpoints sensibles
    sensitive_paths = ['/admin', '/wp-admin', '/phpmyadmin', '/login', '/api/v1/users']
    if any(p in path for p in sensitive_paths):
        return 'medium'
    
    # Méthodes HTTP suspectes
    if method not in ['GET', 'POST']:
        return 'medium'
    
    # Données POST suspectes
    if post_data:
        if len(post_data) > 10000:  # Requête très longue
            return 'medium'
        if 'password' in post_data.lower() or 'passwd' in post_data.lower():
            return 'medium'
    
    return 'low'
