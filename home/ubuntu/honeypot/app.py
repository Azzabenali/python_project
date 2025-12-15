'''
Point d'entrée principal du Honeypot HTTP avec Flask
'''

import os
import json
from datetime import datetime
from flask import Flask, request, render_template, jsonify, Response, redirect, url_for, session, flash
from functools import wraps

from config import (
    HOST, PORT, DEBUG, SECRET_KEY, ADMIN_USERNAME, ADMIN_PASSWORD, 
    FAKE_ENDPOINTS, SIMULATED_RESPONSES, WHITELISTED_IPS, BLACKLISTED_IPS
)
from database import DatabaseManager
from utils import is_suspicious_request, extract_ip_from_request, sanitize_input

# Initialisation de l'application Flask
app = Flask(__name__)
app.secret_key = SECRET_KEY

# Initialisation du gestionnaire de base de données
db_manager = DatabaseManager()

# Décorateur pour protéger les routes admin
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'logged_in' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Route de connexion pour l'interface d'administration
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session['logged_in'] = True
            flash('Connexion réussie !', 'success')
            return redirect(url_for('admin_dashboard'))
        else:
            flash('Identifiants incorrects', 'danger')
            
    return render_template('login.html')

# Route de déconnexion
@app.route('/logout')
@login_required
def logout():
    session.pop('logged_in', None)
    flash('Vous avez été déconnecté', 'info')
    return redirect(url_for('login'))

# Route principale du honeypot qui capture toutes les requêtes
@app.route('/<path:path>', methods=['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS'])
@app.route('/', defaults={'path': ''}, methods=['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS'])
def honeypot(path):
    client_ip = extract_ip_from_request(request)
    
    # Ignorer les IPs sur liste blanche
    if client_ip in WHITELISTED_IPS:
        return Response("Not Found", status=404)
        
    # Bloquer les IPs sur liste noire
    if client_ip in BLACKLISTED_IPS:
        return Response("Forbidden", status=403)

    # Collecte des données de la requête
    request_data = {
        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        'ip_address': client_ip,
        'method': request.method,
        'path': sanitize_input(f'/{path}'),
        'user_agent': request.headers.get('User-Agent', ''),
        'referer': request.headers.get('Referer', ''),
        'headers': json.dumps(dict(request.headers), indent=2),
        'query_params': json.dumps(request.args, indent=2),
        'post_data': sanitize_input(request.get_data(as_text=True)),
        'cookies': json.dumps(request.cookies, indent=2),
    }

    # Détection des requêtes suspectes
    is_suspicious, attack_type, severity = is_suspicious_request(request_data)
    request_data['is_suspicious'] = int(is_suspicious)
    request_data['attack_type'] = attack_type
    request_data['severity'] = severity

    # Réponse simulée
    if f'/{path}' in FAKE_ENDPOINTS:
        response_config = SIMULATED_RESPONSES.get('login', SIMULATED_RESPONSES['404'])
    else:
        response_config = SIMULATED_RESPONSES['404']
        
    response = Response(response_config['content'], status=response_config['status'])
    request_data['response_status'] = response.status_code
    request_data['response_size'] = len(response.get_data())

    # Enregistrement dans la base de données
    db_manager.log_request(request_data)

    return response

# Interface d'administration
@app.route('/admin')
@login_required
def admin_dashboard():
    stats = db_manager.get_statistics()
    return render_template('admin/dashboard.html', stats=stats)

@app.route('/admin/logs')
@login_required
def view_logs():
    logs = db_manager.get_all_requests(limit=200)
    return render_template('admin/logs.html', logs=logs)

@app.route('/admin/suspicious')
@login_required
def view_suspicious_logs():
    logs = db_manager.get_suspicious_requests(limit=100)
    return render_template('admin/suspicious.html', logs=logs)

@app.route('/admin/ips')
@login_required
def view_top_ips():
    ips = db_manager.get_top_ips(limit=20)
    return render_template('admin/ips.html', ips=ips)

@app.route('/admin/export/<string:format>')
@login_required
def export_logs(format):
    filepath = db_manager.export_logs(format)
    if filepath:
        flash(f'Logs exportés avec succès vers {filepath}', 'success')
    else:
        flash('Erreur lors de l\'exportation des logs', 'danger')
    return redirect(url_for('admin_dashboard'))

if __name__ == '__main__':
    if not os.path.exists('templates/admin'):
        os.makedirs('templates/admin')
    if not os.path.exists('static/css'):
        os.makedirs('static/css')
    if not os.path.exists('static/js'):
        os.makedirs('static/js')
        
    app.run(host=HOST, port=PORT, debug=DEBUG)
