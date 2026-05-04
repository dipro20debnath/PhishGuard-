# PhishGuard - Flask Web Application
# Main application file with routes, database, and ML prediction logic.
# AI Assistance: This file was developed with assistance from Google Gemini (Antigravity).

import os
import json
import sqlite3
from datetime import datetime

from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, g
import joblib
import numpy as np

from helpers import (
    extract_features, get_risk_breakdown,
    calculate_risk_score, check_google_safe_browsing
)

# ── App Configuration ──────────────────────────────────────────────────────

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'phishguard-cs50-secret-key-2026')

# Google Safe Browsing API key (optional)
GOOGLE_API_KEY = os.environ.get('GOOGLE_SAFE_BROWSING_API_KEY', '')

# Load ML model
MODEL_PATH = os.path.join('model', 'phishguard_model.pkl')
model_data = None
if os.path.exists(MODEL_PATH):
    model_data = joblib.load(MODEL_PATH)
    print(f"[+] Model loaded successfully (accuracy: {model_data['accuracy']:.1%})")
else:
    print("[!] Warning: Model not found. Run 'python model.py' first.")


# ── Database ───────────────────────────────────────────────────────────────

DATABASE = 'phishguard.db'


def get_db():
    """Get database connection for current request."""
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    """Close database connection at end of request."""
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    """Initialize the database schema."""
    db = sqlite3.connect(DATABASE)
    db.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            is_phishing INTEGER NOT NULL,
            risk_score REAL NOT NULL,
            features_json TEXT NOT NULL,
            risk_breakdown TEXT NOT NULL,
            safe_browsing TEXT,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    db.commit()
    db.close()


# Initialize DB on startup
init_db()


# ── Helper Functions ───────────────────────────────────────────────────────

def get_stats():
    """Get scan statistics for the dashboard."""
    db = get_db()
    total = db.execute('SELECT COUNT(*) FROM scans').fetchone()[0]
    threats = db.execute('SELECT COUNT(*) FROM scans WHERE is_phishing = 1').fetchone()[0]
    safe = total - threats
    return {'total': total, 'threats': threats, 'safe': safe}


def predict_url(url):
    """Run ML prediction on a URL and return full analysis."""
    # Extract features
    features = extract_features(url)

    # ML prediction
    if model_data:
        feature_cols = model_data['feature_cols']
        feature_values = np.array([[features[col] for col in feature_cols]])
        prediction = model_data['model'].predict(feature_values)[0]
        proba = model_data['model'].predict_proba(feature_values)[0]
        phishing_proba = proba[1]
    else:
        # Fallback: rule-based prediction
        danger_count = sum([
            features['has_ip_address'],
            features['has_at_symbol'],
            features['has_suspicious_keywords'] > 0,
            features['has_suspicious_tld'],
            not features['has_https'],
            features['subdomain_count'] > 2,
        ])
        prediction = 1 if danger_count >= 3 else 0
        phishing_proba = min(danger_count / 6.0, 1.0)

    # Risk breakdown
    risk_breakdown = get_risk_breakdown(features)

    # Risk score
    risk_score = calculate_risk_score(features, phishing_proba)

    # Google Safe Browsing check
    safe_browsing = check_google_safe_browsing(url, GOOGLE_API_KEY)

    # If Google flags it, override to phishing
    if safe_browsing and safe_browsing.get('flagged'):
        prediction = 1
        risk_score = max(risk_score, 85.0)

    return {
        'url': url,
        'is_phishing': int(prediction),
        'risk_score': risk_score,
        'phishing_proba': round(phishing_proba * 100, 1),
        'features': features,
        'risk_breakdown': risk_breakdown,
        'safe_browsing': safe_browsing,
        'verdict': 'PHISHING DETECTED' if prediction == 1 else 'LIKELY SAFE',
    }


# ── Routes ─────────────────────────────────────────────────────────────────

@app.route('/')
def index():
    """Home page with URL scanner."""
    stats = get_stats()
    return render_template('index.html', stats=stats)


@app.route('/scan', methods=['POST'])
def scan():
    """Scan a URL for phishing indicators."""
    url = request.form.get('url', '').strip()

    if not url:
        flash('Please enter a URL to scan.', 'error')
        return redirect(url_for('index'))

    # Add scheme if missing
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    # Run prediction
    result = predict_url(url)

    # Save to database
    db = get_db()
    cursor = db.execute(
        '''INSERT INTO scans (url, is_phishing, risk_score, features_json,
           risk_breakdown, safe_browsing)
           VALUES (?, ?, ?, ?, ?, ?)''',
        (
            result['url'],
            result['is_phishing'],
            result['risk_score'],
            json.dumps(result['features']),
            json.dumps(result['risk_breakdown']),
            json.dumps(result['safe_browsing']) if result['safe_browsing'] else None
        )
    )
    db.commit()
    scan_id = cursor.lastrowid

    return redirect(url_for('result', scan_id=scan_id))


@app.route('/result/<int:scan_id>')
def result(scan_id):
    """Display scan result."""
    db = get_db()
    scan = db.execute('SELECT * FROM scans WHERE id = ?', (scan_id,)).fetchone()

    if scan is None:
        flash('Scan not found.', 'error')
        return redirect(url_for('index'))

    # Parse JSON fields
    scan_data = dict(scan)
    scan_data['features'] = json.loads(scan_data['features_json'])
    scan_data['risk_breakdown'] = json.loads(scan_data['risk_breakdown'])
    scan_data['safe_browsing'] = json.loads(scan_data['safe_browsing']) if scan_data['safe_browsing'] else None

    return render_template('result.html', scan=scan_data)


@app.route('/history')
def history():
    """Display scan history."""
    db = get_db()
    scans = db.execute(
        'SELECT * FROM scans ORDER BY scanned_at DESC LIMIT 100'
    ).fetchall()
    stats = get_stats()
    return render_template('history.html', scans=scans, stats=stats)


@app.route('/history/clear', methods=['POST'])
def clear_history():
    """Clear all scan history."""
    db = get_db()
    db.execute('DELETE FROM scans')
    db.commit()
    flash('Scan history cleared.', 'success')
    return redirect(url_for('history'))


@app.route('/about')
def about():
    """About page."""
    model_info = None
    if model_data:
        model_info = {
            'accuracy': round(model_data['accuracy'] * 100, 1),
            'features': len(model_data['feature_cols']),
            'feature_names': model_data['feature_cols']
        }
    return render_template('about.html', model_info=model_info)


@app.route('/api/scan', methods=['POST'])
def api_scan():
    """JSON API endpoint for scanning URLs."""
    data = request.get_json()
    if not data or 'url' not in data:
        return jsonify({'error': 'Missing url parameter'}), 400

    url = data['url'].strip()
    if not url:
        return jsonify({'error': 'Empty URL'}), 400

    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url

    result = predict_url(url)
    return jsonify(result)


# ── Error Handlers ─────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return render_template('layout.html', error='Page not found'), 404


@app.errorhandler(500)
def server_error(e):
    return render_template('layout.html', error='Internal server error'), 500


# ── Main ───────────────────────────────────────────────────────────────────

if __name__ == '__main__':
    app.run(debug=True, port=5000)
