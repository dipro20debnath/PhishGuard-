# PhishGuard 🛡️ — ML-Powered Phishing URL Detector
#### Video Demo: <URL HERE>
#### Description:

## What is PhishGuard?

PhishGuard is a web-based cybersecurity tool that uses **Machine Learning** to detect phishing URLs in real-time. In today's digital world, phishing attacks remain one of the most common and dangerous cyber threats — tricking users into visiting fake websites that steal personal information, credentials, and financial data. PhishGuard aims to combat this by providing an accessible, intelligent tool that anyone can use to verify whether a URL is safe before clicking on it.

The application allows users to paste any suspicious URL into a scanner, which then extracts **16 structural and lexical features** from the URL and runs them through a trained **Random Forest classifier** to determine if the URL is legitimate or a phishing attempt. Additionally, PhishGuard integrates with the **Google Safe Browsing API** for cross-referencing URLs against Google's continuously updated threat intelligence database, adding an extra layer of verification beyond the ML model's predictions.

## How It Works

PhishGuard follows a standard machine learning pipeline for URL classification:

1. **Feature Extraction**: When a user submits a URL, the system parses it and extracts 16 features including: whether the domain is an IP address, the total URL length, whether it uses a URL shortening service, the presence of the @ symbol, double-slash redirects, dashes in the domain name, the number of subdomains, HTTPS status, domain length, digit count, special character count, the presence of suspicious keywords (like "login", "verify", "secure"), path depth, top-level domain reputation, Shannon entropy of the URL string, and the total dot count.

2. **ML Prediction**: These 16 features are fed into a pre-trained Random Forest classifier (an ensemble of 100 decision trees) which outputs a probability score indicating how likely the URL is to be a phishing attempt.

3. **Risk Scoring**: The final risk score (0-100) combines the ML model's prediction probability (weighted at 60%) with a rule-based feature analysis score (weighted at 40%) to provide a comprehensive threat assessment.

4. **Google Safe Browsing**: If configured with an API key, PhishGuard also checks the URL against Google's Safe Browsing database for known social engineering, malware, and unwanted software threats.

## Project Files

### `app.py`
The main Flask web application file. It defines all routes (`/`, `/scan`, `/result/<id>`, `/history`, `/history/clear`, `/about`, and `/api/scan`), manages the SQLite database connection, loads the pre-trained ML model on startup, and orchestrates the entire prediction pipeline. It handles URL input validation, feature extraction, ML prediction, risk score calculation, Google Safe Browsing API integration, database storage of scan results, and rendering of HTML templates. The application uses Flask's session management and flash messaging for user feedback.

### `helpers.py`
The core intelligence module containing all feature extraction and analysis logic. It defines the `extract_features()` function which parses a URL and computes all 16 security features. It also contains `get_risk_breakdown()` which generates human-readable explanations for each flagged feature, `calculate_risk_score()` which combines ML predictions with rule-based scoring, and `check_google_safe_browsing()` which interfaces with Google's API. This file also maintains lists of known URL shortening services, suspicious keywords, and suspicious top-level domains used during analysis.

### `model.py`
The machine learning training script. It contains curated lists of approximately 100 legitimate URLs (from well-known websites like Google, Amazon, GitHub, etc.) and 50 phishing URL patterns (featuring common phishing characteristics like IP addresses, suspicious TLDs, deceptive keywords, and brand impersonation). The script augments these base URLs with random path and parameter variations to create a larger training dataset. It then extracts features from each URL using the `helpers.py` module, trains a Random Forest classifier with 100 estimators, evaluates accuracy using a train/test split, prints a detailed classification report, and saves the trained model using joblib for production use.

### `templates/layout.html`
The base HTML template that all pages extend. It includes the navigation bar with the PhishGuard logo and links to Scanner, History, and About pages. It imports Google Fonts (Inter and JetBrains Mono), links the CSS stylesheet, contains the animated background grid and glow effects, provides flash message display functionality, and includes a footer with CS50 attribution.

### `templates/index.html`
The home page template featuring a hero section with a gradient headline, the URL scanner input form with a prominent "Scan URL" button, a statistics dashboard showing total scans, threats detected, and safe URLs, a "How It Works" three-step visual guide, and a grid showcasing the 8 key detection features.

### `templates/result.html`
The scan result template displaying the full threat analysis. It features an animated circular risk score gauge that fills based on the score, a verdict banner ("PHISHING DETECTED" or "LIKELY SAFE"), a Google Safe Browsing status card, a detailed threat breakdown list with color-coded risk indicators (danger, warning, safe), and a complete feature extraction table showing all 16 features with their values and status icons.

### `templates/history.html`
The scan history page showing a table of all previously scanned URLs with their verdicts, risk scores, and timestamps. It includes a stats bar, color-coded rows (red for phishing, green for safe), a clear history button, and an empty state display when no scans exist yet.

### `templates/about.html`
The about page explaining the project, the ML model's methodology, model statistics (accuracy, feature count, decision trees), the complete technology stack used, and CS50 attribution.

### `static/css/style.css`
The premium dark cybersecurity-themed CSS stylesheet. It implements a design system with CSS custom properties for consistent colors (deep navy background, neon green for safe, neon red for danger, cyan accent), glassmorphism card effects with backdrop blur, an animated grid background with floating glow orbs, responsive design with mobile breakpoints, smooth transitions and hover effects, and the risk score gauge animation.

### `static/js/main.js`
The frontend JavaScript file handling interactive elements: mobile navigation toggle, the scanning animation effect when submitting the form, the animated counter for the risk score gauge (counting up from 0 to the score with eased animation), intersection observer-based stat counter animations, and auto-dismissing flash messages.

### `data/dataset.csv`
The generated training dataset in CSV format containing all extracted features and labels for each URL sample used during model training.

### `model/phishguard_model.pkl`
The serialized (pickled) Random Forest model file saved using joblib, loaded by the Flask application on startup for real-time predictions.

## Design Decisions

I chose **Random Forest** as the classifier because it handles the mixed feature types (binary flags and numeric values) well, is resistant to overfitting, provides interpretable feature importance rankings, and delivers fast inference suitable for real-time web predictions.

The **risk scoring system** intentionally combines ML probability (60%) with rule-based analysis (40%) rather than relying solely on the model. This hybrid approach ensures that even if the ML model misses something, critical indicators like IP addresses in domains or suspicious keywords still contribute to the risk assessment.

I opted for a **dark cybersecurity theme** because it aligns with the security-focused nature of the tool and creates a professional, high-tech atmosphere that reinforces user trust in the analysis results.

The Google Safe Browsing API integration is designed to be **optional** — the application works perfectly with just the ML model, but adding an API key provides an additional verification layer against Google's global threat database.

## Technology Stack

- **Python** — Backend logic and ML pipeline
- **Flask** — Web framework for routing and templating
- **scikit-learn** — Random Forest classifier training and prediction
- **SQLite** — Lightweight database for scan history storage
- **JavaScript** — Frontend interactivity and animations
- **HTML/CSS** — Responsive dark-themed user interface
- **Google Safe Browsing API** — External threat intelligence verification

# AI Assistance: This project was developed with assistance from Google Gemini (Antigravity).
