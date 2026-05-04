# PhishGuard - ML Model Training Script
# Generates synthetic training data, trains a Random Forest classifier,
# evaluates performance, and saves the model for production use.
# AI Assistance: This file was developed with assistance from Google Gemini (Antigravity).

import os
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib
from helpers import extract_features


# ── Real URL samples for training ──────────────────────────────────────────

LEGITIMATE_URLS = [
    "https://www.google.com", "https://www.youtube.com", "https://www.facebook.com",
    "https://www.amazon.com", "https://en.wikipedia.org", "https://twitter.com",
    "https://www.instagram.com", "https://www.linkedin.com", "https://www.reddit.com",
    "https://www.netflix.com", "https://www.microsoft.com", "https://www.apple.com",
    "https://github.com", "https://stackoverflow.com", "https://www.yahoo.com",
    "https://www.bing.com", "https://web.whatsapp.com", "https://zoom.us",
    "https://open.spotify.com", "https://www.pinterest.com",
    "https://www.paypal.com", "https://www.ebay.com", "https://www.walmart.com",
    "https://www.target.com", "https://www.bestbuy.com",
    "https://www.nytimes.com", "https://www.cnn.com", "https://www.bbc.com",
    "https://www.forbes.com", "https://www.bloomberg.com",
    "https://medium.com", "https://www.quora.com", "https://www.dropbox.com",
    "https://slack.com", "https://trello.com", "https://www.notion.so",
    "https://www.figma.com", "https://www.canva.com", "https://www.adobe.com",
    "https://www.salesforce.com", "https://www.oracle.com", "https://www.ibm.com",
    "https://www.python.org", "https://nodejs.org", "https://www.npmjs.com",
    "https://www.coursera.org", "https://www.udemy.com", "https://www.edx.org",
    "https://www.khanacademy.org", "https://www.codecademy.com",
    "https://www.freecodecamp.org", "https://www.hackerrank.com",
    "https://leetcode.com", "https://www.geeksforgeeks.org",
    "https://www.w3schools.com", "https://developer.mozilla.org",
    "https://www.digitalocean.com", "https://www.heroku.com",
    "https://www.netlify.com", "https://vercel.com", "https://www.cloudflare.com",
    "https://aws.amazon.com", "https://cloud.google.com",
    "https://azure.microsoft.com", "https://www.twitch.tv",
    "https://www.hulu.com", "https://www.disneyplus.com",
    "https://www.hbo.com", "https://www.crunchyroll.com",
    "https://www.zillow.com", "https://www.airbnb.com", "https://www.booking.com",
    "https://www.expedia.com", "https://www.tripadvisor.com",
    "https://www.uber.com", "https://www.lyft.com",
    "https://www.doordash.com", "https://www.grubhub.com",
    "https://www.etsy.com", "https://www.shopify.com",
    "https://www.stripe.com", "https://www.squarespace.com",
    "https://www.wordpress.com", "https://www.wix.com",
    "https://www.godaddy.com", "https://www.namecheap.com",
    "https://www.chase.com", "https://www.bankofamerica.com",
    "https://www.wellsfargo.com", "https://www.capitalone.com",
    "https://www.fidelity.com", "https://www.vanguard.com",
    "https://www.robinhood.com", "https://www.coinbase.com",
    "https://mail.google.com/mail/u/0/#inbox",
    "https://www.google.com/search?q=weather",
    "https://docs.google.com/document/d/example",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://en.wikipedia.org/wiki/Machine_learning",
]

PHISHING_URLS = [
    "http://192.168.1.1/login.html",
    "http://10.0.0.1/secure-login/verify.php",
    "http://paypal-login-verify.xyz/account/update",
    "http://secure-amazon.top/login?id=12345&ref=verify",
    "http://netflix-account-verify.ml/signin/update",
    "http://www.apple.com.verify-id.tk/login/confirm",
    "http://microsoft-support.info/verify-account/secure",
    "http://facebook.login-verify.ga/secure/auth",
    "http://secure-bankofamerica.cf/online-banking/login",
    "http://chase-secure-login.gq/verify/account/update",
    "http://amazon-order-confirm.xyz/track?id=8732649",
    "http://paypal-refund-process.top/claim/verify",
    "http://apple-id-locked.info/unlock/verify/secure",
    "http://google-security-alert.tk/signin/verify",
    "http://instagram-verify.ml/login/confirm/account",
    "http://linkedin-password-reset.ga/update/credential",
    "http://netflix-billing-update.cf/payment/verify",
    "http://ebay-dispute-resolution.gq/account/verify",
    "http://wells-fargo-alert.xyz/signin/validate",
    "http://coinbase-wallet-verify.top/login/secure",
    "http://192.168.0.1/admin/login.php?user=admin",
    "http://172.16.0.1/cgi-bin/login?redirect=bank",
    "http://signin.account-verify.validate-identity.ml/secure",
    "http://www.secure-login.bank-of-america-online.tk/verify",
    "http://update.account.verify.paypal-secure.ga/login",
    "http://confirm.identity.apple-id.validate.cf/account",
    "http://amaz0n-security.xyz/account/verify?token=abc123def",
    "http://g00gle-alert.top/signin/password/reset?uid=7382",
    "http://micr0soft-verify.info/account/unlock?ref=email",
    "http://faceb00k-login.tk/auth/verify/credential?id=9284",
    "http://bit.ly/3xPhish",
    "http://tinyurl.com/fakebank",
    "http://rb.gy/malicious",
    "http://paypal@evil-site.com/login",
    "http://secure-login@phishing.xyz/verify",
    "http://www.amazon.com@192.168.1.1/signin",
    "http://login-verify-account-secure-update-confirm.xyz/auth",
    "http://a1b2c3d4e5f6.tk/signin/verify/account/update/confirm",
    "http://xn--pple-43d.com/login/verify",
    "http://paypa1.com/verify/login/secure?token=fake",
    "http://arnazon.com/account/verify",
    "http://g00gle.com/signin/verify/account",
    "http://www.secure-login-portal.xyz/auth/verify/id/confirm/update",
    "http://banking-secure-verify.top/login?ref=email&id=123456789",
    "http://update-your-account-now.info/verify/credentials/confirm",
    "http://free-gift-card-winner.club/claim/verify?email=user",
    "http://lottery-winner-2024.online/claim/prize/verify",
    "http://urgent-account-suspended.site/login/restore",
    "http://verify-identity-now.download/secure/login/update",
    "http://account-locked-alert.stream/unlock/verify/signin",
]


def generate_augmented_urls(base_urls, label, multiplier=5):
    """Generate augmented URL variations from base URLs."""
    augmented = []
    paths = [
        '/login', '/signin', '/verify', '/account', '/update',
        '/secure', '/confirm', '/auth', '/dashboard', '/profile',
        '/settings', '/billing', '/payment', '/order', '/track',
        '/index.html', '/home', '/main', '/app', '/portal',
    ]
    params = [
        '', '?id=123', '?ref=email', '?token=abc', '?user=test',
        '?session=xyz', '?redirect=home', '?lang=en', '?v=2', '',
    ]
    rng = np.random.RandomState(42)

    for url in base_urls:
        augmented.append((url, label))
        for _ in range(multiplier - 1):
            new_url = url.rstrip('/')
            if rng.random() > 0.4:
                new_url += rng.choice(paths)
            if rng.random() > 0.5:
                new_url += rng.choice(params)
            augmented.append((new_url, label))

    return augmented


def build_dataset():
    """Build training dataset from URL lists with augmentation."""
    print("[*] Generating training dataset...")

    legit_data = generate_augmented_urls(LEGITIMATE_URLS, 0, multiplier=5)
    phish_data = generate_augmented_urls(PHISHING_URLS, 1, multiplier=8)

    print(f"    Legitimate samples: {len(legit_data)}")
    print(f"    Phishing samples:   {len(phish_data)}")

    all_data = legit_data + phish_data
    rng = np.random.RandomState(42)
    rng.shuffle(all_data)

    rows = []
    for url, label in all_data:
        features = extract_features(url)
        features['label'] = label
        features['url'] = url
        rows.append(features)

    df = pd.DataFrame(rows)
    return df


def train_model():
    """Train a Random Forest classifier on the phishing URL dataset."""
    df = build_dataset()

    # Save dataset for reference
    os.makedirs('data', exist_ok=True)
    df.to_csv('data/dataset.csv', index=False)
    print(f"[+] Dataset saved to data/dataset.csv ({len(df)} samples)")

    # Prepare features and labels
    feature_cols = [
        'has_ip_address', 'url_length', 'is_shortened', 'has_at_symbol',
        'has_double_slash_redirect', 'has_dash_in_domain', 'subdomain_count',
        'has_https', 'domain_length', 'digit_count', 'special_char_count',
        'has_suspicious_keywords', 'path_depth', 'has_suspicious_tld',
        'entropy', 'dot_count'
    ]

    X = df[feature_cols].values
    y = df['label'].values

    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print(f"\n[*] Training Random Forest Classifier...")
    print(f"    Training samples: {len(X_train)}")
    print(f"    Testing samples:  {len(X_test)}")

    # Train the model
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,
        min_samples_split=5,
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1
    )
    model.fit(X_train, y_train)

    # Evaluate
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)

    print(f"\n{'='*50}")
    print(f"  MODEL EVALUATION RESULTS")
    print(f"{'='*50}")
    print(f"\n  Accuracy: {accuracy:.4f} ({accuracy*100:.1f}%)\n")
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))

    # Feature importance
    importances = model.feature_importances_
    sorted_idx = np.argsort(importances)[::-1]
    print(f"\n  Top 10 Feature Importances:")
    print(f"  {'-'*40}")
    for i in range(min(10, len(feature_cols))):
        idx = sorted_idx[i]
        print(f"  {i+1:2d}. {feature_cols[idx]:<30s} {importances[idx]:.4f}")

    # Save model
    os.makedirs('model', exist_ok=True)
    model_path = os.path.join('model', 'phishguard_model.pkl')
    joblib.dump({
        'model': model,
        'feature_cols': feature_cols,
        'accuracy': accuracy
    }, model_path)
    print(f"\n[+] Model saved to {model_path}")
    print(f"[+] Training complete!\n")

    return model


if __name__ == '__main__':
    train_model()
