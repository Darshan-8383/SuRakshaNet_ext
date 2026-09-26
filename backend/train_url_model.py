"""
train_url_model.py
--------------------
Trains the Random Forest Classifier used for URL-pattern based phishing
detection (one of three signals combined in predictor.py, alongside NLP
page-content analysis and visual similarity).

Run:
    python train_url_model.py
"""

import json
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

DATA_PATH = "data/phishing.csv"
MODEL_PATH = "model/rf_url_model.pkl"
FEATURES_PATH = "model/feature_list.pkl"
METRICS_PATH = "model/url_model_metrics.json"

FEATURE_COLUMNS = [
    "length_url", "qty_dot_url", "qty_hyphen_url", "qty_underline_url",
    "qty_slash_url", "qty_at_url", "qty_questionmark_url", "qty_equal_url",
    "qty_and_url", "domain_length", "qty_dot_domain", "qty_hyphen_domain",
    "domain_in_ip", "time_domain_activation", "time_domain_expiration",
    "tls_ssl_certificate", "qty_redirects", "url_shortened",
    "url_google_index", "domain_google_index", "qty_nameservers", "qty_mx_servers",
]
LABEL_COLUMN = "phishing"


def main():
    df = pd.read_csv(DATA_PATH)
    df = df[FEATURE_COLUMNS + [LABEL_COLUMN]].copy()
    df = df.replace(-1, np.nan)
    df = df.fillna(df.median(numeric_only=True))

    X, y = df[FEATURE_COLUMNS], df[LABEL_COLUMN]
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=300, max_depth=18, min_samples_split=4,
        random_state=42, n_jobs=-1, class_weight="balanced",
    )
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)

    metrics = {
        "accuracy": round(accuracy_score(y_test, y_pred), 4),
        "precision": round(precision_score(y_test, y_pred), 4),
        "recall": round(recall_score(y_test, y_pred), 4),
        "f1_score": round(f1_score(y_test, y_pred), 4),
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
        "n_train": len(X_train), "n_test": len(X_test),
    }
    print(json.dumps(metrics, indent=2))

    joblib.dump(clf, MODEL_PATH)
    joblib.dump(FEATURE_COLUMNS, FEATURES_PATH)
    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f, indent=2)
    print(f"Saved {MODEL_PATH}, {FEATURES_PATH}, {METRICS_PATH}")


if __name__ == "__main__":
    main()
