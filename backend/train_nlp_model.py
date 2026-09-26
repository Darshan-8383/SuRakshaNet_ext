"""
train_nlp_model.py
---------------------
Trains the NLP page-content classifier: TF-IDF vectorizer + Logistic
Regression, distinguishing legitimate government-scheme page text from
phishing/scam-style content (urgency language, credential/OTP requests,
prize-claim patterns, etc).

Run:
    python train_nlp_model.py
Produces:
    model/nlp_pipeline.pkl
    model/nlp_model_metrics.json
"""

import json
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

DATA_PATH = "data/page_text_dataset.csv"
MODEL_PATH = "model/nlp_pipeline.pkl"
METRICS_PATH = "model/nlp_model_metrics.json"


def main():
    df = pd.read_csv(DATA_PATH)
    X_train, X_test, y_train, y_test = train_test_split(
        df["text"], df["label"], test_size=0.2, random_state=42, stratify=df["label"]
    )

    pipeline = Pipeline([
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2), max_features=5000, stop_words="english", min_df=2
        )),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced")),
    ])
    pipeline.fit(X_train, y_train)

    y_pred = pipeline.predict(X_test)
    metrics = {
        "accuracy": round(accuracy_score(y_test, y_pred), 4),
        "precision": round(precision_score(y_test, y_pred), 4),
        "recall": round(recall_score(y_test, y_pred), 4),
        "f1_score": round(f1_score(y_test, y_pred), 4),
        "n_train": len(X_train), "n_test": len(X_test),
    }
    print(json.dumps(metrics, indent=2))

    joblib.dump(pipeline, MODEL_PATH)
    with open(METRICS_PATH, "w") as f:
        json.dump(metrics, f, indent=2)
    print(f"Saved {MODEL_PATH}, {METRICS_PATH}")


if __name__ == "__main__":
    main()
