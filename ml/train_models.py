"""Model training pipeline for Random Forest, Decision Tree, and Isolation Forest."""

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.tree import DecisionTreeClassifier

from config import Config
from ml.dataset_generator import generate_dataset
from ml.feature_extractor import FEATURE_COLUMNS


def train_and_save_models(
    dataset_path: str = Config.DATASET_PATH,
    model_dir: str = Config.MODEL_DIR,
    force_regenerate_dataset: bool = False,
) -> Dict[str, Any]:
    """Train Random Forest, Decision Tree, and Isolation Forest models and persist artifacts."""
    if force_regenerate_dataset or not os.path.exists(dataset_path):
        df = generate_dataset(output_path=dataset_path)
    else:
        df = pd.read_csv(dataset_path)

    X = df[FEATURE_COLUMNS].astype(float)
    y_raw = df["label"].astype(str)

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_raw)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    # 1. Random Forest Classifier
    rf_model = RandomForestClassifier(
        n_estimators=150,
        max_depth=14,
        min_samples_split=3,
        random_state=42,
        n_jobs=1,
    )
    rf_model.fit(X_train, y_train)
    rf_preds = rf_model.predict(X_test)

    # 2. Decision Tree Classifier
    dt_model = DecisionTreeClassifier(
        max_depth=10,
        min_samples_leaf=3,
        random_state=42,
    )
    dt_model.fit(X_train, y_train)
    dt_preds = dt_model.predict(X_test)

    # 3. Isolation Forest (trained exclusively on Normal Traffic for anomaly detection)
    normal_idx = label_encoder.transform(["Normal Traffic"])[0]
    X_train_normal_raw = X_train[y_train == normal_idx]
    scaler = StandardScaler()
    X_train_normal = scaler.fit_transform(X_train_normal_raw)
    X_test_scaled = scaler.transform(X_test)

    iso_model = IsolationForest(
        n_estimators=200,
        contamination=0.20,
        max_features=1.0,
        random_state=42,
        n_jobs=1,
    )
    iso_model.fit(X_train_normal)

    iso_test_raw = iso_model.predict(X_test_scaled)  # 1 = normal, -1 = anomaly
    y_test_binary_anomaly = np.where(y_test == normal_idx, 1, -1)
    iso_accuracy = accuracy_score(y_test_binary_anomaly, iso_test_raw)
    malicious_mask = y_test != normal_idx
    iso_attack_recall = float(np.mean(iso_test_raw[malicious_mask] == -1)) if np.any(malicious_mask) else 0.0

    os.makedirs(model_dir, exist_ok=True)
    joblib.dump(rf_model, os.path.join(model_dir, "random_forest.joblib"))
    joblib.dump(dt_model, os.path.join(model_dir, "decision_tree.joblib"))
    joblib.dump(iso_model, os.path.join(model_dir, "isolation_forest.joblib"))
    joblib.dump(scaler, os.path.join(model_dir, "scaler.joblib"))
    joblib.dump(label_encoder, os.path.join(model_dir, "label_encoder.joblib"))

    # Feature importances from Random Forest
    importances = sorted(
        [
            {"feature": col, "importance": round(float(imp), 4)}
            for col, imp in zip(FEATURE_COLUMNS, rf_model.feature_importances_)
        ],
        key=lambda x: x["importance"],
        reverse=True,
    )

    metrics = {
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "dataset_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "classes": list(label_encoder.classes_),
        "random_forest": {
            "accuracy": round(float(accuracy_score(y_test, rf_preds)) * 100, 2),
            "precision": round(float(precision_score(y_test, rf_preds, average="weighted", zero_division=0)) * 100, 2),
            "recall": round(float(recall_score(y_test, rf_preds, average="weighted", zero_division=0)) * 100, 2),
            "f1_score": round(float(f1_score(y_test, rf_preds, average="weighted", zero_division=0)) * 100, 2),
            "report": classification_report(
                y_test, rf_preds, target_names=label_encoder.classes_, output_dict=True, zero_division=0
            ),
        },
        "decision_tree": {
            "accuracy": round(float(accuracy_score(y_test, dt_preds)) * 100, 2),
            "precision": round(float(precision_score(y_test, dt_preds, average="weighted", zero_division=0)) * 100, 2),
            "recall": round(float(recall_score(y_test, dt_preds, average="weighted", zero_division=0)) * 100, 2),
            "f1_score": round(float(f1_score(y_test, dt_preds, average="weighted", zero_division=0)) * 100, 2),
            "report": classification_report(
                y_test, dt_preds, target_names=label_encoder.classes_, output_dict=True, zero_division=0
            ),
        },
        "isolation_forest": {
            "binary_accuracy": round(float(iso_accuracy) * 100, 2),
            "anomaly_detection_rate": round(iso_attack_recall * 100, 2),
        },
        "top_features": importances[:10],
    }

    with open(os.path.join(model_dir, "model_metrics.json"), "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    return metrics


if __name__ == "__main__":
    summary = train_and_save_models(force_regenerate_dataset=True)
    print("Models trained successfully:")
    print(f"  Random Forest Accuracy : {summary['random_forest']['accuracy']}%")
    print(f"  Decision Tree Accuracy : {summary['decision_tree']['accuracy']}%")
    print(f"  Isolation Forest Detect: {summary['isolation_forest']['anomaly_detection_rate']}%")
