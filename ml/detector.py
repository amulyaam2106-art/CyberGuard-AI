"""Real-time AI attack prediction engine combining Random Forest, Decision Tree, and Isolation Forest."""

import json
import os
from typing import Any, Dict, Optional

import joblib
import numpy as np
import pandas as pd

from config import Config
from ml.feature_extractor import FEATURE_COLUMNS, extract_features
from ml.train_models import train_and_save_models


class AttackDetector:
    """Ensemble ML detector predicting API request attack category and confidence."""

    ADVISORY_NOTE = (
        "ML predictions are probabilistic indicators, not guaranteed proof of an attack. "
        "Corroborate high-risk classifications with request evidence and rate telemetry."
    )

    def __init__(self, model_dir: str = Config.MODEL_DIR):
        self.model_dir = model_dir
        self.rf_model = None
        self.dt_model = None
        self.iso_model = None
        self.scaler = None
        self.label_encoder = None
        self.metrics: Dict[str, Any] = {}
        self._load_or_train()

    def _model_files_exist(self) -> bool:
        required = [
            "random_forest.joblib",
            "decision_tree.joblib",
            "isolation_forest.joblib",
            "scaler.joblib",
            "label_encoder.joblib",
        ]
        return all(os.path.exists(os.path.join(self.model_dir, name)) for name in required)

    def _load_or_train(self) -> None:
        if not self._model_files_exist():
            train_and_save_models(model_dir=self.model_dir)

        self.rf_model = joblib.load(os.path.join(self.model_dir, "random_forest.joblib"))
        self.dt_model = joblib.load(os.path.join(self.model_dir, "decision_tree.joblib"))
        self.iso_model = joblib.load(os.path.join(self.model_dir, "isolation_forest.joblib"))
        self.scaler = joblib.load(os.path.join(self.model_dir, "scaler.joblib"))
        self.label_encoder = joblib.load(os.path.join(self.model_dir, "label_encoder.joblib"))

        metrics_path = os.path.join(self.model_dir, "model_metrics.json")
        if os.path.exists(metrics_path):
            with open(metrics_path, "r", encoding="utf-8") as f:
                self.metrics = json.load(f)

    def reload(self, retrain: bool = False) -> Dict[str, Any]:
        """Reload models from disk or retrain from dataset."""
        if retrain:
            self.metrics = train_and_save_models(model_dir=self.model_dir)
        self._load_or_train()
        return self.metrics

    def predict(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze a normalized API request and return ensemble prediction details."""
        features = extract_features(request_data)
        X_df = pd.DataFrame([features], columns=FEATURE_COLUMNS).astype(float)
        X_scaled = self.scaler.transform(X_df)

        # Random Forest probabilities
        rf_probs = self.rf_model.predict_proba(X_df)[0]
        rf_idx = int(np.argmax(rf_probs))
        rf_label = str(self.label_encoder.inverse_transform([rf_idx])[0])
        rf_conf = float(rf_probs[rf_idx]) * 100.0

        # Decision Tree probabilities
        dt_probs = self.dt_model.predict_proba(X_df)[0]
        dt_idx = int(np.argmax(dt_probs))
        dt_label = str(self.label_encoder.inverse_transform([dt_idx])[0])
        dt_conf = float(dt_probs[dt_idx]) * 100.0

        # Isolation Forest anomaly score (higher negative decision_function => more anomalous)
        iso_pred = int(self.iso_model.predict(X_scaled)[0])  # -1 anomaly, 1 normal
        raw_decision = float(self.iso_model.decision_function(X_scaled)[0])
        is_anomaly = iso_pred == -1
        # Map decision_function roughly into [0, 1] anomaly intensity
        anomaly_intensity = round(max(0.0, min(1.0, 0.5 - raw_decision)), 4)

        # Weighted ensemble probabilities (RF 65% + DT 35%)
        ensemble_probs = 0.65 * rf_probs + 0.35 * dt_probs
        ens_idx = int(np.argmax(ensemble_probs))
        predicted_label = str(self.label_encoder.inverse_transform([ens_idx])[0])
        confidence = float(ensemble_probs[ens_idx]) * 100.0

        # Anomaly escalation safeguard: if Isolation Forest flags severe anomaly
        # and supervised ensemble says Normal Traffic with weak margin, mark Suspicious Activity
        if predicted_label == "Normal Traffic" and is_anomaly and anomaly_intensity >= 0.62:
            predicted_label = "Suspicious Activity"
            confidence = round(max(55.0, min(85.0, anomaly_intensity * 100.0)), 2)

        is_malicious = predicted_label != "Normal Traffic"

        # Severity classification
        if not is_malicious:
            severity = "Info"
        elif predicted_label in ("SQL Injection", "XSS Attack") and confidence >= 75:
            severity = "Critical"
        elif confidence >= 80 or predicted_label == "Brute Force Attack":
            severity = "High"
        elif confidence >= 60:
            severity = "Medium"
        else:
            severity = "Low"

        return {
            "predicted_label": predicted_label,
            "confidence_score": round(confidence, 2),
            "is_malicious": is_malicious,
            "severity": severity,
            "is_anomaly": is_anomaly,
            "anomaly_score": anomaly_intensity,
            "models": {
                "random_forest": {"label": rf_label, "confidence": round(rf_conf, 2)},
                "decision_tree": {"label": dt_label, "confidence": round(dt_conf, 2)},
                "isolation_forest": {
                    "status": "Anomaly" if is_anomaly else "Normal",
                    "anomaly_score": anomaly_intensity,
                },
            },
            "features": features,
            "advisory_note": self.ADVISORY_NOTE,
        }


_detector_instance: Optional[AttackDetector] = None


def get_detector(model_dir: str = Config.MODEL_DIR) -> AttackDetector:
    """Singleton accessor for the AttackDetector (reloads if model_dir changes)."""
    global _detector_instance
    if _detector_instance is None or _detector_instance.model_dir != model_dir:
        _detector_instance = AttackDetector(model_dir=model_dir)
    return _detector_instance
