"""Content-based phishing classifier trained from a labeled CSV dataset."""

import csv
from functools import lru_cache
import os
from pathlib import Path
import sys

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import FeatureUnion
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline


DATASET_PATH = Path(
    os.environ.get(
        "PHISHING_DATASET_PATH",
        Path(__file__).parent / "data" / "email_dataset.csv",
    )
)
MODEL_PATH = Path(
    os.environ.get(
        "PHISHING_MODEL_PATH",
        Path(__file__).parent / "models" / "phishing_model.joblib",
    )
)

csv.field_size_limit(sys.maxsize)


def load_dataset(dataset_path=DATASET_PATH):
    """Load the project CSV schema or Kaggle's native Email Text/Email Type schema."""
    if not dataset_path.is_file():
        raise FileNotFoundError(f"Training dataset not found: {dataset_path}")

    with dataset_path.open("r", encoding="utf-8", newline="") as dataset_file:
        reader = csv.DictReader(dataset_file)
        fieldnames = set(reader.fieldnames or [])
        if {"text", "label"}.issubset(fieldnames):
            text_column, label_column = "text", "label"
        elif {"Email Text", "Email Type"}.issubset(fieldnames):
            text_column, label_column = "Email Text", "Email Type"
        else:
            raise ValueError(
                "Training dataset must contain text/label or Email Text/Email Type columns"
            )

        rows = []
        for row_number, row in enumerate(reader, start=2):
            text = (row.get(text_column) or "").strip()
            label = (row.get(label_column) or "").strip().lower()
            if label in {"1", "phishing", "phishing email"}:
                numeric_label = 1
            elif label in {"0", "legitimate", "safe", "safe email", "legitimate email"}:
                numeric_label = 0
            else:
                raise ValueError(
                    f"Invalid training row {row_number}: unsupported label '{label}'"
                )
            if text:
                rows.append((text, numeric_label))

    if len({label for _, label in rows}) < 2:
        raise ValueError("Training dataset must contain both legitimate and phishing examples")
    return rows


def build_model():
    """Build a text model using word and character features."""
    return Pipeline(
        [
            (
                "features",
                FeatureUnion(
                    [
                        ("word", TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=2)),
                        (
                            "character",
                            TfidfVectorizer(
                                analyzer="char",
                                ngram_range=(3, 5),
                                min_df=2,
                                sublinear_tf=True,
                            ),
                        ),
                    ]
                ),
            ),
            ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced")),
        ]
    )


@lru_cache(maxsize=1)
def _get_model():
    """Train once per process and reuse the classifier for later requests."""
    if MODEL_PATH.is_file():
        return joblib.load(MODEL_PATH)

    messages, labels = zip(*load_dataset())
    model = build_model()
    model.fit(messages, labels)
    return model


def ml_analyze(email_text):
    """Return the classifier decision, label, and phishing probability."""
    if not email_text or not email_text.strip():
        return {"flag": False, "label": "legitimate", "confidence": 0.0}

    model = _get_model()
    probabilities = model.predict_proba([email_text])[0]
    phishing_probability = float(probabilities[list(model.classes_).index(1)])
    flag = phishing_probability >= 0.5
    return {
        "flag": flag,
        "label": "phishing" if flag else "legitimate",
        "confidence": round(phishing_probability if flag else 1 - phishing_probability, 4),
    }


def ml_detect(email_text):
    """Keep the original boolean API for existing callers."""
    return ml_analyze(email_text)["flag"]
