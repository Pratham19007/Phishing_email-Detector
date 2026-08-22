"""Train and evaluate the phishing model on a labeled Kaggle CSV dataset."""

import argparse
from pathlib import Path

import joblib
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

from ml_detector import DATASET_PATH, MODEL_PATH, build_model, load_dataset


HARD_NEGATIVE_PATH = Path(__file__).parent / "data" / "email_dataset.csv"


def main():
    parser = argparse.ArgumentParser(description="Train the phishing email classifier")
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    parser.add_argument("--model-out", type=Path, default=MODEL_PATH)
    args = parser.parse_args()

    rows = load_dataset(args.dataset)
    if args.dataset.resolve() != HARD_NEGATIVE_PATH.resolve() and HARD_NEGATIVE_PATH.is_file():
        rows.extend(labelled for labelled in load_dataset(HARD_NEGATIVE_PATH) if labelled[1] == 0)
        print(f"Added reviewed legitimate hard negatives from {HARD_NEGATIVE_PATH}")
    texts, labels = zip(*rows)
    train_texts, test_texts, train_labels, test_labels = train_test_split(
        texts, labels, test_size=0.2, random_state=42, stratify=labels
    )

    model = build_model()
    model.fit(train_texts, train_labels)
    predictions = model.predict(test_texts)
    print(classification_report(test_labels, predictions, target_names=["legitimate", "phishing"]))

    model.fit(texts, labels)
    args.model_out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, args.model_out)
    print(f"Saved model to {args.model_out}")


if __name__ == "__main__":
    main()