from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
    accuracy_score
)
from time import perf_counter

CASES = [
    ("AUTH-01", "Authentication", 35, 10, 1),
    ("AUTH-02", "Authentication", 18, 10, 1),
    ("AUTH-03", "Authentication", 3, 10, 0),
    ("AUTH-04", "Authentication", 8, 10, 1),
    ("IAM-01", "Access Control", 18, 5, 1),
    ("IAM-02", "Access Control", 1, 5, 0),
    ("IAM-03", "Access Control", 6, 5, 0),
    ("CLOUD-01", "Cloud Policy", 25, 8, 1),
    ("CLOUD-02", "Cloud Policy", 2, 8, 0),
    ("CLOUD-03", "Cloud Policy", 7, 8, 1),
    ("AI-01", "AI Security", 20, 5, 1),
    ("AI-02", "AI Security", 1, 5, 0),
    ("AI-03", "AI Security", 6, 5, 0),
    ("AI-04", "AI Security", 15, 5, 1),
    ("AUTH-05", "Authentication", 2, 10, 0),
    ("IAM-04", "Access Control", 12, 5, 1)
]

def benchmark():
    start = perf_counter()
    expected = []
    predicted = []
    results = []

    for case_id, category, value, threshold, label in CASES:
        prediction = int(value >= threshold)

        expected.append(label)
        predicted.append(prediction)

        outcome = {
            (1, 1): "TRUE_POSITIVE",
            (0, 0): "TRUE_NEGATIVE",
            (0, 1): "FALSE_POSITIVE",
            (1, 0): "FALSE_NEGATIVE"
        }[(label, prediction)]

        results.append({
            "case_id": case_id,
            "category": category,
            "value": value,
            "threshold": threshold,
            "expected": label,
            "predicted": prediction,
            "outcome": outcome
        })

    tn, fp, fn, tp = confusion_matrix(
        expected, predicted, labels=[0, 1]
    ).ravel()

    return {
        "scope": "Labeled synthetic benchmark",
        "total_cases": len(CASES),
        "true_positives": int(tp),
        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "accuracy": round(accuracy_score(expected, predicted)*100, 2),
        "precision": round(precision_score(expected, predicted)*100, 2),
        "recall": round(recall_score(expected, predicted)*100, 2),
        "f1_score": round(f1_score(expected, predicted)*100, 2),
        "duration_ms": round((perf_counter()-start)*1000, 2),
        "results": results
    }
