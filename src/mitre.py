from pathlib import Path

ALLOWED_MITRE_IDS = {
    "T1059.001",
    "T1059.003",
    "T1047",
    "T1053.005",
    "T1543.003",
    "T1136",
    "T1098",
    "T1547.001",
    "T1110",
    "T1110.003",
    "T1003.001",
    "T1558.003",
    "T1558.004",
    "T1021.001",
    "T1021.002",
    "T1685.005",
    "T1685.001",
}

# Function to make sure model is not hallucinating att&ck techniques
def apply_mitre_guard(model_pred: dict) -> dict:
    verdict = str(model_pred.get("verdict", "")).lower()
    try:
        severity = int(model_pred.get("severity", 0))
    except (TypeError, ValueError):
        severity = 0

    # only keep ATT&CK mappings on suspicious/high-risk events
    if verdict == "benign" and severity < 3:
        model_pred["mitre_verified"] = "N/A"
        return model_pred

    mitre_preds = model_pred.get("mitre_techniques") or []

    for item in mitre_preds:
        if item["id"] not in ALLOWED_MITRE_IDS:
            model_pred["mitre_verified"] = "invalid, needs review"
            return model_pred

    model_pred["mitre_verified"] = "verified"
    return model_pred
