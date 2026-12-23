from __future__ import annotations

from typing import Any
import torch
from laya import Router  # pip install laya
from pathlib import Path
import json

DEFAULT_TRIAGE_QUESTIONS: dict[str, dict[str, Any]] = {
    "triage_category": {
        "type": "choice",
        "instructions": "Classify this normalized Windows log event for security operations center triage.",
        "criteria": {
            "benign_routine": (
                "Routine system background activity, normal service startup, or standard telemetry with no suspicious indicators."
            ),
            "suspicious_activity": (
                "Anomalous process behavior, unusual network connections, credential/auth anomalies, or policy/firewall events needing review."
            ),
            "high_risk_escalation": (
                "Strong indicators of intrusion, defense evasion, suspicious execution, or privilege/access abuse requiring deep investigation."
            ),
        },
    },
    "needs_deep_investigation": {
        "type": "noul",
        "instructions": (
            "Should this Windows event be escalated to a deeper reasoning model or analyst review?"
        ),
    },
}

# Classifier using Laya
class LayaTriageClassifier:
    def __init__(self, questions: dict[str, dict[str, Any]] | None = None, escalate_threshold: float = 0.5, preload: bool = False, device: str | None = None) -> None:
        self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
        self.router = Router(preload=preload, device=self.device) 
        self.router.preload(["english"]) #
        self.questions = questions or DEFAULT_TRIAGE_QUESTIONS
        self.escalate_threshold = escalate_threshold

    def classify_batch(self, normalized_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        cache: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for ev in normalized_events:
            # try to trim duplicate events
            state = str(ev.get("summary", "")).strip() or f"EventID={ev.get('event_id', 'unknown')}"
            if state not in cache:
                cache[state] = self.router.predict(state, self.questions)

            raw_result = cache[state]
            answers = raw_result.get("answers", {})
            category_ans = answers.get("triage_category", {})
            escalate_ans = answers.get("needs_deep_investigation", {})

            chosen_category = category_ans.get("choice", "suspicious_activity")
            category_prob = category_ans.get("confidence", 0.0)
            escalate_prob = float(escalate_ans.get("noul", 0.0))

            enriched = dict(ev)
            enriched["laya"] = {
                "category": chosen_category,
                "category_probability": category_prob,
                "escalate_probability": escalate_prob,
                "escalate_to_model": (
                    chosen_category == "high_risk_escalation" or 
                    (chosen_category == "suspicious_activity" and escalate_prob >= self.escalate_threshold) or
                    (chosen_category == "benign_routine" and category_prob <= 0.5 and escalate_prob >= self.escalate_threshold)
                ),
                "routing": raw_result.get("routing", {}),
            }
            results.append(enriched)
        
        # sort events by order of importance
        PRIORITY_RANK = {
            "high_risk_escalation": 0,
            "suspicious_activity": 1,
            "benign_routine": 2,
        }

        results.sort(
            key=lambda item: (
                PRIORITY_RANK.get(str(item.get("laya", {}).get("category", "")).lower(), 1),
                not bool(item.get("laya", {}).get("escalate_to_model", False)),
                -float(item.get("laya", {}).get("escalate_probability", 0.0) or 0.0),
                -float(item.get("laya", {}).get("category_probability", 0.0) or 0.0),
                str(item.get("event_id", "")),
            )
        )
        
        print(f"Classified {len(normalized_events)} events ({len(cache)} unique summaries)")
        return results

# Write events that need escalation to the model to json file    
def write_escalations_json(events: list[dict[str, Any]],output_path: str | Path,) -> int:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        count = 0
        with path.open("w", encoding="utf-8") as f:
            for ev in events:
                laya = ev.get("laya", {})
                if not laya.get("escalate_to_model"):
                    continue

                record = {
                    "event_id": ev.get("event_id"),
                    "summary": ev.get("summary"),
                    "category": laya.get("category"),
                    "category_probability": laya.get("category_probability"),
                    "escalate_probability": laya.get("escalate_probability"),
                    "raw": ev.get("raw"),
                }
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
                count += 1
        return count
