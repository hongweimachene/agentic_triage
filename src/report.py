import json
from pathlib import Path
import sys
from ollama import Client
from typing import Any
from collections import Counter

SYSTEM_PROMPT = """You are writing a concise SOC triage report from pre-aggregated JSON statistics gathered from a security event log. 
You are provided the data from user input. These statistics come from bunch of log events that an agent has provided context for. 
Do NOT invent counts or event IDs not present in the input. You MUST include numbers from the stats provided.
Produce Markdown with:
1. Executive Summary
2. Verdict & Severity Breakdown of Events. Provide the exact numbers for each category that the verdict marked. Count the different serverity counts, 1-5 (use the exact counts provided).
Write tables that include these findings.
3. Top Human-Escalation Findings, cite directly from top_escalations
4. Summarize MITRE ATT&CK techniques from the stats provided. Provide mitre_counts numbers. Write tables that include these findings.
5. Recommended Next Steps
You MUST cite numbers from the stats provided. You must include all counts provided. Don't talk about only one event.
Do NOT include any other fluff that is not specified or ask questions.
Do NOT ask user if they have any further questions.
"""

# Summarize model output, including events that need human review
def summarize_triage(triage_path: str | Path, top_n_escalations: int = 15,) -> dict[str, Any]:
    
    path = Path(triage_path)
    verdicts: Counter[str] = Counter()
    severities: Counter[str] = Counter()
    laya_categories: Counter[str] = Counter()
    escalated_items: list[dict[str, Any]] = []
    mitre_counts: Counter[str] = Counter()
    total = 0
    try: 
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue

                row = json.loads(line)
                total += 1

                laya = row.get("laya") or {}
                model = row.get("model") or {}

                verdict = str(model.get("verdict", "unknown"))
                severity = model.get("severity", "unknown")
                category = str(laya.get("category", "unknown"))
                mitre_techs=model.get("mitre_techniques", [])

                for tech in model.get("mitre_techniques") or []:
                    tid=tech.get("id")
                    name=tech.get("name","")
                    if tid:
                        label = f"{tid} ({name})" if name else tid
                        mitre_counts[label] += 1

                verdicts[verdict] += 1
                severities[str(severity)] += 1
                laya_categories[category] += 1

                if verdict == "escalate_human" or str(severity) in {"4", "5"}:
                    escalated_items.append({
                        "event_id": row.get("event_id"),
                        "severity": severity,
                        "verdict": verdict,
                        "mitre_techniques": mitre_techs,
                        "summary": str(row.get("summary", ""))[:220],
                        "reasoning": str(model.get("reasoning", ""))[:220],
                        "recommended_action": model.get("recommended_action", ""),
                    })
    except FileNotFoundError as err:
        print(f"Error: {err}")
        sys.exit(1)

    # Sort highest severity first, keeping a bounded sample for the LLM roll-up
    escalated_items.sort(
        key=lambda x: int(x["severity"]) if str(x["severity"]).isdigit() else -1,
        reverse=True,
    )

    return {
        "total_triaged": total,
        "verdict_counts": dict(verdicts),
        "severity_counts": dict(severities),
        "laya_category_counts": dict(laya_categories),
        "mitre_counts": dict(mitre_counts),
        "top_mitre_techniques": [
          {"technique": k, "count": v} for k, v in mitre_counts.most_common(15)
        ],
        "high_priority_count": len(escalated_items),
        "top_escalations": escalated_items[:top_n_escalations],
    }


def _format_count_rows(counts: dict[str, Any], label_col: str) -> str:
  if not counts:
    return f"| none | 0 |\n"
  lines = []
  for k, v in sorted(counts.items(), key=lambda kv: (-int(kv[1]) if str(kv[1]).isdigit() else 0, str(kv[0]))):
    lines.append(f"| {k} | {v} |")
  return "\n".join(lines) + "\n"


def render_tables(stats: dict[str, Any]) -> str:
    verdicts = stats.get("verdict_counts") or {}
    severities = stats.get("severity_counts") or {}
    mitre_rows = stats.get("top_mitre_techniques") or []
    escalations = stats.get("top_escalations") or []

    md = [
        "## Verdict Breakdown",
        "| Verdict | Count |",
        "| --- | --- |",
        _format_count_rows(verdicts, "Verdict").rstrip(),
        "",
        "## Severity Breakdown",
        "| Severity | Count |",
        "| --- | --- |",
        _format_count_rows(severities, "Severity").rstrip(),
        "",
        "## Overall Metrics",
        "| Metric | Count |",
        "| --- | --- |",
        f"| Total Triaged | {stats.get('total_triaged', 0)} |",
        f"| High-Priority / Escalated | {stats.get('high_priority_count', 0)} |",
    ]
    md.extend([
        "",
        "## Observed MITRE ATT&CK Techniques",
        "| Technique | Count |",
        "| --- | --- |",
    ])
    if mitre_rows:
        for item in mitre_rows:
            md.append(f"| {item.get('technique', '').replace("|", "/")} | {item.get('count', 0)} |")
    else:
        md.append("| none | 0 |")

    md.extend([
        "",
        "## Top Escalations",
        "| Event ID | Summary | Verdict | Severity | MITRE IDs | Action |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    if escalations:
        for item in escalations:
            mids = ", ".join(x.get("id") for x in (item.get("mitre_techniques"))) or "-"
            action = str(item.get("recommended_action", "")).replace("|", "/")[:80]+"..."
            reasoning = str(item.get("reasoning","")).replace("|", "/")[:160]+"..."
            md.append(
                f"| {item.get('event_id', '')} | {reasoning} | {item.get('verdict', '')} | "
                f"{item.get('severity', '')} | {mids} | {action} |"
            )
    else:
        md.append("| none | - | - | - | - |")

    return "\n".join(md) + "\n"

# Have agent generate report based on stats noted in model triage output
def generate_triage_report(triage_path: str | Path, report_path: str | Path, model: str = "gemma2:2b",) -> Path:
    
    stats = summarize_triage(triage_path)
    tables = render_tables(stats)
    out_path = Path(report_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if stats["total_triaged"] == 0:
        out_path.write_text(
            "# Windows Log Triage Report\n\nNo triaged events found.\n",
            encoding="utf-8",
        )
        return out_path

    client = Client(timeout=45.0)
    user_msg = (
      f"{json.dumps(stats, ensure_ascii=False, indent=2)}"
    )
    response = client.chat(
        model=model,
        options={"temperature": 0.1,},
        messages=[
            {"role":"system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_msg}],
    )

    report_text = response["message"]["content"].strip()
    header = (
        f"# Agentic Log Triage Report\n\n"
        f"- **Source:** `{triage_path}`\n"
        f"- **Total Triaged:** {stats['total_triaged']}\n"
        f"- **High-Priority / Escalated Events:** {stats['high_priority_count']}\n\n"
    )
    out_path.write_text(header + report_text + "\n\n" + tables, encoding="utf-8")
    return out_path

