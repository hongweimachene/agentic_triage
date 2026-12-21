import json
from pathlib import Path
import sys
from ollama import Client, ResponseError
from tqdm import tqdm
from src.mitre import apply_mitre_guard
import httpx

SYSTEM_PROMPT = """You are a Tier-2 SOC security analyst triaging Windows event logs.
Given a normalized event summary, Laya's System-1 triage scores, and selected raw fields,
decide whether it is benign noise, suspicious, or a high-severity incident requiring human intervention. 
Also match suspicious or high-severity events to Mitre ATT&CK techniques. Do NOT guess ATT&CK IDs without evidence.

Respond ONLY with valid JSON matching this schema:
{
  "verdict": "benign" | "suspicious" | "escalate_human",
  "severity": 1,
  "reasoning": "1-2 sentence explanation grounded strictly in the event fields.",
  "mitre_techniques": "list of objects (empty [] if benign or insufficient evidence), each with the following:
        - id: ATT&CK Enterprise technique of sub-technique ID,
        - name: exact technique name
        - tactic: tactic name
        - evidence: short quote/field from event justifying the match"
  "recommended_action": "brief next step for an analyst"
}

Severity scale: 1 = benign noise, 2-3 = low/informational, 4 = suspicious, 5 = critical/human intervention.
Allowed MITRE ATT&CK Enterprise IDs (Windows):
Execution:
- T1059.001 | PowerShell | PowerShell scripts, encoded commands (4104, 4103, 4688/Sysmon 1)
- T1059.003 | Windows Command Shell | Suspicious cmd.exe execution (4688, Sysmon 1)
- T1047     | Windows Management Instrumentation | wmic.exe or WMI remote execution

Persistence & Account Manipulation:
- T1053.005 | Scheduled Task | Task created/modified (4698, 4702)
- T1543.003 | Windows Service | New/modified service (7045, 4697)
- T1136     | Create Account | New local/domain user created (4720)
- T1098     | Account Manipulation | Privileged group add or password reset (4728, 4732, 4724)
- T1547.001 | Registry Run Keys / Startup Folder | Autorun persistence (Sysmon 12, 13)

Credential Access:
- T1110     | Brute Force | Repeated failed logons / lockouts (4625, 4771, 4740)
- T1110.003 | Password Spraying | Many users failing with common password (4625)
- T1003.001 | LSASS Memory | Process accessing/dumping lsass.exe (Sysmon 10, 4656)
- T1003.006 | DCSync | Directory replication / DsGetNCChanges (4662)
- T1558.003 | Kerberoasting | Kerberos TGS ticket with RC4/0x17 (4769)
- T1558.004 | AS-REP Roasting | Kerberos TGT with pre-auth type 0 (4768)

Lateral Movement:
- T1021.001 | Remote Desktop Protocol | Suspicious RDP logon (4624 Type 10)
- T1021.002 | SMB/Windows Admin Shares | ADMIN$/C$/IPC$ access, PsExec pattern (5140, 5145, 4648)

Defense Impairment:
- T1685.005 | Clear Windows Event Logs | Log cleared or wevtutil cl (1102, 104)
- T1685.001 | Disable or Modify Security/Audit Policy | Audit policy or logging tampered (4719)"""


def build_user_prompt(record: dict) -> str:
    raw = record.get("raw") or {}
    # Keep only high-signal raw fields to stay fast and avoid bloating context
    keep_keys = [
        "EventID", "Channel", "Hostname", "Application", "Image",
        "CommandLine", "ParentImage", "User", "TargetUserName",
        "SourceAddress", "DestAddress", "DestPort", "LayerName", "Message"
    ]
    trimmed_raw = {k: raw[k] for k in keep_keys if raw.get(k) not in (None, "")}
    if "Message" in trimmed_raw:
        trimmed_raw["Message"] = str(trimmed_raw["Message"])[:300]

    payload = {
        "event_id": record.get("event_id"),
        "summary": record.get("summary"),
        "laya_category": record.get("category"),
        "laya_category_probability": record.get("category_probability"),
        "laya_escalate_probability": record.get("escalate_probability"),
        "raw_excerpt": trimmed_raw,
    }
    return json.dumps(payload, ensure_ascii=False)

# Runs model on the filtered logs according to the system prompt. Returns tuple containing # of processed events, # of suspicious events, # of events model escalated to human
def model_triage(input_path: str | Path, output_path: str | Path , model: str = "gemma3:4b", max_events: int | None = None,):
    in_path = Path(input_path)
    out_path = Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    processed = 0
    suspicious = 0
    high_risk = 0
    client = Client(timeout=120.0)

    try: 
        with in_path.open("r", encoding="utf-8") as fin, out_path.open("w", encoding="utf-8") as fout:
            lines = [line for line in fin if line.strip()]
            if max_events is not None:
                lines=lines[:max(1, max_events)]
            total = len(lines)
            # set up progress bar
            pbar = tqdm(lines, total = total, desc=f"Model is processing {total} logs", unit="event")

            for i, line in enumerate(pbar, start=1):
                record = json.loads(line)
                event_id = str(record.get("event_id",""))
                raw_content = ""
                pbar.set_postfix_str(f"Currently processing event {i}/{total}, at event ID = {event_id}")
                try:
                    response = client.chat(
                        model=model,
                        format="json",
                        options={
                            "temperature": 0.15,
                            "num_predict": 1200,
                            "repeat_penalty" : 1.15,
                            "repeat_last_n" : 64,
                        },
                        messages=[
                            {"role": "system", "content": SYSTEM_PROMPT},
                            {"role": "user", "content": build_user_prompt(record)},
                        ],
                    )
                    raw_content = response["message"]["content"]
                    model_verdict = json.loads(raw_content)
                # catch model errors 
                except ResponseError as err:
                    raw_content="Response error"
                    model_verdict = {
                        "verdict": "ResponseError",
                        "severity": 0,
                        "reasoning": err.error,
                        "mitre_techniques":[],
                        "recommended_action": "Manual review required",
                    }
                except (httpx.TimeoutException, httpx.NetworkError) as err:
                    model_verdict = {
                        "verdict": "TimeoutException",
                        "severity": 0,
                        "reasoning": "Model response timed out",
                        "mitre_techniques":[],
                        "recommended_action": "Manual review required",
                    }
                except json.JSONDecodeError:
                    model_verdict = {
                        "verdict": "parse_error",
                        "severity": 0,
                        "reasoning": raw_content,
                        "mitre_techniques":[],
                        "recommended_action": "Manual review required",
                    }

                model_verdict = apply_mitre_guard(model_verdict)

                result = {
                    "event_id": record.get("event_id"),
                    "summary": record.get("summary"),
                    "laya": {
                        "category": record.get("category"),
                        "category_probability": record.get("category_probability"),
                        "escalate_probability": record.get("escalate_probability"),
                    },
                    "model": model_verdict,
                }
                if model_verdict['verdict'] == 'suspicious': suspicious+=1
                if model_verdict['verdict'] == 'escalate_human': high_risk+=1
                fout.write(json.dumps(result, ensure_ascii=False) + "\n")
                fout.flush() 
                processed += 1
    except FileNotFoundError as err:
        print(f"Error: {err}")
        sys.exit(1)
    return processed, suspicious, high_risk
