from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from pathlib import Path
import json
import sys

# Returns the first non-empty value found across dot-separated key paths
def _get_nested(data: dict[str, Any], *paths: str, default: Any = None) -> Any:
  for path in paths:
    cur: Any = data
    found = True
    for part in path.split("."):
      if isinstance(cur, dict) and part in cur:
        cur = cur[part]
      elif isinstance(cur, list) and part.isdigit():
        idx = int(part)
        if 0 <= idx < len(cur):
          cur = cur[idx]
        else:
          found = False
          break
      else:
        found = False
        break
    if found and cur is not None and cur != "":
      return cur
  return default

# Converts strings or dicts into a clean label
def _stringify_name(val: Any, fallback: str = "unknown") -> str:
  if isinstance(val, str):
    return val.strip() or fallback
  if isinstance(val, dict):
    for key in ("name", "hostname", "id", "domain", "ip"):
      if val.get(key):
        return str(val[key]).strip()
  return fallback

# Return an ISO-8601 UTC timestamp string when parseable, else raw string.
def _normalize_timestamp(raw_ts: Any) -> str:
  if raw_ts is None:
    return ""
  if isinstance(raw_ts, (int, float)):
    return datetime.fromtimestamp(raw_ts, tz=timezone.utc).isoformat()
  text = str(raw_ts).strip()
  try:
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
      dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()
  except ValueError:
    return text

# Normalize flat or nested Windows JSON security/WFP/Sysmon events.
def normalize_event(event: dict[str, Any]) -> dict[str, Any]:
  timestamp = _normalize_timestamp(
      _get_nested(
          event,
          "@timestamp",
          "EventTime",
          "EventReceivedTime",
          "timestamp",
          "winlog.event_data.UtcTime",
          "UtcTime",
      )
  )

  event_id = str(
      _get_nested(
          event,
          "EventID",
          "winlog.event_id",
          "event.code",
          "event_id",
          default="unknown",
      )
  )

  channel = str(
      _get_nested(
          event,
          "Channel",
          "winlog.channel",
          "SourceName",
          "log_name",
          default="windows",
      )
  )

  # Flat Windows logs often omit user fields on WFP/system events; fall back to
  # SourceName, SourceModuleName, or SYSTEM when no user/domain key exists.
  domain = _stringify_name(
      _get_nested(
          event,
          "TargetDomainName",
          "SubjectDomainName",
          "winlog.event_data.TargetDomainName",
          "winlog.event_data.SubjectDomainName",
          "user.domain",
          default="",
      ),
      fallback="",
  )
  user = _stringify_name(
      _get_nested(
          event,
          "TargetUserName",
          "SubjectUserName",
          "winlog.event_data.TargetUserName",
          "winlog.event_data.SubjectUserName",
          "user.name",
          "SourceName",
          "SourceModuleName",
      ),
      fallback="unknown_user",
  )
  actor = (
      f"{domain}\\{user}"
      if domain and not user.startswith(f"{domain}\\")
      else user
  )

  # Action: prefer executable/Application, then WFP LayerName / Task / Category
  action = str(
      _get_nested(
          event,
          "Application",
          "Image",
          "winlog.event_data.Image",
          "process.executable",
          "LayerName",
          "Task",
          "Category",
          "Opcode",
          default="unknown_action",
      )
  )

  command_line = str(
      _get_nested(
          event,
          "CommandLine",
          "winlog.event_data.CommandLine",
          "process.command_line",
          default="",
      )
  )

  parent_process = str(
      _get_nested(
          event,
          "ParentImage",
          "winlog.event_data.ParentImage",
          "process.parent.executable",
          default="",
      )
  )

  # Include network tuple context when SourceAddress / SourcePort / Protocol exist
  src_ip = _get_nested(event, "SourceAddress", default="")
  src_port = _get_nested(event, "SourcePort", default="")
  proto = _get_nested(event, "Protocol", default="")
  net_parts = [str(x) for x in (src_ip, src_port, proto) if str(x).strip()]
  network_context = ":".join(net_parts[:2]) + (
      f" (proto={proto})" if proto else ""
  )

  asset = _stringify_name(
      _get_nested(
          event,
          "Hostname",
          "ComputerName",
          "Computer",
          "host.name",
          "winlog.computer_name",
          "host",
      ),
      fallback="unknown_host",
  )

  status = str(
      _get_nested(
          event,
          "EventType",
          "Severity",
          "event.outcome",
          "Status",
          default="observed",
      )
  )

  parts = [f"[WINDOWS EID:{event_id} {channel}]", f"actor={actor}", f"action={action}"]
  if network_context:
    parts.append(f"net={network_context}")
  if parent_process:
    parts.append(f"parent={parent_process}")
  if command_line:
    parts.append(f"cmd={command_line[:120]!r}")
  parts.append(f"asset={asset}")
  parts.append(f"status={status}")

  summary = " | ".join(parts)

  return {
      "event_id": event_id,
      "timestamp": timestamp,
      "source": "windows",
      "actor": actor,
      "action": action,
      "asset": asset,
      "status": status,
      "network": network_context,
      "command_line": command_line,
      "parent_process": parent_process,
      "summary": summary,
      "raw": event,
  }

# Normalize log events from file
def normalize_batch(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
  return [normalize_event(ev) for ev in events if isinstance(ev, dict)]


#Load JSON array into list of dicts
def load_json_file(json_path: str | Path) -> list[dict]:

  try:
    with open(json_path, "r", encoding="utf-8") as f:
      raw_text = f.read().strip()
  except FileNotFoundError as err:
    print(f"Error: {err}")
    sys.exit(1)

  if not raw_text:
    return []

  try:
    parsed = json.loads(raw_text)
    return parsed if isinstance(parsed, list) else [parsed]
  except json.JSONDecodeError:
    # Fallback for line-delimited JSON (one JSON object per line)
    return [json.loads(line) for line in raw_text.splitlines() if line.strip()]

# Load and normalize a json file containing logs, return normalized list
def normalize_file(file_path: str | Path) -> list[dict[str, Any]]:
  raw_records = load_json_file(file_path)
  return normalize_batch(raw_records)