from pathlib import Path
from src.normalizer import normalize_file
from src.classifier import LayaTriageClassifier, write_escalations_json
from src.agent import model_triage
import gc
import time
import torch
from src.report import generate_triage_report

# print("CUDA available:", torch.cuda.is_available())
# if torch.cuda.is_available():
#   print("GPU:", torch.cuda.get_device_name(0))

# CHOOSE LOG TO INVESTIGATE
# target_log="msf_record_mic_2020-06-09225055.json"
# name_of_log=target_log.split(".")[0]

# NORMALIZE LOGS
# json_path = Path(f"data/otrf_raw/{target_log}")
# normalized_logs = normalize_file(json_path)

# print(f"Normalized {len(normalized_logs)} events")
# for row in normalized_logs[:13]:
#   print(row["summary"])

# CLASSIFY LOGS
# classifier = LayaTriageClassifier(escalate_threshold=0.5)
# print("torch version:", torch.__version__)
# print("CUDA available:", torch.cuda.is_available())
# print("classifier device:", classifier.device)
# print("Allocated VRAM (MB):", torch.cuda.memory_allocated() / 1024**2)
# print("Reserved VRAM (MB):", torch.cuda.memory_reserved() / 1024**2)

# sample = normalized_logs[:50]
# t0 = time.perf_counter()
# _ = classifier.classify_batch(sample)
# elapsed = time.perf_counter() - t0
# print(f"50 events: {elapsed:.2f}s ({elapsed/50*1000:.1f} ms/event) -> ~6k est: {elapsed/50*6000/60:.1f} min")
# for item in _:
#   laya_info = item["laya"]
#   print(
#       f"[{laya_info['category']} | escalate={laya_info['escalate_to_model']} "
#       f"({laya_info['escalate_probability']:.2f})] {item['summary']}"
#   )
      
# filtered_logs = classifier.classify_batch(normalized_logs)

# for item in filtered_logs[:5]:
#   laya_info = item["laya"]
#   print(
#       f"[{laya_info['category']} | escalate={laya_info['escalate_to_model']} "
#       f"({laya_info['escalate_probability']:.2f})] {item['summary']}"
#   )

# CLASSIFIER_RES_PATH = f"data/classifier_results/{name_of_log}_escalations.jsonl"
# count = write_escalations_json(filtered_logs, CLASSIFIER_RES_PATH)
# print(f"Wrote {count} escalated events to {CLASSIFIER_RES_PATH}")


# del classifier
# gc.collect()

if torch.cuda.is_available():
  torch.cuda.empty_cache()

classified_path = "data/classifier_results/results1.jsonl"
output="data/model_output/results1.jsonl"
model="gemma2:2b"
# processed, suspicious, high_risk = model_triage(input_path=classified_path, output_path=output, max_events=250, model=model)
# print(f"Triaged {processed} events, with {suspicious} suspicious events and {high_risk} events needing human review, using {model}")

report_path="reports/report.md"
out=generate_triage_report(output, report_path)