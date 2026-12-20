from pathlib import Path
from src.normalizer import normalize_file
from src.classifier import LayaTriageClassifier, write_escalations_json
from src.agent import model_triage
from src.report import generate_triage_report
import gc
import torch

# STEP 1: CHOOSE LOG TO INVESTIGATE. Target log MUST be .json file
target_log="msf_record_mic_2020-06-09225055.json"
name_of_log=target_log.split(".")[0]

# STEP 2: NORMALIZE LOGS
json_path = Path(f"data/otrf_raw/{target_log}")
normalized_logs = normalize_file(json_path)
print(f"Normalized {len(normalized_logs)} events")

# PEEK AT NORMALIZED LOGS
# for row in normalized_logs[:13]:
#   print(row["summary"])

# STEP 3: Run classifier on LOGS to filter them
classifier = LayaTriageClassifier(escalate_threshold=0.5)
filtered_logs = classifier.classify_batch(normalized_logs)

# PEEK AT CLASSIFIY RESULTS
# for item in filtered_logs[:5]:
#   laya_info = item["laya"]
#   print(
#       f"[{laya_info['category']} | escalate={laya_info['escalate_to_model']} "
#       f"({laya_info['escalate_probability']:.2f})] {item['summary']}"
#   )

# STEP 4: Write classifer results to file
CLASSIFIER_RES_PATH = f"data/classifier_results/{name_of_log}_escalations.jsonl"
count = write_escalations_json(filtered_logs, CLASSIFIER_RES_PATH)
print(f"Wrote {count} escalated events to {CLASSIFIER_RES_PATH}")

# unload laya for model
del classifier
gc.collect()
if torch.cuda.is_available():
  torch.cuda.empty_cache()

# STEP 5: Agent PROCESSES filtered LOGS
model="gemma2:2b"
model_output_path= f"data/model_output/{name_of_log}_modelVerdict.jsonl"
processed, suspicious, high_risk = model_triage(input_path=CLASSIFIER_RES_PATH, output_path=model_output_path, model=model)
print(f"Triaged {processed} events, with {suspicious} suspicious events and {high_risk} events needing human review, using {model}")

# STEP 6: Agent writes Report
report_dir= "reports"
report_path= f"{report_dir}/{name_of_log}_REPORT.md"
out = generate_triage_report(triage_path=model_output_path, report_path=report_path, model=model)
print(f"Report genereated at {str(out)}")

