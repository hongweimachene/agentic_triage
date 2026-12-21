# Agentic Log Triage System

### by Hong Wei Chen

A Python-based security alert triage pipeline for Windows JSON logs (such as OTRF Security-Datasets) that combines a fast, typed System 1 classifier (Laya) with a local escalation model (Ollama running `gemma2:2b`), MITRE ATT&CK technique attribution, and LLM markdown reporting.

## Overview

The pipeline is designed to keep routine classification fast and local, handing off work to models to relieve log fatigue:

1. **Normalization & System 1 Triage (`laya`):** Normalizes logged events and runs batch classification to filter out much of noise that exists in security operations center logs. 
2. **Escalation Triage (`ollama`):** Routes ambiguous, high-severity, or escalated events to a local open-weight model (`gemma2:2b`).
3. **Reporting:** Aggregates verdicts, severities, MITRE counts, and escalations in Python, renders tables, and uses Ollama for short grounded narrative sections in a report markdown in `reports/`

## Requirements to Get Started

### Software & Models
* **Python 3.12+** with a virtual environment (`.venv`)
* **Ollama** installed and running locally at the OS level, with at least one local model pulled:
  ```powershell
  # The project used gemma2:2b but it is possible to use better and larger model
  ollama pull gemma2:2b
  ```

### Python Dependencies (`requirements.txt`)
```text
laya
ollama
PyYAML
```

## Data Source
* Data sourced in this project is from [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets), specifically Windows Host datasets.
* All data ingested is expected to be in JSON format, line by line
* Use `notebooks/pull_data.ipynb` to pull a data set. Run the first cell, and run in the second cell for example:
   ```
   # replace url with whichever dataset you want to pull
   url = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/credential_access/host/empire_mimikatz_lsadump_patch.zip"
   filename = url.split("/")[-1]
   records = fetch_and_load_otrf(url, filename)
   print(f"Loaded {len(records)} log records")
   ```
* Alternatively, you can use `curl` to download the dataset and use your own decompression tools to extract the dataset file. 
* All pulled datasets will be in `data/otrf_raw/`. Any JSON datasets you wish to investigate must go in this folder.
* Sample artifacts are generated from [this dataset from OTRF](https://github.com/OTRF/Security-Datasets/blob/master/datasets/atomic/windows/collection/host/msf_record_mic.zip).
## How to Run

1. **Create and activate the virtual environment, then install dependencies:**
   ```powershell
   python -m venv .venv
   .venv\Scripts\Activate.ps1
   python -m pip install --upgrade pip
   python -m pip install -r requirements.txt
   ```

2. **Run the full pipeline:**
   ```powershell
   python -m src.run <dataset_filename.json>
   ```
   You may execute each step in the pipeline independently repeatedly as long as the correct files have been generated, by commenting out different sections.
1. **Inspect the generated artifacts:**
   * Intermediate triage logs are in `data/classifier_results` and `data/model_output` 
   * Final reports are in `reports/`
