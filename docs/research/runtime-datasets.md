# Public Runtime Security Datasets: Evaluation, Licensing, and Suitability

**Author:** Gemini Research & Security Validation Agent  
**Status:** Complete / Approved for Engineering Implementation  
**Target Module:** `ml/datasets/` & `collectors/`  

---

## 1. Executive Summary

Sentinel's Runtime Security engine requires high-quality, labeled telemetry datasets to train, benchmark, and validate machine learning anomaly detectors and behavioral classification models.

Unlike computer vision or natural language processing, cybersecurity datasets suffer from severe systemic pathologies:
1. **Pervasive synthetic artifacts** from automated attack generation tools.
2. **Artificial base rates** (unrealistic 50/50 attack-to-benign ratios).
3. **Severe concept drift** (obsolete network topologies and deprecated protocol versions).
4. **Licensing constraints** restricting commercial utilization.

This document provides a comparative analysis of the primary public runtime security datasets and establishes Sentinel's benchmark data strategy.

---

## 2. Dataset Comparative Matrix

| Dataset | Telemetry Domain | Source Link & Primary Reference | License | Size / Scale | Realism vs. Synthetic Artifacts | Sentinel Utility & Recommendation |
|---|---|---|---|---|---|---|
| **DARPA Transparent Computing (TC)** | Host Provenance & Kernel System Calls (Linux auditd, FreeBSD DTrace, Windows ETW) | [DARPA TC GitHub](https://github.com/darpa-i2o/transparent-computing) / [BBN Theia](https://github.com/darpa-i2o/transparent-computing/tree/master/Theia) | **Public Domain (US Gov)** / Open Research | ~500 GB provenance graphs | **High Realism**. Live enterprise environment with red team executing multi-stage APT playbooks over several weeks. | **Primary Gold Standard** for host-level behavioral anomaly detection, process lineage trees, and provenance graph models. |
| **CSE-CIC-IDS2018** | Network Flows & PCAP Packet Captures | [UNB CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) / [AWS Registry](https://registry.opendata.aws/cse-cic-ids2018/) | **Free for Academic & Non-commercial Research with Attribution** | ~450 GB raw PCAP, ~16M flows (CSV) | **Moderate Realism**. Implemented on AWS with M57-Patents traffic generator. Suffers from timestamp anomalies, synthetic IP artifacts, and TCP RST abnormalities. | **Secondary Benchmark** for network flow anomaly detection. Models trained on this dataset must undergo synthetic feature ablation. |
| **UNSW-NB15** | Network Flow Features & Raw Packets | [UNSW-NB15 Project Page](https://research.unsw.edu.au/projects/unsw-nb15-dataset) | **Creative Commons (Free with Citation)** | ~100 GB PCAP, 2.5M flows | **Moderate Realism**. Generated using IXIA PerfectStorm. Contains modern attack types (Fuzzers, Analysis, Backdoors, Shellcode, Worms). | **Useful for Feature Selection**. High correlation among synthetic features requires strict collinearity filtering. |
| **CERT Insider Threat (v4.2 / v5.2)** | User & Entity Behavior Analytics (UEBA): Logon, File, Email, HTTP, USB | [CMU SEI KiltHub](https://kilthub.cmu.edu/articles/dataset/Insider_Threat_Test_Dataset/12841247) | **CC0 1.0 Universal (Public Domain)** | ~12 GB CSV log events | **Synthetic Multi-Modal**. Purely synthetic generation simulating thousands of employees over months with injected insider threat scenarios. | **Primary Standard for Auth/User Anomaly Detection**. Ideal for evaluating sequence models (LSTMs, Markov models, session entropy). |
| **Falco / Sysflow Runtime Traces** | Cloud-Native Container & eBPF Event Streams | [Falco Event Sources](https://falco.org/docs/event-sources/) / [SysFlow Project](https://sysflow.readthedocs.io/) | **Apache License 2.0** | Varied (10–50 GB streams) | **High Realism**. Real Kubernetes cluster telemetry with synthetic container breakout, privilege escalation, and cryptomining exploits. | **Primary Standard for Container Security**. Direct 1-to-1 match with Sentinel's cloud-native eBPF event schema. |

---

## 3. In-Depth Analysis of Priority Datasets

### 3.1 DARPA Transparent Computing (Theia / BSM / Cadets)
- **Provenance Architecture**: Records causal relationships between processes, files, sockets, and threads using kernel instrumentation.
- **APT Scenarios**: Includes documented ground truth for real-world attack campaigns:
  - Phishing email delivery $\to$ Firefox drive-by compromise $\to$ privilege escalation via `/proc` mem injection $\to$ lateral movement via SSH keys $\to$ exfiltration via encrypted DNS/HTTPS.
- **Sentinel Implementation**:
  - Used to evaluate Sentinel's Graph Neural Network (GNN) and causal graph correlation engine (`backend/correlation/`).
  - Schema mapping: Process executions, socket connects, and file modifications map directly to Sentinel's `event.schema.json`.

### 3.2 CERT Insider Threat Test Dataset (CMU SEI)
- **Key Artifacts**:
  - `logon.csv`: User logon/logoff timestamps, machine IDs, active session durations.
  - `device.csv`: USB connection/disconnection events.
  - `http.csv`: URL browsing activity and payload upload sizes.
  - `email.csv`: Internal and external email communications with attachment metadata.
- **Insider Scenarios Labeled**:
  - Scenario 1: User begins logging in during off-hours, connects unauthorized thumb drive, copies proprietary files, and leaves organization.
  - Scenario 2: Disgruntled system administrator installs keylogger and exfiltrates credentials.
- **Sentinel Implementation**:
  - Powers Sentinel's Authentication & Behavioral Anomaly ML models (`ml/models/auth_anomaly.py`).

### 3.3 Falco & Cloud-Native eBPF Event Streams
- **Event Granularity**:
  - System call intercepts (`execve`, `openat`, `connect`, `ptrace`, `setns`).
  - Container metadata (`container_id`, `image_name`, `k8s_pod`, `k8s_namespace`).
- **Detection Coverage**:
  - Interactive shell spawned inside production container (`exec /bin/bash`).
  - Read sensitive file (`/etc/shadow`, `/var/run/secrets/kubernetes.io/serviceaccount/token`).
  - Execution from `/tmp` or `/dev/shm`.
- **Sentinel Implementation**:
  - Primary target for Sentinel's `collectors/event_normalizer/`.

---

## 4. Methodological Pitfalls & Mitigation Strategy

When training ML models on public datasets, Sentinel enforces three strict engineering rules:

### Rule 1: The Base Rate Fallacy Correction
In public datasets, attack events often make up 20% to 50% of the sample. In enterprise production, attacks constitute $< 0.0001\%$ of all events.
- **Mitigation**: Sentinel training pipelines must synthetically downsample attack instances during validation to reflect realistic operational priors ($P(\text{Attack}) \le 10^{-4}$) to measure true False Discovery Rates (FDR).

### Rule 2: Elimination of Trivial Synthetic Shortcuts
In CIC-IDS2018 and UNSW-NB15, machine learning models frequently achieve $99.9\%$ accuracy simply by memorizing synthetic source IP addresses, victim subnet ranges, or specific timestamp intervals.
- **Mitigation**:
  1. Strip all source/destination IP addresses and MAC addresses during feature extraction.
  2. Normalize all temporal features to relative inter-arrival times ($\Delta t$).
  3. Validate models on out-of-distribution (OOD) test sets generated under different network topologies.

### Rule 3: Temporal Ordering and Data Leakage Prevention
Shuffling time-series telemetry before train/test splitting leaks future threat behavior into historical baselines.
- **Mitigation**:
  1. Never apply `sklearn.model_selection.train_test_split(shuffle=True)`.
  2. Implement strict time-series rolling splits (`TimeSeriesSplit`) where the test window strictly succeeds the training window.

---

## 5. Dataset Pipeline & Mock Data Generation for Sprint 0

To enable frontend and API testing in Sprint 0 without requiring multi-gigabyte external downloads:
1. Sentinel provides lightweight, synthetic event traces in `tests/fixtures/events/` conforming to `shared/contracts/event.schema.json`.
2. Telemetry replay scripts (`scripts/replay_events.py`) will stream normalized events into FastAPI endpoints to simulate live runtime monitoring.
