# NetScope-AI — Phase 3 Master Roadmap

**Target** — A 9.5/10 AI/ML portfolio project

**Estimated duration** — 14–18 weeks at 12–15 hours per week, depending on overlap

**Current status** — Phase 2 completed and published

**Phase 3 status** — Planning only. Implementation has not started.

Use the [milestone overview](#3-phase-3-milestone-overview) to navigate the plan. Each milestone ends with a checklist. Check items only after verifying the corresponding work. Keep [PROGRESS.md](PROGRESS.md) as the record of completed work and evidence.

---

## 1. The vision

Position NetScope-AI as an **Explainable Machine Learning–Powered Network Traffic Analysis and Intrusion Detection Platform**.

The finished project should demonstrate the entire machine learning lifecycle using raw network data, including feature engineering, experimentation, evaluation, deployment and monitoring.

A recruiter should be able to open the GitHub repository and see evidence of both software engineering and applied machine learning.

### What makes the project different?

| Typical student ML project | NetScope-AI after Phase 3 |
|---|---|
| Downloads a CSV from Kaggle | Extracts features from raw PCAP files |
| Uses a Jupyter notebook | Builds a modular ML pipeline |
| Trains one classifier | Compares multiple model families |
| Reports accuracy | Evaluates precision, recall, F1, PR-AUC and false alarms |
| Predicts individual records | Processes network conversations |
| Has no integration | Integrates Java and Python |
| Provides predictions | Explains individual predictions |
| Runs locally in a notebook | Provides a deployable application |
| Has limited testing | Includes automated software and ML tests |
| Uses a single dataset | Evaluates generalization across datasets |

The existing Phase 2 engine provides the foundation for this work.

---

## 2. Final system architecture

```mermaid
flowchart TD
    A[Offline PCAP Capture] --> B[Java 21 DPI Engine]
    B --> C[Packet Parsing and Protocol Inspection]
    C --> D[Bidirectional Flow Tracking]
    D --> E[Flow Feature Extraction]
    E --> F[Versioned Feature Dataset]

    F --> G[Python Data Validation]
    G --> H[Preprocessing Pipeline]

    H --> I[Supervised Classification]
    H --> J[Unsupervised Anomaly Detection]

    I --> K[Prediction and Risk Assessment]
    J --> K

    K --> L[Explainable AI]
    L --> M[FastAPI Service]
    M --> N[SQLite Database]
    M --> O[React Dashboard]

    P[Experiment Tracking] --> Q[Model Registry]
    Q --> I
    Q --> J

    K --> R[Model Monitoring]
```

### Recommended technology stack

| Component | Technology |
|---|---|
| Packet processing | Java 21 — existing |
| Network inspection | Existing custom DPI engine |
| Feature extraction | Java |
| Data analysis | Python, Pandas, NumPy |
| Dataset storage | Parquet, CSV |
| Visualization | Matplotlib, Seaborn |
| Machine learning | Scikit-learn, XGBoost |
| Explainable AI | SHAP |
| Hyperparameter optimization | Optuna |
| Experiment tracking | MLflow |
| Backend API | FastAPI |
| Database | SQLite |
| Frontend | React, TypeScript |
| Charts | Recharts |
| Testing | Existing Java suite, Pytest |
| Containerization | Docker |
| CI/CD | GitHub Actions |

Introduce each dependency when its milestone requires it. Kubernetes, Kafka, Spark and expensive cloud infrastructure are unnecessary for the planned scope.

---

## 3. Phase 3 milestone overview

| Milestone | Objective | Duration | Priority |
|---|---|---:|---|
| [3.0](#phase-30) | Architecture and performance baseline | 1 week | Critical |
| [3.1](#phase-31) | Network flow feature engineering | 2 weeks | Critical |
| [3.2](#phase-32) | Dataset preparation and validation | 2 weeks | Critical |
| [3.3](#phase-33) | Exploratory data analysis | 1 week | Critical |
| [3.4](#phase-34) | Supervised machine learning | 2 weeks | Critical |
| [3.5](#phase-35) | Unsupervised anomaly detection | 1 week | High |
| [3.6](#phase-36) | Advanced evaluation and generalization | 2 weeks | Critical |
| [3.7](#phase-37) | Explainable AI | 1 week | High |
| [3.8](#phase-38) | ML engineering and experiment tracking | 1 week | High |
| [3.9](#phase-39) | Backend and Java integration | 1–2 weeks | High |
| [3.10](#phase-310) | Interactive dashboard | 1–2 weeks | High |
| [3.11](#phase-311) | Deployment and final validation | 1 week | Critical |

**Total estimated duration — 16–18 weeks** when milestones run sequentially. Some tasks can overlap once their prerequisites are complete.

---

<a name="phase-30"></a>

## Phase 3.0 — Architecture and baseline

**Duration — 1 week**

Before introducing machine learning, establish a measurable baseline for the existing engine.

### Objectives

- Preserve all Phase 2 functionality.
- Understand how much additional processing the Java engine can handle.
- Define exactly what the ML system will predict.
- Establish interfaces between Java and Python.

### 3.0.1 Benchmark the current engine

Measure the following using larger offline captures.

| Benchmark | Measurement |
|---|---|
| Processing throughput | Packets per second |
| Data throughput | MB per second |
| Memory consumption | Peak heap usage |
| Processing duration | Seconds per capture |
| CPU utilization | Average and peak |
| Worker scalability | 1, 2, 4 and 8 workers |
| Flow capacity | Concurrent tracked connections |

Record hardware specifications, capture hashes, JVM settings and repeated runs. Use these measurements to quantify the overhead introduced by feature extraction later.

### 3.0.2 Define the prediction problems

Start with three clearly separated ML objectives.

| Task | Input | Output |
|---|---|---|
| Binary classification | Network flow features | Benign or suspicious |
| Multiclass classification | Network flow features | Traffic category |
| Anomaly detection | Network flow features | Anomaly score |

Binary classification should be the first deliverable. Multiclass classification should follow only when the dataset and evaluation support reliable class-level predictions.

### 3.0.3 Establish architectural boundaries

- Java remains independently functional.
- Python handles model training and inference.
- ML predictions remain advisory.
- A failed ML service must leave Java filtering operational.
- Offline PCAP analysis remains the primary supported workflow.
- Live capture and automated enforcement remain outside the initial scope.

### Completion criteria

- [ ] Existing regression suite passes.
- [ ] Performance baseline recorded.
- [ ] ML problem statement documented.
- [ ] Feature schema designed.
- [ ] Java–Python integration contract documented.
- [ ] Dataset and evaluation strategy approved.

---

<a name="phase-31"></a>

## Phase 3.1 — Network flow feature engineering

**Duration — 2 weeks**

**Importance — Extremely high**

The existing Java engine already understands packets, conversations and protocol metadata. Turn that information into structured numerical features suitable for machine learning.

### 3.1.1 Reuse the existing Java architecture

| Existing component | Phase 3 opportunity |
|---|---|
| `FlowCounters.java` | Directional packet and byte statistics |
| `Connection.java` | Connection lifecycle and transport state |
| `ConnectionTracker.java` | Bidirectional flow aggregation |
| `PacketJob.java` | Capture timestamps, packet lengths and flags |
| `ProtocolInspector.java` | Application protocol information |
| `DpiStats.java` | Capture-wide processing statistics |
| `PcapReader.java` | Raw dataset ingestion |

The current connection tracker removes expired, evicted and reused connections. Exporting only the connections remaining at the end of a capture would lose information. Account for every eligible flow when its lifecycle ends.

### 3.1.2 Build a feature catalogue

Target approximately **35–50 well-defined features** initially. Every feature should have a documented purpose.

#### A. Basic flow features

| Feature | Description |
|---|---|
| `flow_duration_us` | Capture-time duration |
| `total_packets` | Total observed packets |
| `total_bytes` | Total captured bytes |
| `forward_packets` | Packets in the first observed direction |
| `reverse_packets` | Packets in the opposite direction |
| `forward_bytes` | Forward captured bytes |
| `reverse_bytes` | Reverse captured bytes |
| `protocol` | Transport protocol |
| `packets_per_second` | Packet rate |
| `bytes_per_second` | Byte rate |

#### B. Packet size statistics

- Minimum packet length
- Maximum packet length
- Mean packet length
- Packet length standard deviation
- Packet length variance
- Forward mean packet length
- Reverse mean packet length
- Forward maximum packet length
- Reverse maximum packet length

#### C. Timing features

- Mean inter-arrival time
- Minimum inter-arrival time
- Maximum inter-arrival time
- Inter-arrival time standard deviation
- Forward inter-arrival statistics
- Reverse inter-arrival statistics
- Active duration
- Idle duration

#### D. TCP statistics

- SYN count
- ACK count
- FIN count
- RST count
- PSH count
- URG count
- Connection completion indicator
- Bidirectional communication indicator

#### E. Derived features

- Directional byte ratio
- Directional packet ratio
- Average payload size
- Payload-to-frame-size ratio
- Maximum-to-average packet-size ratio
- Packet-size coefficient of variation

#### F. Optional DPI-derived features

- Application protocol category
- TLS metadata availability
- HTTP metadata availability
- DNS question count
- Recognized protocol indicator

Evaluate these separately to determine whether they improve generalization.

### 3.1.3 Prevent feature leakage

Keep the following out of the initial predictive feature set.

- Raw source and destination IP addresses
- Absolute capture timestamps
- Dataset filenames
- Flow identifiers
- Existing blocking decisions
- Ground-truth labels
- Worker identifiers
- Raw domain names

These can accidentally allow a model to memorize dataset-specific information. Retain necessary identifiers separately for joining labels and auditing predictions. Evaluate port-based features both with and without them.

### 3.1.4 Define feature correctness

For every feature, document the following properties.

- Mathematical definition
- Data type
- Unit
- Valid range
- Missing-value behavior
- Zero-duration behavior
- Direction convention
- Availability at prediction time

Use capture timestamps for timing measurements. Account for timestamp regressions, truncated packets and captures that begin midway through a conversation.

The current `FlowCounters` uses the first observed direction as forward. Preserve that definition consistently across training and inference.

### 3.1.5 Validate feature extraction

Build manually verified fixtures covering the following cases.

- Single-packet flows
- Bidirectional conversations
- Zero-duration flows
- TCP connection reuse
- Expired connections
- Capacity eviction
- Out-of-order timestamps
- Truncated captures
- Capture termination

Compare extracted values against independently calculated expectations.

### Deliverables

- Versioned feature schema
- Java feature extraction module
- Structured feature export
- Feature dictionary
- Feature correctness tests
- Performance comparison against Phase 2

### Completion criteria

- [ ] Every eligible flow exported exactly once.
- [ ] No unexplained missing flows.
- [ ] No uncontrolled NaN or infinite values.
- [ ] Feature calculations independently verified.
- [ ] Equivalent results across worker configurations where flow boundaries are equivalent.
- [ ] Existing Phase 2 regressions remain passing.
- [ ] Feature extraction overhead measured.

---

<a name="phase-32"></a>

## Phase 3.2 — Dataset engineering

**Duration — 2 weeks**

This milestone determines the credibility of the training and evaluation data.

### 3.2.1 Recommended datasets

| Dataset | Purpose | Priority |
|---|---|---|
| CIC-IDS2017 | Initial supervised learning and experimentation | Primary |
| UNSW-NB15 | Independent generalization evaluation | Secondary |
| Authorized benign captures | Real-world false-positive evaluation | Primary |
| CIC IoT 2023 | Future IoT specialization | Optional |
| Existing bundled PCAP | Integration and correctness testing | Essential |

The [official CIC-IDS2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html) includes raw captures and labeled flow information. [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) also provides raw captures and supporting data.

#### Important dataset warning

CIC-IDS2017 has documented problems involving flow construction, feature extraction and labeling.

Researchers at KU Leuven found issues substantial enough to reconstruct or relabel more than 20% of the original traffic traces. Review their [dataset analysis and corrected methodology](https://intrusion-detection.distrinet-research.be/WTMC2021/index.html) before treating its labels as reliable.

### 3.2.2 Maintain two experimental pipelines

#### Pipeline A — Benchmark experiments

```text
Published labeled dataset
           ↓
Data validation
           ↓
Preprocessing
           ↓
Baseline ML experiments
```

Use this pipeline to learn and establish initial benchmarks quickly.

#### Pipeline B — NetScope-native experiments

```text
Raw labeled PCAP
        ↓
NetScope Java engine
        ↓
NetScope feature extraction
        ↓
Ground-truth label matching
        ↓
Validated training dataset
        ↓
Deployable ML model
```

**Pipeline B should become the flagship contribution of the project.**

A model trained on another tool's CSV features cannot automatically be assumed to work correctly with Java-generated features.

### 3.2.3 Ground-truth label alignment

Document how extracted flows are associated with existing labels using available identifiers, transport protocol, conversation direction and capture-time intervals.

Track the following counts.

- Total extracted flows
- Successfully matched flows
- Unmatched flows
- Ambiguous matches
- Conflicting labels
- Unsupported records
- Excluded records

Never automatically classify unmatched records as benign.

If the available labels cannot be reconciled reliably with NetScope's flow boundaries, stop that experiment and evaluate a better-labeled dataset or a smaller verified subset.

### 3.2.4 Create a reproducible data pipeline

Include the following records and checks.

- Dataset source and version
- File fingerprints using SHA-256
- Dataset licensing and redistribution restrictions
- Schema validation
- Data type validation
- Duplicate detection
- Missing-value analysis
- Class distribution reports
- Processing history

Avoid committing large datasets or sensitive captures to GitHub.

### Completion criteria

- [ ] Dataset provenance documented.
- [ ] Label alignment independently checked.
- [ ] Ambiguous records accounted for.
- [ ] Training and testing partitions defined.
- [ ] Dataset preparation reproducible.
- [ ] No sensitive capture data exposed publicly.

---

<a name="phase-33"></a>

## Phase 3.3 — Exploratory data analysis

**Duration — 1 week**

Use exploratory data analysis (EDA) to demonstrate an understanding of network traffic and statistical analysis.

### Required analyses

#### Distribution analysis

- Class distribution
- Flow duration distribution
- Packet-size distribution
- Protocol distribution
- Directional traffic distribution
- Missing and invalid values

#### Statistical analysis

- Correlation matrix
- Feature variance
- Skewness
- Outlier analysis
- Redundant features
- Class-specific distributions

#### Visualization

| Visualization | Purpose |
|---|---|
| Bar charts | Class imbalance |
| Histograms | Feature distributions |
| Box plots | Outliers and class differences |
| Heatmaps | Feature correlation |
| Scatter plots | Relationships between features |
| PCA projection | Exploratory dimensionality reduction |
| Time-series charts | Distribution changes across captures |

Perform exploratory analysis primarily on the training partition. Keep the final test data isolated from decisions about model design.

### Recommended notebooks

```text
notebooks/
├── 01_dataset_understanding.ipynb
├── 02_data_quality_analysis.ipynb
├── 03_exploratory_analysis.ipynb
├── 04_feature_engineering.ipynb
├── 05_model_comparison.ipynb
├── 06_anomaly_detection.ipynb
├── 07_explainability.ipynb
└── 08_generalization_analysis.ipynb
```

Use notebooks for exploration and communication. Move reusable processing and training logic into tested Python modules.

### Completion criteria

- [ ] Data quality report completed.
- [ ] Class imbalance quantified.
- [ ] Feature redundancy investigated.
- [ ] Leakage risks documented.
- [ ] Statistical findings translated into modeling decisions.

---

<a name="phase-34"></a>

## Phase 3.4 — Supervised machine learning

**Duration — 2 weeks**

### 3.4.1 Train baseline and candidate models

| Model | Purpose | Priority |
|---|---|---|
| Dummy Classifier | Establish minimum meaningful performance | Essential |
| Logistic Regression | Interpretable linear baseline | Essential |
| Decision Tree | Understand simple decision boundaries | High |
| Random Forest | Nonlinear ensemble baseline | Essential |
| XGBoost | Advanced gradient boosting | Essential |
| LightGBM | Additional boosting comparison | Optional |
| Support Vector Machine | Smaller dataset experiments | Optional |
| Neural Network | Additional research experiment | Optional |

Do not assume XGBoost will be the winner. Select the model based on its measured performance, reliability and inference cost.

### 3.4.2 Build preprocessing pipelines

Depending on the model, include the following steps.

- Missing-value handling
- Categorical encoding
- Standardization
- Log transformation for highly skewed features
- Feature selection
- Class weighting
- Optional training-only resampling

Fit preprocessing exclusively on training data. Never perform oversampling before splitting the dataset.

### 3.4.3 Handle class imbalance

Compare the following approaches.

1. Original class distribution.
2. Class-weighted models.
3. Training-only undersampling.
4. Carefully validated synthetic oversampling where appropriate.
5. Decision-threshold optimization.

The final test set should preserve its original distribution.

### 3.4.4 Hyperparameter optimization

Use a controlled search budget.

- Establish default-model performance.
- Define parameter search ranges.
- Optimize using grouped or temporal validation.
- Track experiments.
- Compare training time and inference time.
- Freeze the selected model before final evaluation.

### 3.4.5 Maintain a model comparison table

| Model | Precision | Recall | F1 | PR-AUC | False-positive rate | Inference time |
|---|---:|---:|---:|---:|---:|---:|
| Dummy classifier | TBD | TBD | TBD | TBD | TBD | TBD |
| Logistic Regression | TBD | TBD | TBD | TBD | TBD | TBD |
| Decision Tree | TBD | TBD | TBD | TBD | TBD | TBD |
| Random Forest | TBD | TBD | TBD | TBD | TBD | TBD |
| XGBoost | TBD | TBD | TBD | TBD | TBD | TBD |

All values must come from recorded experiments.

### Completion criteria

- [ ] Baseline models evaluated.
- [ ] Multiple model families compared.
- [ ] Preprocessing reproducible.
- [ ] Hyperparameters selected without test-set exposure.
- [ ] Model selection justified.
- [ ] Binary classification pipeline operational.

---

<a name="phase-35"></a>

## Phase 3.5 — Unsupervised anomaly detection

**Duration — 1 week**

Use unsupervised learning to investigate unusual behavior alongside supervised classification.

### Recommended models

| Algorithm | Role |
|---|---|
| Isolation Forest | Primary anomaly detection model |
| Local Outlier Factor | Alternative novelty detection experiment |
| One-Class SVM | Smaller-scale comparison |
| Autoencoder | Optional advanced experiment |
| K-Means | Exploratory traffic grouping |

Start with Isolation Forest. Train using a carefully validated benign training subset and evaluate on separate benign and labeled suspicious flows.

### Keep model outputs distinguishable

| Output | Meaning |
|---|---|
| Supervised prediction | Classification based on learned labels |
| Anomaly score | Degree of unusual behavior |
| Policy decision | Existing deterministic filtering result |
| Explanation | Features contributing to the model output |

An unusual flow can be legitimate. An anomaly score alone cannot establish malicious activity.

Avoid inventing a weighted risk formula without validating it against labeled data.

### Completion criteria

- [ ] Anomaly detector trained.
- [ ] Threshold selected using validation data.
- [ ] False-positive rate measured.
- [ ] Unseen-category evaluation performed.
- [ ] Supervised and unsupervised results compared.
- [ ] Limitations documented.

---

<a name="phase-36"></a>

## Phase 3.6 — Advanced ML evaluation and generalization

**Duration — 2 weeks**

**Importance — Highest for achieving the 9.5/10 target**

### 3.6.1 Implement multiple evaluation strategies

| Experiment | What it demonstrates |
|---|---|
| Random split | Conventional benchmark and diagnostic comparison |
| Grouped split | Performance on independent sessions or captures |
| Temporal split | Performance on later traffic |
| Held-out traffic categories | Behavior on unfamiliar categories |
| Cross-dataset evaluation | Generalization to another environment |
| Independent benign captures | Practical false-alarm behavior |

The grouped and temporal evaluations should carry more weight than a random split.

Keep related flows, duplicate records and overlapping sessions together when partitioning the data.

### 3.6.2 Evaluate the right metrics

#### Essential metrics

- Precision
- Recall
- F1-score
- Macro F1-score
- Balanced accuracy
- Confusion matrix
- ROC-AUC
- Precision-recall AUC
- False-positive rate
- False-negative rate
- Per-class performance

#### Engineering metrics

- Predictions per second
- Median inference latency
- P95 inference latency
- Model size
- Peak memory consumption
- Feature extraction overhead
- End-to-end capture processing time

#### Reliability metrics

- False alerts per 10,000 benign flows
- Probability calibration
- Brier score
- Confidence intervals
- Performance across different captures

### 3.6.3 Understand the false-positive problem

Consider a hypothetical dataset containing 100,000 network flows.

- 99,900 flows are benign.
- 100 flows are malicious.
- The model identifies 95% of malicious flows.
- Its false-positive rate is 1%.

The resulting confusion matrix and precision illustrate the impact of class imbalance.

| Outcome | Count |
|---|---:|
| Correctly detected malicious flows | 95 |
| Missed malicious flows | 5 |
| Incorrectly flagged benign flows | 999 |
| Total flagged flows | 1,094 |
| Precision | 8.68% |

Despite approximately 99% overall accuracy, most alerts would be false alarms. Use this example to explain why accuracy alone is insufficient when evaluating network alerts.

### 3.6.4 Conduct ablation studies

Investigate which feature groups actually contribute value.

| Experiment | Feature set |
|---|---|
| A | Packet and byte counts |
| B | Counts + timing statistics |
| C | Counts + timing + TCP statistics |
| D | All statistical features |
| E | Statistical features + protocol metadata |
| F | Statistical features without ports |

Document which features improve performance and which introduce unnecessary complexity or dataset dependence.

### 3.6.5 Conduct cross-dataset evaluation

Train using one dataset and evaluate on another using a compatible feature schema and comparable labels.

```text
Train      CIC-IDS2017 native features
Validate   Separate CIC-IDS2017 captures
Test       Held-out CIC-IDS2017 captures
External   Compatible UNSW-NB15 subset
```

Validate feature definitions and label compatibility before comparing datasets.

A performance drop is a meaningful research finding. Investigate it honestly and report the limitations.

### Completion criteria

- [ ] Final test set remains untouched until model selection is frozen.
- [ ] Leakage checks completed.
- [ ] Grouped and temporal evaluations completed.
- [ ] False-positive analysis completed.
- [ ] Feature ablation study completed.
- [ ] External generalization evaluation attempted and documented.
- [ ] Failed experiments and limitations reported.

---

<a name="phase-37"></a>

## Phase 3.7 — Explainable AI

**Duration — 1 week**

Explainability should support demonstrations and help reviewers understand individual predictions and model limitations.

### 3.7.1 Global explainability

Understand the behavior of the overall model.

- Feature importance
- Permutation importance
- SHAP summary plots
- Feature contribution distributions
- Differences between traffic categories

### 3.7.2 Local explainability

Explain an individual prediction. A dashboard result might look like this.

```text
FLOW ANALYSIS
──────────────────────────────────────

Flow ID             FLOW-0001842
Classification      Suspicious
Model score         0.91
Anomaly status      Elevated
Model version       1.2.0

Leading model contributions

Flow duration       ███████████████
Packet size         ████████████
Packet rate         █████████
Byte ratio          ██████
Timing variation    ████

Recommended action  Review
```

*These values are illustrative and have not been measured.*

Display actual model explanations alongside observed feature values and appropriate reference distributions.

Explainability describes how the model reached its prediction. It does not prove the underlying cause of network behavior.

### Completion criteria

- [ ] Global explanation report generated.
- [ ] Individual predictions explainable.
- [ ] Incorrect predictions analyzed.
- [ ] Explanation limitations documented.
- [ ] Dashboard-ready explanation format established.

---

<a name="phase-38"></a>

## Phase 3.8 — ML engineering and MLOps

**Duration — 1 week**

Plan how models will be maintained beyond initial training.

### 3.8.1 Experiment tracking

Use MLflow or an equivalent lightweight tracking system. Record the following for every run.

- Experiment identifier
- Git commit
- Dataset version and fingerprint
- Feature schema version
- Training configuration
- Model parameters
- Validation strategy
- Evaluation metrics
- Training duration
- Model artifacts

### 3.8.2 Model versioning

Each published model should have an identifiable bundle.

```text
model-v1.0.0/
├── model
├── preprocessing
├── feature_schema.json
├── label_mapping.json
├── thresholds.json
├── metrics.json
├── training_config.json
├── dataset_manifest.json
├── checksums.json
└── model_card.md
```

Load only trusted model artifacts and validate schema compatibility before inference.

### 3.8.3 Model monitoring

Monitor the following indicators.

- Feature distribution changes
- Missing-value rates
- Prediction distribution
- Anomaly score distribution
- Inference latency
- Service failures
- Schema mismatches
- Performance degradation when labels become available

Feature drift should trigger investigation. It should never automatically promote a replacement model.

### Completion criteria

- [ ] Training runs reproducible.
- [ ] Model artifacts versioned.
- [ ] Dataset versions traceable.
- [ ] Model compatibility validated.
- [ ] Previous model can be restored.
- [ ] Monitoring report available.

---

<a name="phase-39"></a>

## Phase 3.9 — FastAPI and Java integration

**Duration — 1–2 weeks**

Transform the trained models into an accessible application.

### Recommended integration architecture

```text
Java DPI Engine
       │
       ├── Existing filtering and PCAP output
       │
       └── Versioned flow feature export
                        │
                        ▼
                Python ML Service
                        │
               Batch inference
                        │
                        ▼
                  SQLite Storage
                        │
                        ▼
                  REST API
                        │
                        ▼
                 React Dashboard
```

Begin with asynchronous file-based integration. Introduce bounded background processing only when justified by measured requirements.

Avoid making an HTTP request for every packet.

### Proposed API endpoints

| Endpoint | Function |
|---|---|
| `GET /health` | Service availability |
| `GET /models/current` | Active model information |
| `POST /predict` | Individual flow prediction |
| `POST /predict/batch` | Batch predictions |
| `GET /flows` | Analyzed flow records |
| `GET /flows/{id}` | Individual flow information |
| `GET /alerts` | Flagged observations |
| `GET /explanations/{id}` | Prediction explanation |
| `GET /metrics` | Processing and model statistics |
| `GET /reports/{id}` | Capture analysis report |

### Required reliability features

- Input validation
- Versioned schemas
- Request-size limits
- Timeouts
- Graceful service failure
- Bounded processing
- Duplicate submission handling
- Structured logging
- Consistent error responses
- Privacy-conscious data retention

### Completion criteria

- [ ] Java-generated features successfully scored by Python.
- [ ] Batch inference operational.
- [ ] Predictions persisted.
- [ ] API contract tested.
- [ ] Java continues processing when Python is unavailable.
- [ ] Model and feature version mismatches handled safely.

---

<a name="phase-310"></a>

## Phase 3.10 — Interactive React dashboard

**Duration — 1–2 weeks**

Build a professional network analytics interface with a dark theme, restrained colors and clear visual hierarchy.

### Page 1 — Overview

```text
┌──────────────────────────────────────────────────────────────┐
│ NETSCOPE AI                      Model v1.0     ● Available  │
├──────────────────────────────────────────────────────────────┤
│                                                              │
│ Total Flows    Flagged Flows    Anomalies    Processing Time │
│   24,810           184             92             8.4 s      │
│                                                              │
├──────────────────────────────┬───────────────────────────────┤
│                              │                               │
│    Traffic over time         │    Protocol distribution      │
│                              │                               │
├──────────────────────────────┴───────────────────────────────┤
│                                                              │
│                 Recent observations                          │
│                                                              │
│    Flow ID      Protocol      Prediction      Model score    │
│    00182        TCP           Benign             0.08        │
│    00183        UDP           Review             0.87        │
│                                                              │
└──────────────────────────────────────────────────────────────┘
```

*Illustrative layout with fictional values.*

### Page 2 — Capture analysis

- Select an authorized offline capture.
- Display processing progress.
- Show packet and flow counts.
- Show unsupported and skipped records.
- Display processing duration.
- Export a summarized report.

### Page 3 — Flow explorer

- Searchable flow table
- Protocol filters
- Prediction filters
- Sortable feature columns
- Pagination
- Individual flow details
- Privacy-aware identifier display

### Page 4 — ML predictions

- Classification distribution
- Prediction scores
- Confidence calibration information
- Flagged flow history
- Anomaly score distribution
- Model version

### Page 5 — Explainable AI

- Individual SHAP explanations
- Global feature importance
- Feature contribution charts
- Observed values compared with reference distributions
- Explanation of uncertainty

### Page 6 — Model performance

- Model comparison
- Confusion matrix
- Precision-recall curve
- ROC curve
- Per-class performance
- Cross-dataset results
- Training history
- False-positive analysis

Clearly distinguish historical labeled evaluation results from predictions on newly analyzed, unlabeled captures.

### Page 7 — System health

- Java engine status
- Python ML service status
- Processing throughput
- Memory consumption
- Model version
- Feature schema version
- Drift monitoring
- Recent processing errors

### Completion criteria

- [ ] Every displayed metric connected to real data.
- [ ] No fabricated dashboard statistics.
- [ ] Responsive desktop and mobile layout.
- [ ] Loading, empty and failure states implemented.
- [ ] Predictions traceable to a specific model.
- [ ] Complete offline capture demonstration available.

---

<a name="phase-311"></a>

## Phase 3.11 — Testing, deployment and final release

**Duration — 1 week**

### Automated testing strategy

| Test category | Purpose |
|---|---|
| Existing Java regression tests | Preserve Phase 2 |
| Feature extraction tests | Verify calculations |
| Dataset validation tests | Detect malformed datasets |
| Leakage tests | Protect evaluation integrity |
| Preprocessing tests | Maintain training/inference consistency |
| Model smoke tests | Verify model loading and prediction |
| API tests | Verify request and response behavior |
| Integration tests | Validate Java-to-Python processing |
| Frontend tests | Verify essential dashboard interactions |
| Performance tests | Identify regressions |
| End-to-end tests | Validate complete capture analysis |

### GitHub Actions

Recommended automated workflows include the following checks.

- Java compilation and regression suite
- Python unit testing
- Python linting and formatting
- Feature schema validation
- Small reproducible model-training smoke test
- API integration tests
- Frontend compilation
- Docker image build
- End-to-end fixture analysis

Keep large dataset training outside routine pull-request CI.

### Deployment

Provide two supported modes.

#### Local development

- Java engine
- Python virtual environment
- Local SQLite database
- React development server

#### Containerized demonstration

- Java processing container
- Python inference API
- React frontend
- Persistent local storage
- Docker Compose configuration

A public demonstration can use a fixed, sanitized sample dataset. Avoid unrestricted public capture uploads during the portfolio release.

### Completion criteria

- [ ] Required regression, ML, integration and end-to-end checks pass.
- [ ] GitHub Actions validates the release candidate.
- [ ] Local development workflow verified.
- [ ] Containerized demonstration verified using a sanitized sample.
- [ ] Performance results and remaining limitations documented.

---

## 4. Recommended project structure

Preserve the existing Java layout to minimize unnecessary changes.

```text
NetScope-AI/
│
├── src/
│   ├── main/java/                 Existing Java engine
│   └── test/                      Existing regression suite
│
├── ml/
│   ├── configs/
│   ├── data/
│   │   ├── ingestion/
│   │   ├── validation/
│   │   └── preprocessing/
│   ├── features/
│   ├── models/
│   ├── training/
│   ├── evaluation/
│   ├── explainability/
│   ├── inference/
│   ├── monitoring/
│   └── tests/
│
├── api/
│   ├── routes/
│   ├── schemas/
│   ├── services/
│   ├── database/
│   └── tests/
│
├── dashboard/
│   ├── src/
│   ├── components/
│   └── tests/
│
├── notebooks/
│
├── contracts/
│   ├── flow_features_v1.json
│   └── prediction_v1.json
│
├── docs/
│   ├── architecture/
│   ├── datasets/
│   ├── feature_dictionary/
│   ├── experiments/
│   ├── model_cards/
│   ├── benchmarks/
│   └── screenshots/
│
├── scripts/
├── .github/workflows/
├── build.ps1
├── pom.xml
├── docker-compose.yml
├── README.md
└── PROGRESS.md
```

This is a proposed future structure. No implementation directories or files have been created as part of planning.

---

## 5. Research contribution — reaching 9.5/10

Treat Phase 3 as a small applied research project alongside the software development.

### Main research question

> How effectively can machine learning models trained on network flow features extracted by a custom Java DPI engine generalize to previously unseen network traffic?

### Supporting research questions

1. How much performance is lost when removing IP addresses and dataset-specific identifiers?
2. Which network feature groups contribute most to classification?
3. How does temporal validation compare with random splitting?
4. Can statistical flow features provide useful predictions without payload inspection?
5. How well does a model trained on one dataset perform on another?
6. How many false alerts occur on independent benign captures?
7. What relationship exists between model complexity, inference speed and predictive performance?
8. How much processing overhead does feature extraction introduce?

Produce a **6–10 page technical report** covering the methodology, experiments, findings, limitations and future research.

Use the report for college evaluations, internship interviews and potentially a future research paper.

---

## 6. Target success metrics

These are proposed engineering and evaluation targets. They are not achieved results or guaranteed performance.

| Metric | Initial target |
|---|---|
| Existing Phase 2 functionality | Fully preserved |
| Eligible flow accounting | 100% reconciled |
| Feature extraction correctness | All golden fixtures passing |
| Unexplained dataset leakage | Zero known violations |
| Binary F1-score | Aim for ≥ 0.90 on a meaningful held-out evaluation |
| False-positive rate | Aim for ≤ 1% on independent benign data, then improve |
| Model comparison | At least four meaningful model families |
| External validation | At least one independent dataset evaluation |
| Model reproducibility | All released models reproducible within documented tolerances |
| Feature extraction overhead | Initially target ≤ 20% throughput reduction |
| Batch inference throughput | Measure and establish hardware-specific target |
| Service failure handling | Java processing remains operational |
| Automated regression tests | All required suites passing |

Do not weaken validation, remove difficult samples or repeatedly tune against the test set to reach these numbers. Prioritize honest reporting of generalization over headline accuracy.

---

## 7. Learning plan alongside Phase 3

Align learning with project milestones.

| Weeks | Project work | Concepts to learn |
|---|---|---|
| 1–2 | Architecture and feature design | Statistics, probability, Python fundamentals |
| 3–4 | Feature extraction and datasets | NumPy, Pandas, data cleaning |
| 5–6 | EDA and preparation | Visualization, distributions, correlation |
| 7–8 | Supervised learning | Regression, classification, trees, ensembles |
| 9 | Unsupervised learning | Clustering, Isolation Forest, novelty detection |
| 10–11 | Advanced evaluation | Cross-validation, leakage, calibration, imbalance |
| 12 | Explainability | SHAP, feature importance, model interpretation |
| 13 | ML engineering | Experiment tracking, reproducibility, versioning |
| 14–15 | Backend integration | APIs, databases, model serving |
| 16–17 | Dashboard | React, TypeScript, visualization |
| 18 | Deployment and release | Docker, CI/CD, performance testing |

Understand every major modeling decision, even when using AI assistance to accelerate implementation.

---

## 8. Features to deliberately postpone

| Feature | Recommendation |
|---|---|
| Live packet capture | Phase 4 |
| Automatic traffic blocking using ML | Phase 4 or later |
| Deep learning autoencoders | Optional, after classical baselines |
| LSTM and Transformer models | Research extension if sequential data justifies them |
| Generative AI assistant | Later extension |
| Automated model retraining | After monitoring and approval processes exist |
| Distributed processing | Only if benchmarks justify it |
| Kubernetes | Unnecessary for the initial portfolio release |
| Full cloud infrastructure | Optional |
| Mobile application | Out of scope |

Deep learning and an LLM are both optional for this portfolio project.

---

## 9. Portfolio assessment rubric

| Category | Maximum points |
|---|---:|
| Java engineering and networking foundation | 15 |
| Original feature engineering | 15 |
| Dataset quality and leakage prevention | 15 |
| Machine learning experimentation | 15 |
| Evaluation and generalization | 15 |
| Explainable AI | 5 |
| ML engineering and reproducibility | 7 |
| Backend integration and deployment | 5 |
| Dashboard and user experience | 4 |
| Documentation and research report | 4 |
| **Total** | **100** |

### Target outcome

| Score | Assessment |
|---|---|
| 60–69 | Good academic project |
| 70–79 | Strong student project |
| 80–89 | Excellent internship portfolio project |
| 90–94 | Outstanding end-to-end ML project |
| **95–100** | **Exceptional flagship portfolio project** |

A 95-point outcome requires demonstrated results across these categories. Completing a checklist alone would not guarantee that rating.

---

## 10. Future resume presentation

Use the following example only once Phase 3 has been successfully implemented and validated.

### NetScope-AI — Explainable ML-Based Network Intelligence Platform

*Java 21 · Python · Scikit-learn · XGBoost · SHAP · FastAPI · React · Docker · MLflow*

- Extended a multithreaded Java network traffic analysis engine with bidirectional flow-level feature extraction from raw PCAP files.
- Developed reproducible supervised classification and unsupervised anomaly detection pipelines using statistical network features.
- Evaluated model generalization using temporal validation, independent captures, cross-dataset testing and feature ablation studies.
- Integrated explainable ML predictions into a FastAPI service and interactive React analytics dashboard.
- Automated regression testing, model validation and deployment using GitHub Actions and Docker.

Replace these proposed descriptions with verified accomplishments and measured results when the work is complete. Preserve attribution to the original Packet_analyzer project.

---

## 11. Development rules for Phase 3

Retain the engineering discipline used for Phase 2. Every milestone should follow this process.

```text
Requirements
     ↓
Architecture review
     ↓
Implementation plan
     ↓
User approval
     ↓
Implementation
     ↓
Automated testing
     ↓
Independent verification
     ↓
Documentation
     ↓
Release review
     ↓
Commit and integration
```

### Additional rules

- Preserve the validated Phase 2 baseline.
- Never fabricate ML metrics.
- Never silently modify dataset labels.
- Keep final test data isolated.
- Record unsuccessful experiments.
- Require measurable justification for new dependencies.
- Keep raw private captures outside Git.
- Preserve the independence of the Java engine.
- Avoid beginning another milestone before its prerequisites are satisfied.

---

## Final recommendation

For an AI/ML engineering portfolio, allocate effort approximately as follows.

| Area | Effort |
|---|---:|
| Feature engineering and data preparation | 25% |
| Machine learning and experimentation | 25% |
| Evaluation and generalization | 20% |
| ML engineering and deployment | 15% |
| Dashboard development | 10% |
| Documentation and presentation | 5% |

### Three most important achievements for NetScope-AI

1. Training models using features extracted by the project's own Java engine.
2. Demonstrating honest performance on previously unseen network environments.
3. Delivering a reproducible, explainable, end-to-end ML application.

These achievements would position NetScope-AI as a flagship project for AI/ML internships, data science roles and ML engineering placements.

---

### Repository status at planning time

- Phase 2 remains intact.
- No source code, tests or existing documentation modified.
- No dependencies installed.
- No datasets downloaded.
- No staging or commits performed for this roadmap.
- No Phase 3 implementation started.

**PHASE 3 MASTER ROADMAP COMPLETE — AWAITING EXPLICIT APPROVAL TO BEGIN PHASE 3.0.**
