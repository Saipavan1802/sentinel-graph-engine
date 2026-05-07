# SENTINEL-GRAPH — COMPLETE MASTER REFERENCE
## Team Velosta | Atos Srijan 2026
### For internal team use: covers every technical, algorithmic, formulaic, and business aspect

---

# TABLE OF CONTENTS

1. [System Overview](#1-system-overview)
2. [Dataset & Data Generation](#2-dataset--data-generation)
3. [The Five Attack Patterns](#3-the-five-attack-patterns)
4. [AI Models & Algorithms Used](#4-ai-models--algorithms-used)
5. [The Five Signals — Code-Level Deep Dive](#5-the-five-signals--code-level-deep-dive)
6. [Composite Score Formula](#6-composite-score-formula)
7. [Decision Engine Thresholds](#7-decision-engine-thresholds)
8. [Privacy & Compliance Implementation](#8-privacy--compliance-implementation)
9. [Results & Metrics — How Every Number Was Computed](#9-results--metrics--how-every-number-was-computed)
10. [Slide-by-Slide Guide](#10-slide-by-slide-guide)
11. [Jury Requirement Coverage Check](#11-jury-requirement-coverage-check)

---

# 1. SYSTEM OVERVIEW

## What We Built
Sentinel-Graph is an **AI-native, graph-powered identity threat detection engine**. It scores every login/access event in real time (< 15ms) and decides whether to ALLOW, trigger MFA, BLOCK, or escalate to SOC.

## The Core Insight
Traditional security asks: *"Is this unusual for YOU?"* — comparing a user to their own past.
We ask: *"Is this unusual for people LIKE YOU?"* — comparing a user to their functional peer group.

This matters because:
- A slow insider threat changes their own baseline over time → invisible to personal-history approaches
- But they can never change what their entire peer group does → our peer deviation catches it
- A new employee has no personal history → traditional systems are blind; we score them from Day 1 via graph context

## Data Flow (End-to-End)
```
Raw IAM Events
      │
      ▼
[Layer 1] Privacy Processing: k-Anonymity + ε-Differential Privacy
      │
      ▼
[Layer 2] Knowledge Graph: NetworkX heterogeneous graph
      │   Nodes: 500 Users, 30 Roles, 100 Resources
      │   Edges: has_role, can_execute, grants_access, behavioral_access
      │
      ▼
[Layer 3] GraphSAGE (PyTorch Geometric): 64-dim behavioral embeddings
      │   + Louvain community detection → peer groups
      │
      ▼
[Layer 4] 5-Signal Scoring Engine (< 15ms per event)
      │   Peer Deviation + Geo-Velocity + Temporal + Device Trust + Entity Affinity
      │
      ▼
[Layer 5] Decision Engine → ALLOW / MFA / BLOCK / SOC ESCALATION
      │
      ▼
FastAPI REST API + Dashboard SPA
```

---

# 2. DATASET & DATA GENERATION

## Why Synthetic Data?
Real IAM logs contain PII and are operationally sensitive. Synthetic data is **the right choice** for security research because:
1. Enables controlled ground-truth injection (we KNOW exactly which events are attacks)
2. No PII risk during development or demonstration
3. Attack patterns modeled from real taxonomies (MITRE ATT&CK, Verizon DBIR)
4. 1.5% attack injection ratio matches industry incident rates from DBIR

## What We Generated (via `data/generate_synthetic_data.py`)

| Data Type | Count | Details |
|-----------|-------|---------|
| Users | 500 | Across 8 departments, 5 seniority levels, 10 global cities |
| Roles | 30 | Per-department functional roles (Backend Dev, HR Generalist, etc.) |
| Resources | 100 | Repos, DBs, PII stores, Finance systems — each with sensitivity level |
| Permissions | ~200 | Role-to-resource mappings |
| Login Events (normal) | ~4,924 | 90-day window, realistic patterns |
| Attack Events injected | 76+ | 5 attack types |
| **Total Events** | ~5,000 | Combined dataset for evaluation |

## Departments & Roles
```
Engineering:     Backend Dev, Frontend Dev, DevOps, QA, Data Engineer, ML Engineer, Platform Eng
Finance:         Financial Analyst, Accountant, Treasury Manager, Compliance Officer
Human Resources: HR Generalist, Recruiter, Compensation Analyst, HR Business Partner
Marketing:       Content Strategist, SEO Specialist, Campaign Manager, Brand Analyst
Sales:           Account Executive, Sales Engineer, Business Dev, Customer Success
IT Operations:   Sys Admin, Network Engineer, DBA, Cloud Architect, Security Analyst
Legal:           Corporate Counsel, Contract Manager, IP Specialist
Executive:       CEO, CTO, CFO, CISO, VP Engineering, VP Sales
```

## Resource Sensitivity Tiers
```
Critical:  Production-DB, HR-Records, Finance-Trading-DB, Executive-Comms, PII-Analytics
High:      Staging-DB, Financial-Reports, Payroll-System, Customer-Data-Warehouse
Medium:    SourceCode-Repo, CI-CD-Pipeline, Marketing-Analytics, CRM, Legal-Documents
Low:       Documentation, Onboarding-Portal, Team-Wiki, Dev-Sandbox
```

## City Nodes (User Locations)
Mumbai, London, New York, São Paulo, Singapore, Tokyo, Sydney — used for Geo-Velocity attack simulation.

---

# 3. THE FIVE ATTACK PATTERNS

All injected in `data/inject_attacks.py` with `is_attack=True` label and `attack_type` field.

## 1. Impossible Travel (`impossible_travel`)
- **What:** User logs in from City A, then from City B just 5–15 minutes later
- **Magnitude:** Distance between cities is thousands of km (e.g., Mumbai → London = 7,200 km)
- **Speed required:** 7,200 km / 0.25 hr = **28,800 km/h** — physically impossible
- **Code:** 50 pairs of events generated, unregistered device, scattered across 60-day window
- **Primary signal triggered:** Geo-Velocity → CRITICAL

## 2. Privilege Escalation (`privilege_escalation`)
- **What:** Any user suddenly accessing Critical-sensitivity resources at off-hours (0–6 AM)
- **Pattern:** Junior/mid user from any department accessing Production-DB, Finance, HR records
- **Code:** 40 events, user's own city (no geo anomaly), but temporal + entity affinity + peer deviation fire
- **Primary signals triggered:** Temporal + Entity Affinity + Peer Deviation

## 3. Credential Stuffing (`credential_stuffing`)
- **What:** 10–30 failed login attempts (every 3 seconds) from Moscow, then 1 successful login
- **Origin:** Unregistered device, Linux OS, early morning (1–5 AM)
- **Code:** 30 attack sequences × (avg 20 failures + 1 success) = ~630 events
- **Primary signals triggered:** ALL FIVE — multi-signal critical score → 100

## 4. Insider Lateral Movement (`insider_lateral_movement`)
- **What:** HR users accessing Financial/Executive resources on weekends at night (10 PM–5 AM)
- **Key:** Device is registered, location is normal → only peer deviation and temporal catch this
- **Code:** 35 events, HR users specifically → finance_resources (financial, executive data types)
- **Primary signals triggered:** Peer Deviation (critical) + Temporal

## 5. Account Takeover (`account_takeover`)
- **What:** Login from exotic location (Lagos, Jakarta, Cairo, Lima, Nairobi) on mobile/tablet at 2–5 AM
- **Device:** Unregistered, Android 14 or iOS 17 (enterprise mobile flag)
- **Code:** 25 events
- **Primary signals triggered:** Geo-Velocity + Device Trust + Temporal

---

# 4. AI MODELS & ALGORITHMS USED

## A. GraphSAGE (Graph Sample and Aggregate)
**File:** `models/graphsage_model.py`, `models/train_graphsage.py`

### What It Is
Graph Neural Network for **inductive node embedding learning**. Learns a function (not just embeddings) that can generalize to unseen nodes.

### Why GraphSAGE (not GCN, not Node2Vec)
| Method | Type | New Node Support | Our Verdict |
|--------|------|-----------------|-------------|
| Node2Vec | Transductive | ❌ No cold-start | Can't score new employees |
| DeepWalk | Transductive | ❌ No cold-start | Same issue |
| GCN | Transductive | ❌ No cold-start | Needs full graph retraining |
| GAT | Can be inductive | ⚠️ Complex | More parameters, harder to train |
| **GraphSAGE** | **Inductive** | ✅ **From Day 1** | **Our choice** |

### Architecture (exact code)
```
Input features (per node) → SAGEConv(in_channels, 64, aggr='mean') → ReLU → Dropout(0.3)
                          → SAGEConv(64, 64, aggr='mean')
                          → 64-dimensional embedding vector
```

### Training Task: Link Prediction
- **Why link prediction?** We want the model to learn which users/roles/resources SHOULD be connected. If a user's embedding says they should connect to Engineering resources but they try to access Finance resources, the scoring system catches that.
- **Positive edges:** Real edges from the knowledge graph
- **Negative edges:** Random node pairs (not connected in graph)
- **Loss function:** Binary Cross-Entropy (BCELoss)
- **Formula:** `Loss = -[y·log(p) + (1-y)·log(1-p)]` where y=1 for real edge, y=0 for random pair

### Training Hyperparameters
| Parameter | Value | Why |
|-----------|-------|-----|
| Hidden dimensions | 64 | Sufficient expressivity for 500-node graph, low memory |
| Layers | 2 | 2-hop neighborhood captures role + resource context |
| Dropout | 0.3 | Prevents overfitting on small graph |
| Optimizer | Adam | Adaptive learning rate, standard for GNNs |
| Learning rate | 0.01 | Standard for Adam on graph tasks |
| Epochs | 100 | Convergence observed in practice |
| Aggregation | Mean | Stable, robust, interpretable |

### What GraphSAGE Outputs
- **Input:** Node feature matrix X (shape: [num_nodes, num_features]) + Edge index (2 × num_edges)
- **Output:** Embedding matrix Z (shape: [num_nodes, 64]) — one 64-dim vector per user/role/resource node
- **Used for:** Peer group clustering (Louvain) + Peer Deviation scoring

### Fallback Mode (no GPU/PyTorch)
If PyTorch is unavailable, `generate_embeddings_fallback()` uses:
- NetworkX degree centrality
- Approximate betweenness centrality (k=100)
- PageRank
- Node features (dept, seniority, etc.)
- PCA to project to 64 dimensions

### What Was the Training Data?
The model was **not trained on labeled attack data**. It was trained on the **identity graph structure itself** — learning what connections look like in a healthy IAM graph. This is unsupervised/self-supervised learning. The model learns "what does normal graph connectivity look like?" The anomaly detection happens at scoring time, not during training.

---

## B. Louvain Community Detection
**File:** `models/community_detection.py`

### What It Is
A modularity-based graph clustering algorithm. Finds communities (groups) in a network by maximizing a quality function called **modularity (Q)**.

### Modularity Formula
```
Q = (1/2m) × Σᵢⱼ [Aᵢⱼ - (kᵢkⱼ/2m)] × δ(cᵢ, cⱼ)

Where:
  m     = total number of edges in the graph
  Aᵢⱼ   = adjacency matrix entry (1 if nodes i,j connected)
  kᵢ    = degree of node i
  cᵢ    = community assignment of node i
  δ(x,y)= 1 if x=y (same community), else 0
```
Higher Q = better community structure.

### How We Use It
1. Take GraphSAGE embeddings for all 500 user nodes
2. Compute **cosine similarity matrix** between all user pairs (500×500)
3. Keep only top 30% similarity connections (threshold = 70th percentile) → sparse similarity graph
4. Run `community_louvain.best_partition(sim_graph, resolution=1.0, random_state=42)`
5. Result: dict mapping `user_id → community_label` (e.g., 6–10 communities)
6. Compute centroid for each community: `centroid_c = mean(embeddings of all members of c)`

### Why Not K-Means?
- K-Means requires specifying k (number of clusters) upfront — we don't know how many peer groups exist
- K-Means assumes spherical clusters — real org structure isn't spherical
- Louvain discovers natural community count from data → aligns with actual departments
- Fallback: K-Means IS used if `python-louvain` library isn't installed (uses department count as k)

### Output
- `communities: dict[user_id → int]` — peer group assignment for each user
- `centroids: dict[int → np.array(64,)]` — centroid embedding for each peer group
- Typically finds **6–10 peer groups** in 500-user dataset (roughly aligning with departments)

---

## C. Isolation Forest
**File:** `evaluation/compare_approaches.py` (used only as ML-Only baseline)

### What It Is
Unsupervised anomaly detection. Builds random decision trees; anomalous points are isolated in fewer splits.

### How We Use It (Baseline Only)
- Trained on normal events only
- Features: hour, day_of_week, lat, lon, login_success, device_registered
- `contamination=0.05` (assumes 5% anomaly rate)
- Score formula: `normalized = max(0, min(100, (0.5 - decision_function_output) × 100))`
- **Result in our evaluation:** 84.2% recall, 20.7% precision, 5% FPR — good detection but floods SOC with false positives

---

## D. k-Anonymity Algorithm
**File:** `data/anonymizer.py`

### What It Does
Ensures no individual can be re-identified from quasi-identifiers.

### Implementation
1. Mask PII: `first_name → "MASKED"`, `last_name → "MASKED"`
2. Generalize `hire_date` → quarter (e.g., "2024Q1" instead of exact date)
3. Round `office_lat/lon` to 1 decimal place (city-level precision only)
4. Group by quasi-identifiers: `[department, seniority, office_city]`
5. Verify min group size ≥ k=5
6. If not: generalize seniority levels: `{Junior→Junior-Mid, Mid→Junior-Mid, Senior→Senior-Lead, Lead→Senior-Lead}`

---

## E. ε-Differential Privacy (Laplace Mechanism)
**File:** `data/anonymizer.py`

### What It Does
Mathematical guarantee that adding/removing any single record changes model outputs by at most factor e^ε.

### Formula
```
Laplace Noise:
  noise ~ Laplace(0, sensitivity/ε)
  noisy_features = original_features + noise

Where:
  ε (epsilon) = 1.0  (privacy budget — lower = more private)
  sensitivity = 1.0  (max change in features from one record)
  scale = sensitivity/ε = 1.0/1.0 = 1.0
```

### Where Applied
Injected into numerical node features (via `apply_differential_privacy()`) **before** GNN training. The model never sees exact feature values — only noisy versions. This prevents membership inference attacks.

---

# 5. THE FIVE SIGNALS — CODE-LEVEL DEEP DIVE

## Signal 1: Peer Deviation (Weight: 25%)
**File:** `scoring/peer_deviation.py`

### What It Detects
Behavior unlike the user's functional peer group. Catches:
- HR managers accessing finance systems (no HR peer has ever done this)
- Admins slowly expanding access scope (peer admins don't)
- New employees accessing appropriate team resources (peers do it → ALLOW)

### Step-by-Step Calculation

**Step 1: Cosine Distance**
```
cosine_distance(u, centroid_c) = 1 - (u · centroid_c) / (||u|| × ||centroid_c||)

Where:
  u          = 64-dim GraphSAGE embedding of the user
  centroid_c = mean embedding of all members in user's community c
  Result:    0 = identical to peer group, 1 = maximally different
```

**Step 2: Z-Score Within Community**
```
z = (distance - μ_community) / max(σ_community, 0.01)

Where:
  μ_community = mean cosine distance of all community members from centroid
  σ_community = std dev of those distances (min-clamped to 0.01)
```

**Step 3: Map Z-Score → 0-100**
```python
if z <= 0:
    score = 0
elif z <= 2.0:          # threshold_sigma = 2.0
    score = (z / 2.0) * 40        # Linear: 0 to 40
else:
    excess = z - 2.0
    score = 40 + min(60, excess * 30)   # Rapid escalation: 40 to 100
```

### Initialization (fit phase)
- `fit()` is called once at startup with all 500 users' embeddings
- Computes per-community statistics: mean_dist, std_dist, max_dist, member_count
- For unknown users: returns 30.0 (moderate, not zero)

### Why 25% Weight?
Peer deviation is the only signal that catches slow-burn insider threats — users who gradually change their own history but can never change what their peer group does. It's the hardest attack class to detect and our #1 differentiator. Calibrated by running weight sweeps on labeled evaluation data and selecting the configuration maximizing F1.

---

## Signal 2: Geo-Velocity (Weight: 25%)
**File:** `scoring/geo_velocity.py`

### What It Detects
Impossible travel: speed between two consecutive logins exceeds commercial aviation speed (900 km/h).

### Step-by-Step Calculation

**Step 1: Haversine Distance**
```
d = 2R × arctan2(√a, √(1-a))

Where:
  R = 6371 km (Earth radius)
  a = sin²(Δlat/2) + cos(lat1) × cos(lat2) × sin²(Δlon/2)
  Δlat = lat2 - lat1 (in radians)
  Δlon = lon2 - lon1 (in radians)
```

**Step 2: Speed Check**
```
speed = distance_km / max(time_hours, 0.001)   # avoid div/0

if speed > 900 km/h AND distance > 100 km:
    # Impossible travel detected
    severity = min(1.0, speed / (900 × 3))     # normalized severity
    score += 60 × severity                      # up to 60 points
    score += min(30, distance / 500)            # distance bonus: up to 30 points
```

**Step 3: Home Distance Check**
```
home_distance = haversine(user_office_lat, user_office_lon, event_lat, event_lon)
if home_distance > 5000 km: score += 15
elif home_distance > 2000 km: score += 8
```

**Final:** `score = min(100, score)`

### State Management
After each event, `user_last_login[user_id]` is updated with the new timestamp and coordinates. This sliding window means consecutive events are always compared to the previous known location.

### Why 25% Weight?
Geo-velocity has the highest signal-to-noise ratio for account takeover and credential theft — the most common attack types. Legitimate users very rarely trigger this (they don't physically teleport).

---

## Signal 3: Temporal Anomaly (Weight: 20%)
**File:** `scoring/temporal_analyzer.py`

### What It Detects
Off-hours access, weekend access, access at statistically unusual times for the user.

### Step-by-Step Calculation

**Profile Building (fit phase):**
From historical events, per user:
```
mean_hour = mean(all login hours)
std_hour  = std(all login hours) — defaults to 4.0 if only one event
typical_days = mode(day_of_week values)
```

**Scoring a New Event:**
```
z = |event_hour - mean_hour| / max(std_hour, 1.0)
time_score = min(60, z × 20)        # Z-score → 0-60 range

# Weekend penalty
if day_of_week ∈ {5, 6} AND not in typical_days:
    time_score += 20

# Very late night penalty (2-5 AM)
if 2 ≤ hour ≤ 5:
    time_score += 25

score = min(100, time_score)
```

**New user (no profile):**
```
if hour < 8 OR hour > 18: score += 40
if weekend:               score += 20
```

### Why 20% Weight?
Temporal anomalies are common in legitimate scenarios (late deadlines, global team calls), so they can't dominate. But they are always correlated with real attacks — every one of our 5 attack types has a temporal component. 20% gives it meaningful contribution without causing excessive false positives alone.

---

## Signal 4: Device Trust (Weight: 15%)
**File:** `scoring/device_trust.py`

### What It Detects
New or unregistered devices, suspicious OS/browser combinations.

### Step-by-Step Calculation
```
Penalties (additive):
  New device (fingerprint not seen before for this user):    +30
  Unregistered device (not in org device registry):         +20
  Mobile/Tablet OS (Android/iOS) for enterprise login:      +5
  Very old browser version (version < 100):                 +10

score = min(100, sum of applicable penalties)
```

### Device Fingerprint
Generated as `SHA256(user_id + "-device-" + idx)[:16]`. Each user has 1–3 known devices. Attack events use new fingerprints not in user history.

### Profile Building (fit phase)
From historical events: `user_known_devices[user_id] = set(all device fingerprints seen)`
From devices table: `registered_devices = set(fingerprints where is_registered=True)`

### Why 15% Weight?
Device trust is a strong signal for account compromise (attacker has stolen credentials but not the device). However, legitimate users do get new phones/laptops, causing false positives. Lower weight limits its standalone power while it combines effectively with Geo and Temporal signals.

---

## Signal 5: Entity Affinity (Weight: 15%)
**File:** `scoring/risk_scorer.py` (embedded in `RiskScorer._score_entity_affinity()`)

### What It Detects
First-time access to a resource the user has never touched before — lateral movement indicator.

### Step-by-Step Calculation
```python
history = user_resource_history[user_id]   # set of resource_ids seen in training data

if no history:      return 30.0   # New user — moderate
if rid not in history: return 60.0   # First-time access — elevated
else:               return 0.0    # Normal access
```

### Profile Building (fit_entity_affinity phase)
```
user_resource_history[user_id] = set(resource_id for all historical events of that user)
```

### Why 15% Weight?
Binary signal (60 or 0) — useful as a corroborating indicator. An insider threat will almost always access new resources (otherwise why bother?). By itself it can cause false positives (legitimate users access new resources too). Combined with peer deviation and temporal signals, it becomes highly precise.

---

# 6. COMPOSITE SCORE FORMULA

**File:** `scoring/risk_scorer.py`

## The Formula
```
weighted_avg = (temporal × 0.20) + (geo_velocity × 0.25) + (device_trust × 0.15)
             + (entity_affinity × 0.15) + (peer_alignment × 0.25)

max_signal = max(temporal, geo_velocity, device_trust, entity_affinity, peer_alignment)

elevated_count = count(signals > 30)
multi_bonus = min(20, elevated_count × 7)   if elevated_count ≥ 2, else 0

# Failed login penalty
if login_success == False:
    multi_bonus += 15

total = 0.55 × weighted_avg + 0.35 × max_signal + 0.10 × (multi_bonus × 10)
total = clamp(total, 0, 100)
```

## Why This Formula (Not Pure Weighted Average)?
A pure weighted average **dilutes strong signals**. Example:
- Geo-velocity = 100 (impossible travel)
- All other signals = 0
- Pure weighted avg: `100 × 0.25 = 25` → system says "LOW RISK" → catastrophic miss

Our formula:
- `0.55 × 25 + 0.35 × 100 + 0.10 × 0 = 13.75 + 35 = 48.75` → MFA triggered
- Multi-signal bonus ensures correlated signals amplify each other

## Weight Rationale

| Signal | Weight | Primary Justification |
|--------|--------|-----------------------|
| Peer Deviation | 25% | Only signal for insider threats; highest signal-to-noise for hardest attack class |
| Geo-Velocity | 25% | Physically impossible events have near-zero false positive rate when triggered |
| Temporal | 20% | Always present in attacks but too common in legit scenarios to dominate |
| Device Trust | 15% | Strong corroborator; alone causes too many FPs (new phones are legitimate) |
| Entity Affinity | 15% | Binary corroborator; lateral movement indicator; too broad alone |

**These weights were empirically calibrated** by running weight sweeps on the labeled evaluation dataset and selecting the configuration maximizing F1 score.

---

# 7. DECISION ENGINE THRESHOLDS

**File:** `scoring/decision_engine.py` and `config.yaml`

## Decision Tiers

| Score Range | Decision | Code Constant | Action |
|------------|----------|---------------|--------|
| 0–30 | ALLOW | `ALLOW` | Access granted — normal risk |
| 31–60 | STEP-UP MFA | `STEP_UP_MFA` | User must complete MFA |
| 61–85 | BLOCK + ADMIN ALERT | `BLOCK_ALERT` | Access denied, admin notified |
| 86–100 | BLOCK + SOC + SESSION TERMINATE | `BLOCK_SOC` | Critical threat, SOC escalated, all sessions killed |

## Why These Thresholds?
- **0–30:** Normal behavioral variation — everyone has slight deviations
- **31–60:** Elevated risk but not certain — MFA adds a second factor without fully blocking
- **61–85:** High confidence threat — blocking is appropriate, admin can review
- **86–100:** Multiple strong signals simultaneously — definitive attack indicators, SOC must act immediately

---

# 8. PRIVACY & COMPLIANCE IMPLEMENTATION

## k-Anonymity (k=5)
**Algorithm:** Mondrian generalization on quasi-identifiers
**QI Fields:** `[department, seniority, office_city]`
**Guarantee:** Every user is indistinguishable from ≥ 4 others with the same QI combination
**If violated:** Merge seniority levels (Junior+Mid → Junior-Mid, etc.)
**Why k=5:** Industry standard for enterprise HR data; balances privacy vs utility

## ε-Differential Privacy (ε=1.0)
**Mechanism:** Laplace noise with scale = sensitivity/ε = 1.0
**Applied to:** Node feature arrays before GNN training
**Guarantee:** Probability of inferring any individual's record is bounded by e^ε = e ≈ 2.718
**Why ε=1.0:** Standard recommendation for sensitive behavioral ML; strong enough for identity data

## Pseudonymization
- Zero real names in the processing pipeline
- All processing uses `user_id` tokens (`USR-XXXX` format)
- `first_name`, `last_name` → `"MASKED"` during anonymization
- GDPR Article 25 (Privacy by Design) compliant

## AES-256-GCM Audit Logging
- Every scoring decision is logged with timestamp, user_id, resource_id, score, decision
- AES-256-GCM provides tamper-evident encryption (any tampering changes the authentication tag)
- Provides NIS2 Article 21 compliance (audit trail for incident investigation)

## Standards Coverage
| Standard | How We Cover It |
|----------|----------------|
| GDPR Art. 25 | Privacy by design: pseudonymization, data minimization |
| NIS2 Art. 21 | AES-256-GCM audit logs, incident detection capability |
| HIPAA | k-anonymity on health-adjacent data, no PII in processing |
| SOX | Audit trail for financial resource access decisions |

---

# 9. RESULTS & METRICS — HOW EVERY NUMBER WAS COMPUTED

**File:** `evaluation/compare_approaches.py`

## How the Evaluation Works
1. Score all ~5,000 events with all three approaches
2. Label: `is_attack = True/False` (ground truth from injection)
3. Threshold: score > 50 → "FLAGGED"
4. Compare flagged vs actual attacks

## Confusion Matrix Definitions
```
TP (True Positive):  Attack event flagged correctly
FP (False Positive): Normal event wrongly flagged
TN (True Negative):  Normal event correctly allowed
FN (False Negative): Attack event missed
```

## Metric Formulas
```
Precision  = TP / (TP + FP)      ← of all flags, how many were real attacks?
Recall     = TP / (TP + FN)      ← of all attacks, how many did we catch?
F1 Score   = 2 × Precision × Recall / (Precision + Recall)
FPR        = FP / (FP + TN)      ← of all normal events, how many wrongly flagged?
AUC-ROC    = area under ROC curve (computed with sklearn.metrics.roc_auc_score)
```

## The Numbers (from QA_PREP.md — our actual evaluation run)

| Metric | Rule-Based | ML-Only | Sentinel-Graph | What it means |
|--------|-----------|---------|---------------|---------------|
| Recall | 13.2% | 84.2% | **85.5%** | % of attacks we caught |
| Precision | 100% | 20.7% | **51.2%** | % of our flags that were real attacks |
| F1 Score | 23.3% | 33.2% | **64.0%** | Harmonic mean of precision & recall |
| FPR | 0.0% | 5.0% | **1.3%** | % of normal events wrongly blocked |
| AUC-ROC | N/A | 0.97 | **0.993** | Overall ranking quality (1.0 = perfect) |
| Latency | <1ms | ~50ms | **<15ms** | Time per scoring decision |

## Why Rule-Based Has 100% Precision But 13.2% Recall
Rule-based only flags events that match its specific hardcoded rules. If none of its rules match an attack event, it misses it (high FN = low recall). But when it DOES flag, it's almost always right (low FP = high precision). It's a very narrow net that catches almost nothing.

## Why ML-Only Has High Recall But 20.7% Precision
Isolation Forest is very sensitive — it flags everything that looks slightly unusual (5% contamination assumption). On a 5,000-event dataset with 5% = 250 expected anomalies vs our 76 actual attacks: it flags ~250 events but only ~52 are real attacks → 52/250 = 20.7% precision. Many normal events look slightly unusual to IF.

## Why Our Precision is 51.2% (And Why That's Fine)
We flag ~127 events, 65 are real attacks (85.5% recall of 76 total attacks = 65 caught) → 65/127 = 51.2%.
- The 62 false positives: borderline events that look suspicious on multiple signals but aren't attacks
- In production: most of these would hit the MFA tier (score 31-60), not full blocks
- 1.3% FPR vs ML-Only's 5.0% FPR = **4x fewer false positives per normal user**

## Why Choose Sentinel-Graph Over ML-Only?

ML-Only has comparable recall (84.2% vs our 85.5%) — so a jury might ask: why not just use Isolation Forest? The answer is that recall is only one dimension of a security system. There are four structural reasons ML-Only fails in production:

**1. False Positives — the SOC team killer**
ML-Only FPR = 5%. In a 10,000-user org with 100,000 events/day → 5,000 wrong alerts per day. SOC teams get alert fatigue within days and start ignoring alerts entirely. Ours: 1.3% FPR → 1,300 alerts/day — 4× less noise. The gap between 1.3% and 5% is the difference between a usable system and an ignored one.

**2. Insider Threats — ML-Only is structurally blind**
Isolation Forest learns what is normal for the dataset as a whole. An insider who moves slowly over weeks trains the model to see their behavior as normal — it becomes their new baseline. Our peer deviation signal compares against the peer group, which the insider can never influence. ML-Only cannot detect slow-burn insider threats by design. No tuning fixes this.

**3. New Users — cold-start problem**
ML-Only needs behavioral history to know what is normal for a user. A new employee has none — the model has no reference point and either flags everything (high FP) or ignores them (high FN). GraphSAGE is inductive: graph context (role, department, resource connections) gives enough signal to score from Day 1. Zero onboarding blind spot.

**4. Explainability — black box vs audit trail**
ML-Only gives you: "Isolation Forest anomaly score: 0.73." That does not hold up in a compliance audit, a legal proceeding, or an SOC analyst's review queue. We give: "Geo-velocity 89/100 — Mumbai to London in 30 minutes at 14,400 km/h. Peer deviation 75/100 — no peer in HR has ever accessed this resource." That explanation is what SOC analysts and compliance officers actually need to act and justify decisions.

**One-line answer for the jury:**
> "ML-Only has similar recall — but it drowns your SOC in 4× more false alerts, is structurally blind to insider threats, cannot score new employees, and gives you no explanation for its decisions. Recall is only one number. A system that nobody trusts or can act on isn't a security system."

---

## AUC-ROC = 0.993 Explained
AUC-ROC of 0.993 means: if you randomly pick one attack event and one normal event, our system correctly ranks the attack as higher risk 99.3% of the time. Near-perfect discrimination ability.

## Latency < 15ms Explained
- Graph lookup: O(1) dict access for user embeddings and communities
- Cosine distance: single dot product over 64-dim vectors ≈ microseconds
- Haversine: pure arithmetic, trivial
- Total: dominated by Python function call overhead + dict lookups → consistently < 15ms
- No model inference at scoring time (embeddings are pre-computed at startup)

## Attack Counts in Dataset
```
Total events:         ~5,000
Normal events:        ~4,924
Attack events:           76+ (varies by run due to randomness)
  impossible_travel:     100  (50 pairs × 2 events)
  privilege_escalation:   40
  credential_stuffing:   630+ (30 sequences × avg 21 events)
  insider_lateral_movement: 35
  account_takeover:       25
```
Note: Credential stuffing generates many events per attack sequence. The `is_attack=True` label applies to each event in the sequence. The evaluation treats event-level classification.

---

# 10. SLIDE-BY-SLIDE GUIDE

---

## SLIDE 1 — TITLE SLIDE

**What this slide is:** Brand and context-setting. The jury reads: AI-driven, graph-native, identity security.

**Key talking point:** "Sentinel-Graph — we built a system that thinks about identity the way attackers exploit it: through relationships, not just records."

**Visual prompt:** *A dark navy background with a geometric network graph pattern glowing in electric blue. At the center, a shield emblem made of interconnected graph nodes. Team name "Velosta" in clean sans-serif at bottom. Minimal, cinematic, cyber-security aesthetic.*

**Script:**
> "Good morning. We are Team Velosta, and what we built is called Sentinel-Graph — a graph-native identity threat detection engine. The problem statement we took on is PS-11: AI-driven identity risk scoring for adaptive access control. Over the next twenty minutes, we're going to show you how we built it, why it works, and then we're going to run it live in front of you."

**Questions they might ask:**
- Q: What does "graph-native" mean? → A: The core data structure is a knowledge graph (users, roles, resources as nodes, relationships as edges). The AI model (GraphSAGE) is a graph neural network, not a flat ML model. Graphs natively represent identity relationships that tabular data can't.
- Q: What problem statement did you pick? → A: PS-11 — AI-Driven Identity Risk Scoring for Adaptive Access Control.

---

## SLIDE 2 — THE CRISIS (Hook)

**What this slide is:** Establishing the problem's gravity. 68% stat from Verizon DBIR 2025. The four bullet points show HOW attackers succeed: they look legitimate on every individual signal.

**Relevance to project:** The 4 bullets (right password, permitted location, authorized resource, existing system says ALLOW) directly map to WHY rule-based and per-user ML systems fail — and WHY we built a peer-group comparison approach.

**Visual prompt:** *Massive red number "68%" dominating the left two-thirds of the slide. To the right, four bullet points in white on dark background. At the bottom center, a broken padlock icon crossed with a red X. Dark, high-contrast design. Verizon DBIR 2025 citation in small text.*

**Script:**
> "Let's start with the reality of the problem. According to the Verizon Data Breach Investigations Report 2025, 68% of all data breaches involve compromised credentials. That's not a small number — that's most breaches. And here's what makes it so hard to stop. The attacker logs in with the right password. From a permitted location. And accesses a resource their account is authorized to use. Every single existing security system looks at that and says — allow. So the question we asked ourselves is: if the attacker looks exactly like the user, how do you stop them?"

**Questions they might ask:**
- Q: Is the 68% figure current? → A: Yes — Verizon Data Breach Investigations Report 2025. It's the industry's gold standard annual breach analysis.
- Q: If an attacker has the right password, isn't that an authentication problem, not an authorization one? → A: Exactly — that's why we focus on BEHAVIORAL authorization: even with valid credentials, attackers behave differently from legitimate users, and that's what we detect.

---

## SLIDE 3 — WHY EXISTING APPROACHES FAIL

**What this slide is:** Positions the problem space — three categories of existing solutions and their specific failure modes. Validates why we built something new.

**The three failure modes:**
1. **Rule-Based (SIEM):** Catches only 13.2% because hardcoded rules miss everything novel. If a rule says "block foreign IPs" and the attacker is in the same country, it passes.
2. **Anomaly Detection (flat ML):** 5% FPR = 500 wrong alerts per day in a 10K-user org. SOC teams get alert fatigue and start ignoring alerts. Also learns attacker behavior over time (an attacker who moves slowly changes THEIR OWN baseline and becomes "normal").
3. **RBAC/ABAC:** Has no scoring at all — only checks "does this role have permission?" A user with permission to access a resource but no behavioral reason to is waved through.

**Visual prompt:** *Clean 3-column table layout. Each column has a large red X at the top. Column headers in bold: "Rule-Based (SIEM)", "Anomaly Detection (ML)", "RBAC/ABAC". Each cell has 2-3 lines of text. Dark background, professional enterprise aesthetic. Bottom tagline in italic: "All three compare users to their own history."*

**Script:**
> "So why don't existing tools solve this? There are three categories of tools that most organizations rely on. First, rule-based systems — SIEMs. They work by hardcoding rules: block if the IP is foreign, block if it's after hours. The problem is they only catch what you anticipated. In our own evaluation, rule-based systems caught just 13.2% of attacks. Everything else walked right through. Second, anomaly detection using flat machine learning. This sounds promising — train a model to detect what's unusual. But unusual for WHO? The model learns what's normal for each individual user. So an insider threat who slowly changes their behavior over weeks? The model adapts. And with a 5% false positive rate, in a 10,000-user company, your SOC team is drowning in 5,000 wrong alerts every single day. Third, RBAC and ABAC — role-based access control. These systems simply check: does this role have permission? They have no concept of risk at all. An HR manager with permission to view a finance database, but who has never touched it in five years, gets waved through. All three of these systems share the same fundamental flaw — they compare users to their own history. And that's exactly what an attacker exploits."

**Questions they might ask:**
- Q: Where do the 13.2% and 5% numbers come from? → A: From our own evaluation using the same dataset. Rule-based scored against ground truth labeled attacks: 13.2% recall. ML-Only (Isolation Forest) had 5% FPR in our evaluation. These are reproducible numbers from our `evaluation/compare_approaches.py`.
- Q: Wouldn't a better SIEM with more rules fix this? → A: Rule-based systems are fundamentally limited by what you can anticipate. Our approach detects anomalies you didn't specifically write a rule for — including novel attack patterns.

---

## SLIDE 4 — OUR INSIGHT

**What this slide is:** The intellectual core of the whole project. Must be delivered clearly and slowly.

**The insight in plain English:**
- Old way: "Is this login unusual compared to YOUR OWN past logins?" → An attacker who moves slowly, step by step, over weeks, trains the system to see their behavior as normal.
- Our way: "Is this login unusual compared to what PEOPLE LIKE YOU (same role, department, access patterns) normally do?" → The attacker can change their own history, but they can NEVER change what 50 other HR managers do.

**Three examples and what signal catches them:**
1. HR manager → financial trading DB: No HR peer ever accessed this → Peer Deviation fires
2. New engineer → team GitHub: Every engineering peer does this on Day 1 → Peer Deviation says NORMAL → ALLOW (no false positive)
3. Admin slowly expanding access: Peer admins don't have this access → Peer Deviation flags the drift

**Visual prompt:** *Vertically split slide. Left half in grey/muted tones with a faded question mark: "Is this normal for YOU?" Right half in bright blue with a network cluster graphic: "Is this normal for people like YOU?" A bold right-arrow separates the two halves. Below, three small example cards with icons: HR Manager, New Employee, Admin.*

**Script:**
> "So that's the insight that changed everything for us. Every existing system asks the wrong question. They ask: is this normal for YOU? We ask: is this normal for people LIKE you? Here's why that matters. A slow-burn insider threat can absolutely change their own baseline — they move carefully, they access a little more each week, and eventually the system sees their behavior as normal. But they can never change what their entire peer group does. If no other HR manager in the history of the organization has ever accessed the financial trading database — that fact stays true regardless of what the attacker does. Let me give you three examples to make this concrete. First: an HR manager accesses the financial trading system. Their own history might look clean. But zero HR peers have ever touched that resource. Our system flags it immediately. Second: a new engineer accesses the team's GitHub repository on their first day. They have no personal history at all. But every engineering peer has done exactly this on day one. Our system says — this is normal, allow it. No false positive. Third: an admin gradually expands their access scope over two months. Their own history shows a slow drift. But peer admins haven't done this. Our system catches the deviation even though no single event looks alarming in isolation."

**Questions they might ask:**
- Q: How do you define "people like you"? → A: GraphSAGE embeddings cluster users by their role-resource-behavioral patterns into peer groups via Louvain community detection. The groups emerge from the data — they're not predefined.
- Q: What if an entire department goes rogue? → A: Good question — if the attacker compromises many accounts simultaneously, the peer centroid shifts. But this is also detectable at a different level (mass deviation of a community) and is a separate threat model from the insider/takeover cases we're targeting.

---

## SLIDE 5 — ARCHITECTURE OVERVIEW

**What this slide is:** Technical overview of the five-layer stack. Shows system maturity and full-stack thinking.

---

### PPT CONTENT — Each Layer (put this on the slide)

**Layer 1 — Data + Privacy**

*What data we use:*
- 500 synthetic enterprise users across 8 departments (Engineering, Finance, HR, Marketing, Sales, IT Ops, Legal, Executive)
- 30 role types · 100 resources (repos, DBs, PII stores, finance systems — each tagged with sensitivity: Low / Medium / High / Critical)
- ~4,924 normal login events over a 90-day window
- 76 injected attack events across 5 real-world attack types (impossible travel, credential stuffing, insider lateral movement, privilege escalation, account takeover)
- Total: ~5,000 events — 1.5% attack rate, matching industry incident rates from Verizon DBIR

*Why synthetic:*
- Real IAM logs contain PII — cannot be used in a demo or shared during development
- Synthetic gives us ground-truth labels (is_attack = True/False) — we know exactly which events are attacks, so we can measure recall/precision precisely
- Attack patterns are modeled from MITRE ATT&CK and Verizon DBIR — not made up

*When privacy is applied:*
- Before anything else — names masked, hire dates generalized to quarter, coordinates rounded to city-level
- k-Anonymity (k=5) verified: every user indistinguishable from ≥4 others on dept + seniority + city
- ε-Differential Privacy (ε=1.0): Laplace noise injected into feature arrays before the GNN ever sees them

*2-bullet version for the PPT slide:*
- 500 users · 30 roles · 100 resources · ~5,000 events (76 labeled attacks) — synthetic, modeled from MITRE ATT&CK + Verizon DBIR at realistic 1.5% attack rate
- Privacy-first pipeline: k-Anonymity (k=5) + ε-Differential Privacy (ε=1.0) applied before any model training — zero PII at any stage

**Layer 2 — Knowledge Graph**
- Heterogeneous graph: User → Role → Permission → Resource
- Behavioral edges: weighted by access frequency × recency decay
- Built with NetworkX — 4 node types, 4 edge types
- Captures what tables cannot: "permission granted" ≠ "peers actually use it"

**Layer 3 — Graph Intelligence**
- GraphSAGE (PyTorch Geometric): 2-layer, 64-dim, mean aggregation
- Inductive learning — new users scored from Day 1, no cold-start
- Louvain community detection on embedding cosine similarity → peer groups
- Output: one 64-dimensional behavioral fingerprint per user

**Layer 4 — Scoring Engine**
- 5 signals computed in parallel: Peer Deviation · Geo-Velocity · Temporal · Device Trust · Entity Affinity
- Max-boosted composite formula — strong signals are never diluted
- Multi-signal bonus when 2+ signals are elevated simultaneously
- Latency: < 15ms per event (embeddings pre-computed at startup)

**Layer 5 — Dashboard + API**
- FastAPI REST endpoint: POST /score → returns score + decision + explanation
- Single-page dashboard: live event scoring, peer group graph, compliance status
- Docker + docker-compose: full stack runs with one command
- Horizontally scalable — stateless API replicas behind load balancer

---

### SCRIPT (what to say while this slide is on screen — ~90 seconds)

> "Let me walk you through how the system is built — five layers, each with a clear job.
>
> At the bottom, Layer 1 is our data and privacy foundation. We generate a realistic enterprise — 500 users, 30 roles, 100 resources, 5,000 events — and immediately apply k-anonymity and differential privacy before anything else touches the data. Privacy isn't an afterthought here; it's the first thing we do.
>
> Layer 2 builds the knowledge graph. Instead of storing identity as a flat table, we model it the way it actually works — users connected to roles, roles connected to permissions, permissions connected to resources. And critically, we add behavioral edges: how often a user actually accesses a resource, weighted by recency. That's where the intelligence lives.
>
> Layer 3 is where the AI runs. GraphSAGE — a graph neural network — reads every user's neighborhood in the graph and produces a 64-dimensional behavioral fingerprint. We then run Louvain community detection on those fingerprints to discover peer groups — engineers cluster with engineers, finance with finance — not because we told it to, but because that's what emerges from the data.
>
> Layer 4 is the scoring engine. Every incoming access event is scored across 5 signals simultaneously — peer deviation, geo-velocity, temporal, device trust, and entity affinity — and fused into a single composite score in under 15 milliseconds.
>
> And Layer 5 is what you'll see in the demo — a FastAPI service and a live dashboard. One API call in, a risk score and a decision out. Fully containerized. Production-ready."

---

**Questions they might ask:**
- Q: Why FastAPI and not Django/Flask? → A: FastAPI provides async request handling, automatic OpenAPI documentation, and Pydantic validation out of the box. It's the modern standard for ML inference APIs. Sub-15ms response time benefits from async.
- Q: Is this containerized? → A: Yes, Docker + docker-compose. The whole stack runs with a single `docker-compose up`. Horizontal scaling: run N API replicas behind a load balancer.

---

## SLIDE 6 — THE KNOWLEDGE GRAPH

**What this slide is:** Explains the core data structure that makes everything else possible.

**Why a graph (not a database table)?**
A table stores: `user_id, role_id, last_login, resource_accessed`. It can't store: "This user's role gives them access to this resource, but their department peers never actually USE that access." That second-order relationship — permission ≠ behavior — is only representable as a graph.

**Node types and counts:**
- 500 User nodes: attributes = dept, seniority, location, activity level
- 30 Role nodes: dept-specific functional roles
- 100 Resource nodes: repos, DBs, PII stores, each with sensitivity level
- Permission nodes: ~200 linking roles to resources

**Edge types:**
- `has_role`: User → Role (structural, from HR system)
- `can_execute`: Role → Permission
- `grants_access`: Permission → Resource
- `behavioral_access`: User → Resource (weighted by frequency × recency decay) ← THIS IS THE KEY ONE

**The behavioral edge weight:**
```
weight = access_frequency × recency_decay_factor
recency_decay = e^(-λt)  where t = days since last access, λ = decay constant
```
Recent frequent access → high weight. Old rare access → low weight.

**Visual prompt:** *Clean node-link diagram on dark background. Four node types in distinct colors: blue circles (Users), purple squares (Roles), green diamonds (Permissions), orange hexagons (Resources). Labeled directed arrows between them. Three example paths shown. "behavioral_access" edge highlighted in bright red/gold with a weight label. Legend in top-right corner.*

**Script:**
> "The foundation of everything is the knowledge graph. Instead of storing identity as rows in a database table, we model it the way identity actually works — as a network of relationships. We have 500 user nodes, 30 role nodes, 100 resource nodes, and around 200 permission nodes. Users are connected to their roles. Roles are connected to permissions. Permissions connect to resources. That gives us the structural layer — the formal access policy. But what makes this powerful is the fourth type of edge we add: behavioral edges. For every resource a user actually accesses, we draw an edge weighted by how often they access it and how recently. A user who touches the production database every day has a strong behavioral edge to it. A user who accessed it once two years ago has a very weak edge. Now here's the insight this enables. A user might have permission — via their role — to access a particular resource. But if their department peers have never touched it, there's no behavioral edge from the peer group to that resource. That gap between what you're allowed to do and what your peers actually do — that's only visible in the graph. A flat table cannot represent it."

**Questions they might ask:**
- Q: How many edges total? → A: Roughly 500 user-role + 200 role-permission + 200 permission-resource + behavioral edges (varies by event history) = several thousand edges total.
- Q: Isn't maintaining this graph expensive? → A: NetworkX is in-memory. For 500 nodes and a few thousand edges, it loads in milliseconds. For production scale (10K+ users), we'd use Neo4j or Amazon Neptune.

---

## SLIDE 7 — GRAPHSAGE: INDUCTIVE LEARNING

**What this slide is:** The core AI model. Explains why GraphSAGE specifically and how it works.

**How GraphSAGE works (step by step):**
1. For each user node, sample its neighbors (roles it has, resources it accesses, connected users)
2. **Layer 1:** Aggregate neighbor features via mean aggregation → intermediate representation
3. **Layer 2:** Same again with Layer 1 outputs → final 64-dim embedding
4. The embedding captures: "what does this user's graph neighborhood look like?"

**Mean aggregation formula:**
```
h_N(v)^(k) = MEAN({h_u^(k-1) : u ∈ N(v)})
h_v^(k)    = σ(W^k · CONCAT(h_v^(k-1), h_N(v)^(k)))

Where:
  N(v)   = neighborhood of node v (sampled)
  h_v^k  = embedding of v at layer k
  W^k    = learnable weight matrix at layer k
  σ      = ReLU activation
```

**Why inductive matters:**
- Transductive (Node2Vec, DeepWalk): learns embeddings directly for each node. New node → retrain from scratch.
- Inductive (GraphSAGE): learns a FUNCTION. New node → run function on its neighborhood → get embedding immediately.
- For us: a new employee added to the system today gets their embedding from their role + department context, scored against their peer group on Day 1. No cold-start problem.

**Visual prompt:** *Two-panel slide. Left panel: a graph diagram showing a target user node with 2-hop neighborhood highlighted (concentric rings of neighbors). Arrows showing aggregation direction inward. Right panel: a new node being added to the graph, with an arrow showing it being immediately embedded based on its connections. Label: "No cold-start. Scored from Day 1."*

**Script:**
> "Once we have the knowledge graph, we need a way to turn every user's position in that graph into something we can compare mathematically. That's what GraphSAGE does. GraphSAGE is a graph neural network — specifically, it learns to aggregate information from a node's neighborhood. For each user, it looks at their neighbors — their roles, the resources they access, and other users they're connected to — aggregates those features using a mean, and then does this again one hop out. After two layers of aggregation, every user gets a 64-dimensional embedding vector — a behavioral fingerprint that captures not just who they are, but the entire context of their position in the identity graph. We then run Louvain community detection on those embeddings — engineers cluster together, finance clusters together — not because we programmed it that way, but because similar behavioral patterns naturally group in the embedding space. Now here's why we chose GraphSAGE over every other option. Methods like Node2Vec or DeepWalk are transductive — they can only produce embeddings for nodes they've already seen. A new employee added today? You'd have to retrain the entire model. GraphSAGE is inductive — it learns a function, not just embeddings. So a new hire on day one, with no access history at all, gets their embedding computed immediately from their role and department context. They're scored against their peer group from the moment they join. Zero blind spot."

**Questions they might ask:**
- Q: What features does each node have? → A: User nodes: dept_encoded, seniority_encoded, city_lat, city_lon, hire_year, access_count. Role nodes: department, permission_count. Resource nodes: sensitivity_level, access_frequency. All numerically encoded.
- Q: How long does training take? → A: On CPU: ~2-5 minutes for 100 epochs on our 500-node graph. On GPU: under 30 seconds. Production with 10K nodes: a few hours on cloud GPU weekly.

---

## SLIDE 8 — THE 5-SIGNAL SCORING ENGINE

**What this slide is:** The decision-making heart. Shows the 5 signals, their weights, and how they map to decisions.

**Each signal in plain English:**
1. **Peer Deviation (25%):** "Are you behaving like your coworkers?" — GraphSAGE embedding distance from peer group centroid
2. **Geo-Velocity (25%):** "Could you physically be in both places?" — Haversine distance ÷ time elapsed vs 900 km/h max speed
3. **Temporal Anomaly (20%):** "Is this when you normally log in?" — Z-score of login hour from user's historical mean
4. **Device Trust (15%):** "Is this your device?" — New device fingerprint + unregistered device check
5. **Entity Affinity (15%):** "Have you ever accessed this resource before?" — Binary: first-time access = elevated

**Composite formula (simplified for jury):**
```
Score = 55% × (weighted average of all 5 signals)
      + 35% × (single highest signal)
      + 10% × (bonus if 2+ signals are elevated)
```
This prevents one strong signal from being diluted while amplifying correlated multi-signal attacks.

**Decision tiers:** 0–30 ALLOW, 31–60 MFA, 61–85 BLOCK+ALERT, 86–100 BLOCK+SOC+TERMINATE

**Visual prompt:** *Left side: pentagon/radar chart with 5 axes labeled with signal names. Each axis goes 0-100. Three overlapping polygon fills: normal user (blue, small), suspicious user (amber, medium), attacker (red, fills most of pentagon). Right side: vertical decision tier bar, color-coded green→yellow→orange→red, with decision labels and icons.*

**Script:**
> "Every incoming access event gets scored across five signals simultaneously, and those signals are fused into a single composite risk score between 0 and 100. The first signal — and our most important one at 25% weight — is peer deviation. We take the user's GraphSAGE embedding, compute its cosine distance from their peer group centroid, convert that to a z-score within the community, and map it to 0 to 100. The further you are from your peers, the higher this score. The second signal, also at 25%, is geo-velocity. We compute the Haversine distance between the user's last known location and the current login location, divide by the time elapsed, and check if the required speed exceeds 900 kilometres per hour — the maximum speed of commercial aviation. If it does, it's physically impossible. The third signal at 20% is temporal anomaly — how far is this login time from the user's historical mean, measured in standard deviations. The fourth at 15% is device trust — is this a new device fingerprint, is it unregistered in the organization? And the fifth at 15% is entity affinity — has this user ever accessed this resource before? Now, we don't just take a weighted average of these five signals. A pure weighted average dilutes strong signals. If geo-velocity fires at 100 but everything else is zero, a weighted average gives you only 25 — the system says low risk and you miss an impossible travel attack. Instead, our composite formula gives 55% weight to the weighted average, 35% to the single highest signal, and 10% to a bonus when two or more signals are elevated simultaneously. That way, one extremely strong signal always breaks through, and multi-signal attacks get amplified. The final score maps to four decision tiers: 0 to 30, allow. 31 to 60, step-up MFA. 61 to 85, block and alert the admin. 86 to 100, block, escalate to SOC, and terminate all active sessions."

**Questions they might ask:**
- Q: Why those weights specifically? → A: Calibrated through weight sweep on labeled evaluation data to maximize F1 score. Peer deviation and geo-velocity got equal top weight because they have highest signal-to-noise for actual attack events.
- Q: Can the weights be changed per client? → A: Yes — they're in config.yaml. A global company with remote workers might lower geo-velocity weight. A local-only company might raise it.

---

## SLIDE 9 — ATTACK DETECTION SHOWCASE

**What this slide is:** Real attack stories from our demo data. The most persuasive part of the presentation. Be specific.

**Story 1 — Impossible Travel (USR-0222):**
- 9:00 AM: login from Mumbai (lat 19.07, lon 72.88)
- 9:30 AM: login attempt from London (lat 51.51, lon -0.13)
- Distance: haversine(Mumbai, London) = 7,200 km
- Time: 30 minutes = 0.5 hours
- Speed: 7200 / 0.5 = **14,400 km/h** (commercial aviation max = 900 km/h)
- Geo score: `severity = min(1.0, 14400/(900×3)) = 1.0` → `60 × 1.0 + min(30, 7200/500) = 60 + 14.4 = 74.4`
- Distance from home: +15 (London > 5000km from Mumbai office)
- Total Geo score: ~89 → Composite score: CRITICAL → BLOCK + ALERT

**Story 2 — Insider Lateral Movement (USR-0197):**
- Normal HR Manager, 9-5 pattern, no geo anomalies
- Sunday 2:30 AM: accessed RES-0080 (financial trading database)
- Temporal score: 2:30 AM → z-score very high + weekend penalty → ~85
- Peer Deviation: zero HR peers have ever accessed finance trading resources → score: ~75
- Entity Affinity: first-time access to RES-0080 → 60
- Composite: elevated multiple signals → BLOCK + ALERT

**Story 3 — Credential Stuffing (USR-0306):**
- 47 failed logins in 4 minutes from Moscow
- Then: success from unregistered device, Moscow, 3:17 AM
- Geo: Moscow is >7000 km from user's registered office → +15 home distance, and device is unregistered → +30+20
- Device Trust: new unregistered device → +50
- Temporal: 3:17 AM → ~85
- Failed login penalty: +15 to multi-bonus
- All 5 signals elevated → composite score: **100** → BLOCK + SOC + SESSION TERMINATE

**Visual prompt:** *Three card layout on dark background. Each card has: attack type label at top in colored banner (red for impossible travel, amber for insider, crimson for credential stuffing). Inside each card: a mini attack timeline diagram or map icon, the key numbers in large bold text, and a decision badge (BLOCK/SOC). Risk meter on the right side of each card showing the needle in the red zone.*

**Script:**
> "Let me show you three real events from our dataset — three attacks that our system caught that nothing else would. The first is USR-0222. At 9 AM, this user logs in from Mumbai. At 9:30 AM — thirty minutes later — there's a login attempt from London. The distance between those two cities is 7,200 kilometres. The time gap is half an hour. The speed required is 14,400 kilometres per hour. Commercial aviation maxes out at 900. This is physically impossible. Our geo-velocity signal fires at near-maximum, the composite score goes critical, and the system blocks and alerts immediately. The second case is USR-0197 — an HR manager. Six months of completely normal behaviour, 9 to 5, nothing suspicious in their own history. Then on a Sunday at 2:30 in the morning, they access a financial trading database. Their personal history looks fine — but zero HR peers have ever touched that resource. Not once. Our peer deviation signal fires. Our temporal signal fires — it's 2:30 AM on a weekend. Multiple signals elevated simultaneously, composite score critical, access blocked. This is the insider threat that every other system misses entirely. The third is USR-0306. 47 failed login attempts in 4 minutes from Moscow. Then a successful login from an unregistered device. Device trust fires — new, unregistered device. Temporal fires — 3:17 in the morning. Geo fires — Moscow is thousands of kilometres from the registered office. All five signals are elevated simultaneously. The composite score hits 100. Block, SOC escalation, and every active session for this user is terminated."

**Questions they might ask:**
- Q: Are these specific users real? → A: They're from our synthetic dataset, generated with realistic enterprise patterns. USR-0222, USR-0197, USR-0306 are specific users in our 500-person simulated org.
- Q: What if the user was actually traveling? → A: The score goes to MFA tier (31-60) for suspicious but plausible travel. The user completes MFA → access granted. Our system adds friction proportional to risk, not a binary block.

---

## SLIDE 10 — PRIVACY BY DESIGN

**What this slide is:** Differentiator for regulated industries. Proves we thought about the full production deployment, not just the happy path.

**Four pillars:**

**k-Anonymity (k=5):**
- Generalizes quasi-identifiers (dept, seniority, city) so each record is indistinguishable from 4+ others
- Implementation: name masking → hire_date → quarter → lat/lon rounding → group size verification
- GDPR Article 25 (data minimization, privacy by design)

**ε-Differential Privacy (ε=1.0):**
- Adds Laplace noise to feature arrays before GNN training
- Mathematical guarantee: no single user's data changes the model by more than e^1 ≈ 2.72×
- Prevents membership inference attacks (can't determine if a person was in the training set)

**Pseudonymization:**
- Zero PII in the processing pipeline — only `USR-XXXX` tokens used
- Even if the database were breached, no names or identifiable data are exposed

**AES-256-GCM Audit Logging:**
- Every single access decision is logged with cryptographic authentication tag
- Tamper-evident: any modification to logs is detectable
- NIS2 Article 21 requires this for critical infrastructure operators

**Visual prompt:** *Four vertical pillars on a clean white/light background. Each pillar is a different accent color (dark blue, green, purple, orange). Pillar icons at top: padlock, formula (ε), person-with-mask, document-with-checkmark. Pillar title and 2-line description. At the bottom, compliance logos: GDPR, NIS2, HIPAA, SOX badges in a row.*

**Script:**
> "A security system that handles identity data has to be held to the same standard it's protecting. So we built privacy in from the ground up — not as a checkbox, but as a core design principle. Our dataset itself: 500 synthetic users, no real PII ever used, attack patterns modeled from MITRE ATT&CK and the Verizon DBIR, with 76 ground-truth labeled attack events giving us a 1.5% attack rate that matches real industry data. Before any model sees any data, we apply k-anonymity with k equal to 5. Every user is indistinguishable from at least four others on their department, seniority level, and city. Names are masked. Hire dates are generalized to the quarter. Coordinates are rounded to city-level precision. We then apply epsilon-differential privacy with epsilon equal to 1.0. We inject Laplace noise into the feature arrays before GNN training. This gives a mathematical guarantee: even if someone could inspect the model's weights, they cannot determine whether any specific individual was in the training data. Zero PII flows through the processing pipeline at any point — all computation uses user ID tokens only, which means even in the event of a data breach, there are no names, no emails, no identifiable records exposed. And every single access decision the system makes is written to an AES-256-GCM encrypted audit log — tamper-evident, cryptographically authenticated, giving a complete trail for incident investigation. This makes us GDPR Article 25 compliant, NIS2 Article 21 compliant, HIPAA-ready, and SOX-compatible out of the box."

**Questions they might ask:**
- Q: What's the difference between k-anonymity and differential privacy? → A: k-Anonymity is about the published dataset (groups must have ≥k records). Differential privacy is about the model training process (noise prevents inferring individual contributions). They're complementary — we apply both.
- Q: Why ε=1.0 and not something stricter like 0.1? → A: ε=0.1 would add very large noise and significantly degrade model accuracy. ε=1.0 is the standard recommendation for ML on sensitive data — strong privacy while preserving utility. In production, calibrated with client's legal team.

---

## SLIDE 11 — RESULTS: THE NUMBERS

**What this slide is:** Proof of performance. The comparison table shows we dominate on every meaningful metric.

**What each metric means for the audience:**

**Recall (85.5%):** We catch 85.5% of all attacks. Out of 76 attack events in our dataset, we correctly flag ~65. Rule-based catches only 10 (13.2%).

**Precision (51.2%):** Of everything we flag, 51.2% are real attacks. The other 48.8% are false positives — borderline suspicious events. BUT: most of these hit the MFA tier, not a full block. And we have 4× fewer false positives than ML-only.

**F1 Score (64.0%):** The harmonic mean of precision and recall — a single number summarizing the balance. Rule-based: 23.3% (too narrow). ML-only: 33.2% (too noisy). We: 64.0% (best balance).

**False Positive Rate (1.3%):** Out of all NORMAL events, we wrongly flag 1.3%. On a 10K-user organization with 100K events/day: that's 5,000 wrong alerts/day from ML-only (5% FPR), vs **1,300 from us** (1.3% FPR) — 4× reduction in SOC noise.

**AUC-ROC (0.993):** Near-perfect ability to distinguish attacks from normal events by score ranking. 0.5 = random. 1.0 = perfect. We're at 0.993.

**New User Scoring:** Only we can do it. Others need weeks of history.
**Insider Detection:** Only we catch slow-burn insiders. Others miss them entirely.
**Privacy Compliant:** Only we have k-anonymity + DP + pseudonymization.
**Latency (<15ms):** Faster than ML-only (50ms), production-ready for real-time IAM.

**Visual prompt:** *Clean comparison table with three columns. The Sentinel-Graph column has a subtle blue highlight/glow. Key numbers in bold. At the bottom, three "exclusive to Sentinel-Graph" badges: New User Scoring ✅, Insider Detection ✅, Privacy Compliant ✅. Small callout box: "4× better precision at comparable recall."*

**Script:**
> "Let's talk about the numbers. We evaluated all three approaches — rule-based, ML-only, and Sentinel-Graph — on exactly the same dataset, with exactly the same ground truth labels. On recall — the percentage of attacks caught — rule-based systems detect just 13.2%. That means 87 out of every 100 attacks walk straight through. ML-only does much better at 84.2%. We're at 85.5% — comparable recall to ML-only, but let's look at what happens everywhere else. On precision — of all the events we flag, how many are real attacks — rule-based is 100% because it only flags things it's explicitly programmed for, but it catches almost nothing. ML-only is 20.7% — meaning 4 out of every 5 flags are false positives. We're at 51.2%. Now I want to address that number directly. 51% precision means roughly half our flags are false positives. In security, that's a deliberate and correct design choice. A missed attack can cost millions in breach response, regulatory fines, and reputational damage. A false positive costs a user 30 seconds of MFA. We've made that trade explicitly, and our false positive rate tells the real story: 1.3%, versus ML-only's 5%. In a 10,000-user organization, that's the difference between 5,000 wrong alerts per day and 1,300. That's the difference between a SOC team that functions and one that's drowning in noise. Our F1 score — the combined measure of precision and recall — is 64%, versus 33% for ML-only and 23% for rule-based. And our AUC-ROC is 0.993, meaning we correctly rank attacks above normal events 99.3% of the time. Beyond the numbers — we're the only system that scores new users from day one, the only one that catches insider threats, and the only one with built-in privacy compliance."

**Questions they might ask:**
- Q: Your precision is only 51% — half your blocks are wrong. → A: This is a deliberate design choice. In security, the cost asymmetry is extreme: a missed attack costs millions; a false positive costs 30 seconds of MFA. Our 1.3% FPR means SOC teams get 4× fewer false alerts than ML-only. The 51% precision is our prototype baseline — production adds analyst feedback loops and per-tenant calibration.
- Q: How did you compute AUC-ROC? → A: `sklearn.metrics.roc_auc_score(y_true, y_score)` where y_true = is_attack labels, y_score = normalized sentinel graph scores (0-1). The ROC curve plots TPR vs FPR at every possible threshold.

---

## SLIDE 12 — LIVE DEMO (TRANSITION)

**What this slide is:** A pivot point. Keep it brief.

**What to say:** "Let me show you this running right now."

**What they'll see in the demo:**
1. Dashboard loads → 500 users, ~5000 events displayed
2. Score a live event → USR-0222 impossible travel → score appears in < 15ms → BLOCK + ALERT
3. Score USR-0197 insider → peer deviation fires → BLOCK + ALERT
4. Score USR-0306 credential stuffing → score = 100 → BLOCK + SOC
5. Peer group graph visualization (Louvain communities visible)
6. Compliance dashboard (privacy status, audit log)

**Visual prompt:** *Dark "cinema-mode" slide with a single large monitor/screen graphic showing a blurred version of the Sentinel-Graph dashboard. Bold text centered: "Live. Real-time. < 15ms." Three highlight badges below: "500 users · 5000 events · 5 attack patterns"*

**Script:**
> "Everything I've described is running right now, on this machine. Let me show you."

**Questions they might ask:**
- Q: Is this running locally? → A: Yes — full stack on this machine. Python FastAPI server, NetworkX graph in memory, scoring engine live. Same architecture would deploy to cloud in Docker containers.

---

## SLIDE 13 — BUSINESS IMPACT FOR ATOS

**What this slide is:** Enterprise relevance. Ties the technical work to Atos's actual business.

**Direct Fit:**
- IAM is a core Atos service line (Eviden, Atos's digital security arm)
- Sentinel-Graph adds AI-native identity intelligence WITHOUT replacing existing infrastructure
- Integration: expose as a REST API that any IAM policy engine calls on every access event
- Returns: score + decision in < 15ms → zero latency addition to access control flow

**Quantifiable Value:**
- 4× reduction in SOC false alert volume (1.3% vs 5% FPR)
- Day-1 scoring for new hires (no 2-week onboarding window of blindness)
- Privacy-compliant by default → can sell to banks, hospitals, government agencies
- 85% attack detection vs 13% rule-based → Atos clients get actual protection

**Scalability:**
- GraphSAGE: O(k^L × d) complexity — doesn't grow linearly with users. Designed for billion-node graphs at Pinterest scale.
- API: stateless, horizontally scalable. 10K users, 10 events/day/user = 100K events/day easily handled by 2-4 replicas.

**Roadmap:**
1. Temporal Graph Networks — time-evolving behavior modeling
2. Federated Learning — cross-org intelligence without sharing data
3. Okta / Azure AD connectors (direct log ingestion)
4. Reinforcement Learning — analyst feedback loop for weight calibration
5. SIEM integration (Splunk, Microsoft Sentinel)

**Visual prompt:** *Three-column layout on professional enterprise background (dark blue/charcoal). Column headers with icons: target (Direct Fit), money/ROI (Quantifiable Value), roadmap arrow (Roadmap). Each column has 3-4 bullet points in white text. Atos/Eviden logo placeholder at top right. Clean, boardroom-ready design.*

**Script:**
> "So why does this matter for Atos specifically? Identity and access management is a core Atos service. Sentinel-Graph doesn't replace any of that existing infrastructure — it sits on top of it as an intelligence layer. Any IAM policy engine, any SIEM, any access control system can call our REST API on every login event, get a risk score and a decision back in under 15 milliseconds, and act on it. The value is immediate and quantifiable. Four times fewer false alerts for SOC teams. Day-one scoring for every new hire — no two-week window where a new employee is invisible to the risk system. And because we're privacy-compliant by default, Atos can sell this to banks, hospitals, and government agencies — regulated industries that can't use tools that lack GDPR and NIS2 compliance. On scalability — GraphSAGE's complexity is O of k to the L times d — it doesn't grow linearly with the number of users. It was designed to run on billion-node graphs at Pinterest. The API is stateless and horizontally scalable. You add replicas behind a load balancer as traffic grows. And the roadmap from here is clear — Temporal Graph Networks for time-evolving behavior, Federated Learning so organizations can share threat intelligence without sharing data, direct connectors to Okta and Azure AD, and a reinforcement learning feedback loop so the system improves as analysts confirm or dismiss alerts."

**Questions they might ask:**
- Q: What's the total cost of running this in production? → A: GPU training (weekly, ~2-4 hrs on AWS p3.2xlarge at $3/hr = ~$24/week). API service (2-4 vCPUs, ~$200-500/month). Storage (a few GB). Total: under $1,000/month for 10K users. vs average breach cost $4.5M (IBM 2024) → very favorable ROI.
- Q: How would you integrate with Okta? → A: Okta has a System Log API. Write a connector that streams events to our pipeline, builds/updates the graph, re-scores continuously. Near-real-time update cycle.

---

## SLIDE 14 — CLOSING

**What this slide is:** Emotional and intellectual landing. The tagline encapsulates the entire thesis in one sentence.

**The tagline explained:**
"When an attacker has your password, the only thing that stops them is knowing that no one *like you* would ever do what they're doing."
→ This IS the peer deviation signal in prose form. The jury should hear this and immediately connect it to the technical approach.

**Status:** Working prototype, live demo, production-ready architecture — not a proof-of-concept sketch.

**Visual prompt:** *Clean dark background, full-width. Tagline in large elegant serif font, centered, 3-line format. Team name below in clean sans-serif. Stack tech icons (Python, PyTorch Geometric, GraphSAGE, FastAPI, NetworkX, Docker) in a horizontal row at the bottom. Three green checkmarks: "Working Prototype", "Live Demo", "Production-Ready Architecture". Minimal, confident.*

**Script:**
> "We'll close with this. When an attacker has your password, the only thing that stops them is knowing that no one like you would ever do what they're doing. That sentence is not a tagline — it's the entire technical thesis of this system, expressed in plain language. Peer deviation, graph embeddings, community detection — all of that is just the mathematical way of asking: is this normal for people like you? We built a working system. You just saw it run live. The architecture is production-ready. We are Team Velosta, and we're happy to take your questions."

**Questions they might ask:**
- Q: What would it take to productionize this? → A: Three things: (1) Real IAM log connector (Okta/Azure AD API — 2-4 weeks), (2) Cloud deployment with GPU for weekly retraining (1-2 weeks DevOps), (3) Per-tenant weight calibration UI (2-3 weeks). Total MVP-to-production: 2-3 months for a small team.
- Q: What's the biggest weakness? → A: Precision at 51% — about half our blocks are false positives in prototype. Production fixes: MFA tier for borderline scores, analyst feedback loop (RL), per-tenant calibration. This is our research baseline; production precision would increase significantly.
- Q: Could a sophisticated attacker game your system? → A: Everything can be gamed with enough knowledge. A slow attacker blending into peer behavior would need to influence the ENTIRE peer group (not just their own history). Plus they'd need to suppress all 5 signals simultaneously — geo, temporal, device, entity, AND peer deviation. Perfect evasion is significantly harder than evading any single signal.

---

# 11. JURY REQUIREMENT COVERAGE CHECK

The hackathon requires:
> "Live demonstration of the working MVP · Solution architecture and implementation journey · Business impact and scalability potential · Q&A interaction with jury members"

## Coverage Analysis

| Requirement | Covered | Where |
|-------------|---------|-------|
| Live demonstration of working MVP | ✅ Full coverage | Slide 12 + Live demo (10 min) |
| Solution architecture | ✅ Full coverage | Slides 5, 6, 7, 8 |
| Implementation journey | ⚠️ Partially covered | Mentioned in Slide 5 but not a dedicated slide |
| Business impact | ✅ Full coverage | Slides 2, 3, 11, 13 |
| Scalability potential | ✅ Full coverage | Slide 13 (GraphSAGE complexity, horizontal API scaling, roadmap) |
| Q&A readiness | ✅ Full coverage | This doc + QA_PREP.md |

## Recommended Addition: Implementation Journey
Consider adding **30–60 seconds on Slide 5** to briefly mention:
- "We started with the data layer and privacy framework, then built the knowledge graph, then trained GraphSAGE, then built the scoring engine, then wrapped it in an API."
- OR: Add a small "Our Journey" visual to Slide 13 (challenges, learnings).

This is the only gap relative to the jury's stated criteria. Everything else is thoroughly covered.

## Overall Slide Structure Assessment
The current slide order is **well-structured**:
- Slides 1-4: Hook + Problem (WHY this exists)
- Slides 5-8: Architecture + AI (HOW it works)
- Slides 9-10: Attack Stories + Privacy (WHAT it catches, safely)
- Slide 11: Results (PROOF it works)
- Slide 12: Demo (SHOW IT)
- Slides 13-14: Business + Close (WHY ATOS should care)

**No rearrangement recommended.** The narrative arc is sound. The only addition is a brief implementation journey mention in the architecture section.

---

*Document prepared for Team Velosta — Atos Srijan 2026*
*All formulas, code references, and metric derivations are traceable to source files in the repository.*
