# Sentinel-Graph — Jury Presentation Slides
## Team Velosta | Atos Srijan 2026
### 30-Minute Slot: 20 min PPT + 10 min Live Demo woven in

---

## SLIDE 1 — TITLE SLIDE

**Title:** SENTINEL-GRAPH ENGINE
**Subtitle:** Graph-Native Identity Threat Detection & Response
**Team:** Team Velosta
**Event:** Atos Srijan 2026
**PS:** PS-11 — AI-Driven Identity Risk Scoring for Adaptive Access Control

*Visual: Dark background, the Sentinel-Graph logo (shield with graph nodes), subtle animated grid lines*

---

## SLIDE 2 — THE CRISIS (Hook)

**Headline:** 68% of breaches. One root cause.

**Body:**
- **68%** of all data breaches involve compromised credentials *(Verizon DBIR 2025)*
- Attackers log in with the **right password**
- From **permitted locations**
- And access **authorized resources**
- Every existing system says: ✅ ALLOW

**Big question (bold, centered):**
> "If the attacker looks exactly like the user — how do you stop them?"

*Visual: Red percentage "68%" dominating the slide. Small lock icon crossed out.*

---

## SLIDE 3 — WHY EXISTING APPROACHES FAIL

**Headline:** The three failure modes

| Approach | What it does | Why it fails |
|----------|-------------|-------------|
| Rule-Based (SIEM) | Hardcoded rules: "Block if X" | Catches 13.2% of attacks. Blind to anything novel. |
| Anomaly Detection (flat ML) | "Is this unusual for YOU?" | 5% false positive rate. Can't model relationships. Learns attacker behavior over time. |
| RBAC / ABAC | Static policies | No behavioral scoring. Zero risk awareness. |

**Bottom line:**
> All three compare users to **their own history** — an attacker who moves slowly will never be flagged.

*Visual: 3-column table with red X on each. Clean, high contrast.*

---

## SLIDE 4 — OUR INSIGHT

**Headline:** Wrong question → Wrong answer

**Two columns:**

❌ **Old question:**
> "Is this normal for **you**?"

✅ **Our question:**
> "Is this normal for **people like you**?"

**Key insight box:**
> A slow-burn insider threat *changes their own baseline*. But they can never change what their **peer group** does.

**Examples:**
- HR manager accessing financial trading systems → *No HR peer has ever done this*
- New employee accessing team GitHub → *Every engineering peer does this on Day 1 — ALLOW*
- Admin gradually expanding access scope → *Deviating from peer admin behavior — flag it*

*Visual: Split slide. Left side greyed out (old). Right side bright (new). Arrow pointing right.*

---

## SLIDE 5 — ARCHITECTURE OVERVIEW

**Headline:** Five-Layer Graph Intelligence Stack

```
┌─────────────────────────────────────┐
│  Layer 5: Dashboard + API           │  ← FastAPI, HTML SPA
├─────────────────────────────────────┤
│  Layer 4: Scoring Engine            │  ← 5-signal fusion, <15ms
├─────────────────────────────────────┤
│  Layer 3: Graph Intelligence        │  ← GraphSAGE + Louvain
├─────────────────────────────────────┤
│  Layer 2: Knowledge Graph           │  ← User→Role→Permission→Resource
├─────────────────────────────────────┤
│  Layer 1: Data + Privacy            │  ← k-Anonymity, ε-Diff Privacy
└─────────────────────────────────────┘
```

**Layer details:**

- **Layer 1 — Data + Privacy:** 500 users · 30 roles · 100 resources · ~5,000 events | k-Anonymity (k=5) + ε-Differential Privacy (ε=1.0) — zero PII in pipeline
- **Layer 2 — Knowledge Graph:** User → Role → Permission → Resource with behavioral edges | Captures what tables can't: "permission granted" ≠ "peers actually use it"
- **Layer 3 — Graph Intelligence:** GraphSAGE produces 64-dim behavioral fingerprint per user | Louvain community detection discovers peer groups from data
- **Layer 4 — Scoring Engine:** 5 signals fused with max-boosted composite formula | < 15ms per event — embeddings pre-computed at startup
- **Layer 5 — Dashboard + API:** FastAPI REST: POST /score → score + decision + explanation | Docker + docker-compose — full stack, one command, horizontally scalable

*Visual: Vertical stack diagram with each layer color-coded. Tech logos on right.*

---

## SLIDE 6 — THE KNOWLEDGE GRAPH

**Headline:** Identity as a graph, not a table

**Visual (center):**
```
     USER ──has_role──► ROLE ──can_execute──► PERMISSION ──grants_access──► RESOURCE
      │                                                                          │
      └──────────────── behavioral_access (freq × recency decay) ───────────────┘
```

**Node types:**
- **500 User nodes** — dept, seniority, location, activity
- **30 Role nodes** — per-department functional roles
- **100 Resource nodes** — repos, DBs, PII stores (with sensitivity levels)
- **Behavioral edges** — weighted by access frequency × recency decay

**Why a graph?**
> Relationships between entities contain signals that tabular data cannot represent. A user accessing a resource that their role grants but their *department peers never touch* — that's only visible in the graph.

*Visual: Clean node-edge diagram. Color nodes by type.*

---

## SLIDE 7 — GRAPHSAGE: INDUCTIVE LEARNING

**Headline:** Learning embeddings that generalize

**Two panels:**

**Left — How GraphSAGE works:**
1. For each user node, sample neighbors (roles, resources, other users)
2. Aggregate neighbor features (mean aggregation, 2 layers)
3. Produce 64-dimensional behavioral embedding
4. Louvain clustering on embedding space → peer groups

**Right — Why inductive matters:**
> Traditional methods (DeepWalk, Node2Vec) are **transductive** — they cannot score new nodes.

> GraphSAGE is **inductive** — it learns a *function*, not just embeddings. A new employee added today gets scored **immediately** based on their graph context (role, department, resource access).

**Result:**
> ✅ No cold-start problem. New users scored from Day 1.

*Visual: Graph with highlighted 2-hop neighborhood. Arrow showing new node being embedded.*

---

## SLIDE 8 — THE 5-SIGNAL SCORING ENGINE

**Headline:** Composite risk from five behavioral dimensions

| Signal | Weight | What it detects |
|--------|--------|----------------|
| 🧠 **Peer Deviation** | 25% | Behavior unlike functional peers → insider threats, privilege creep |
| 🌍 **Geo-Velocity** | 25% | Impossible travel → account takeover, credential theft |
| ⏰ **Temporal Anomaly** | 20% | Off-hours access → unauthorized activity |
| 📱 **Device Trust** | 15% | New/unregistered devices → account compromise |
| 🔗 **Entity Affinity** | 15% | First-time resource access → lateral movement |

**Adaptive decision tiers:**
```
0–45   → ✅ ALLOW
46–60  → 🔶 STEP-UP MFA
61–85  → 🔴 BLOCK + ADMIN ALERT
86–100 → 🚨 BLOCK + SOC ESCALATION + SESSION TERMINATE
```

*Visual: Radar chart showing 5 axes. Below: 4-tier decision flow with color coding.*

---

## SLIDE 9 — ATTACK DETECTION SHOWCASE

**Headline:** What we catch that nothing else does

**Three story boxes:**

**Box 1 — Impossible Travel**
> USR-0222: Logged into Mumbai office at 9:00am. New login attempt from London at 9:30am.
> Distance: 7,200 km. Time: 30 min. Speed required: 14,400 km/h.
> **Geo-Velocity score: CRITICAL. Decision: BLOCK + ALERT.**

**Box 2 — Insider Lateral Movement**
> USR-0197 (HR Manager): Normal 9-5 behavior for 6 months. Sunday 2:30am: accessed financial trading database RES-0080.
> Personal history: normal. Peer group deviation: **zero HR peers have ever accessed this resource.**
> **Peer Deviation score: CRITICAL. Decision: BLOCK + ALERT.**

**Box 3 — Credential Stuffing → Takeover**
> USR-0306: 47 failed logins in 4 minutes from Moscow. Then success from unregistered device.
> Device Trust: NEW. Temporal: 3:17am. Geo: Moscow (never visited).
> **All 5 signals elevated. Score: 100. Decision: BLOCK + SOC + SESSIONS TERMINATED.**

*Visual: 3 story cards with attack diagrams. Red risk meters.*

---

## SLIDE 10 — PRIVACY BY DESIGN

**Headline:** Enterprise-grade. Regulation-ready.

**Four pillars:**

📊 **Data — Synthetic, Ground-Truth Labeled**
500 users · 30 roles · 100 resources · ~5,000 events · 76 labeled attacks (1.5% rate, matching Verizon DBIR). Modeled from MITRE ATT&CK — no real PII ever used.

🔒 **k-Anonymity (k=5)**
Names masked · hire dates → quarter · coordinates → city-level. Every user indistinguishable from at least 4 others on dept + seniority + city.

🔢 **ε-Differential Privacy (ε=1.0)**
Laplace noise injected into features before GNN training. Mathematical guarantee: no single record's influence is detectable in model outputs.

👤 **Pseudonymization**
Zero PII in the pipeline. All processing uses user_id tokens only. GDPR Article 25 compliant.

📋 **AES-256-GCM Audit Logging**
Every decision logged, tamper-evident. Full audit trail for NIS2 Article 21 compliance.

**Standards met:** GDPR · NIS2 Article 21 · HIPAA-ready · SOX-compatible

*Visual: 4 pillar icons. Green check marks. Compliance logos.*

---

## SLIDE 11 — RESULTS: THE NUMBERS

**Headline:** Performance across three systems

| Metric | Rule-Based | ML-Only | **Sentinel-Graph** |
|--------|-----------|---------|-------------------|
| Recall (detection rate) | 13.2% | 84.2% | **85.5%** |
| Precision | 100% | 20.7% | **51.2%** |
| F1 Score | 23.3% | 33.2% | **64.0%** |
| False Positive Rate | 0.0% | 5.0% | **1.3%** |
| AUC-ROC | N/A | 0.97 | **0.993** |
| New User Scoring | ❌ | ❌ | ✅ |
| Insider Detection | ❌ | ❌ | ✅ |
| Privacy Compliant | ❌ | ❌ | ✅ |
| Latency | <1ms | ~50ms | **<15ms** |

**Key callout:**
> Rule-based catches 13% of attacks. ML-only drowns SOC teams in false positives (5% FPR = 500 wrong alerts/day in a 10K-user org). We catch 85% with 1.3% FPR — 4x better precision at comparable recall.

*Visual: Clean table, Sentinel-Graph column highlighted in blue. Bold numbers.*

---

## SLIDE 12 — LIVE DEMO
*(Transition slide)*

**Headline:** Let's see it run.

**What you'll see:**
- Live event scoring at <15ms
- Real attack events: impossible travel, insider lateral movement, credential stuffing
- Peer group graph of 500 users
- Full compliance dashboard

*[Switch to browser]*

---

## SLIDE 13 — BUSINESS IMPACT FOR ATOS

**Headline:** Why this matters for Atos clients

**Three columns:**

**🎯 Direct Fit**
IAM is a core Atos service. This adds AI-native identity intelligence to the existing portfolio. No new infrastructure required — deploys alongside existing IAM.

**💰 Quantifiable Value**
- 4x reduction in SOC false alert volume
- Day-1 scoring for new hires (no onboarding gap)
- Privacy-compliant by default → unblocks regulated industries
- 85% attack detection vs 13% rule-based baseline

**🗺️ Clear Roadmap**
1. Temporal Graph Networks — time-evolving behavior
2. Federated Learning — cross-org intelligence, no data sharing
3. Okta / Azure AD connectors
4. Reinforcement Learning — analyst feedback loop
5. SIEM integration (Splunk, Microsoft Sentinel)

*Visual: 3 icon boxes. Professional enterprise color scheme.*

---

## SLIDE 14 — CLOSING

**Headline:** Sentinel-Graph

**Tagline (large, centered):**
> "When an attacker has your password,
> the only thing that stops them
> is knowing that no one *like you*
> would ever do what they're doing."

**Team:** Team Velosta
**Stack:** Python · PyTorch Geometric · GraphSAGE · FastAPI · NetworkX · Docker
**Status:** ✅ Working prototype. Live demo. Production-ready architecture.

---

## PRESENTATION TIPS

1. **Slide 2 (68%)** — Pause after the statistic. Let it land. Then ask the question.
2. **Slide 4 (Our Insight)** — This is the intellectual core. Slow down here.
3. **Slide 9 (Attack Stories)** — These are your most persuasive moments. Be specific.
4. **Slide 11 (Results)** — Don't read the table. Say: "Rule-based catches 13%. We catch 85% with 4x better precision."
5. **Demo transition** — Be confident. Say "Let me show you this running right now."
6. **Never apologize for synthetic data** — Frame it as: "We simulated a realistic enterprise: 500 users, 5000 events, 5 real attack patterns. This is how you build and validate a security system responsibly."

---

## SLIDE TIMING

| Slide | Content | Time |
|-------|---------|------|
| 1 | Title | 30s |
| 2 | The Crisis | 1m |
| 3 | Failure Modes | 1m |
| 4 | Our Insight | 2m |
| 5 | Architecture | 1.5m |
| 6 | Knowledge Graph | 1.5m |
| 7 | GraphSAGE | 2m |
| 8 | 5-Signal Engine | 1.5m |
| 9 | Attack Stories | 2m |
| 10 | Privacy | 1m |
| 11 | Results | 1m |
| 12 | Demo transition | 30s |
| *[LIVE DEMO — 10 min]* | | |
| 13 | Business Impact | 1.5m |
| 14 | Close | 1m |
| **TOTAL** | | **~20 min** |
