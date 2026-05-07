# Sentinel-Graph — 30-Minute Jury Demo Script
## Team Velosta | Atos Srijan 2026

---

## PRE-DEMO CHECKLIST (Do this 10 minutes before)

```bash
cd sentinel-graph
./start.sh          # if not already running
# Confirm: http://localhost:8000 loads
# Confirm: http://localhost:8000/static/dashboard.html loads
# Confirm: http://localhost:8000/docs loads
# Open browser tabs: Landing | Dashboard | API Docs
# Zoom browser to 90% for best layout
```

**Have open in browser (3 tabs):**
1. `http://localhost:8000` — Landing Page
2. `http://localhost:8000/static/dashboard.html` — Dashboard
3. `http://localhost:8000/docs` — API Docs

**Key demo users (memorize these):**
| Demo User | Attack Type | Risk Score | Decision |
|-----------|-------------|------------|----------|
| `USR-0222` | Impossible Travel (Mumbai → ?) | 78.7 | Block + Admin Alert |
| `USR-0197` | Insider Lateral Movement | 67.4 | Block + Admin Alert |
| `USR-0353` | Privilege Escalation | 61.6 | Block + Admin Alert |
| `USR-0306` | Credential Stuffing | 100.0 | Block + SOC Escalation |

---

## SEGMENT 1 — THE PROBLEM (2 minutes)
### Slide 1-3 in PPT | Then switch to browser

**Say:**
> "Before we touch the demo — one statistic. 68% of all data breaches involve compromised credentials. Not zero-day exploits. Not sophisticated malware. Someone's username and password."

> "Here's the problem: when an attacker uses stolen credentials, they log in with the right password, from an allowed location, and access permitted resources. Every rule-based system says ALLOW. Traditional UEBA says ALLOW because it only compares you to *your own history* — and an attacker is mimicking that history perfectly."

> "We built Sentinel-Graph to answer a different question. Not 'Is this normal for you?' — but 'Is this normal for *people like you*?'"

---

## SEGMENT 2 — LANDING PAGE (2 minutes)
### Switch to Tab 1 — http://localhost:8000

**Actions:**
1. Let the hero video play for 5 seconds
2. Point to the nav: "Solution / Capabilities / Performance / Compliance — we'll touch all of these"
3. Scroll slowly through the features grid — point to "Peer Group Deviation" card
4. Scroll to the Performance section — point to "0.993 AUC-ROC, 1.3% False Positive Rate, <15ms latency"
5. Scroll to the Comparison table if visible — "We're 4x better precision than ML-only at the same recall"

**Say (while scrolling):**
> "The core innovation is Peer Group Deviation Scoring. We use GraphSAGE — a graph neural network — to embed every user into a high-dimensional space based on their role, department, resources they access, and behavior patterns. Then Louvain community detection automatically discovers functional peer groups — no manual configuration."

> "For every new event, we ask: how far is this user's behavior from their peer group centroid? An HR manager accessing payroll databases — totally fine. An HR manager browsing the financial trading system at 2am on a Sunday? Every other HR manager's behavior says that's wrong — Sentinel-Graph catches it."

---

## SEGMENT 3 — LIVE DASHBOARD: FEED + KPIs (4 minutes)
### Switch to Tab 2 — Dashboard, Live Feed tab

**Actions:**
1. Point to the 4 KPI cards at top: "500 users monitored, X peer groups discovered, 5000 events scored, average risk score"
2. Point to the Live Event Stream: "This is scoring at under 15 milliseconds per decision — real-time"
3. Watch for a BLOCK or BLOCK_SOC row — click on it or point to it
4. Point to the colored decision badges: green ALLOW, yellow MFA, orange BLOCK, red BLOCK SOC
5. Point to donut chart: "Decision distribution — the vast majority are ALLOW, which means our false positive rate is 1.3%"
6. Point to the FPR gauge: "1.26% false positive rate — compare that to industry average of 5-20%"
7. Point to the signal bars: "5 signals feeding the composite score — peer deviation, geo-velocity, temporal, device trust, entity affinity"

**Say:**
> "Every row here is a real access event from our 500-user simulated enterprise. You can see the decision — Allow, Step-Up MFA, Block, or Block + SOC Escalation. The engine is making these decisions in under 15 milliseconds."

> "The false positive rate of 1.3% is critical. In a 10,000-user enterprise, the difference between 1.3% and 5% false positives is the difference between 130 alerts per day that your SOC team can actually investigate versus 500 alerts per day that cause alert fatigue — and real attacks slip through."

---

## SEGMENT 4 — USER RISK ANALYSIS (4 minutes)
### Click "User Risk" in nav

**Actions:**
1. In the search box, type: `USR-0306`
2. Click Search
3. Show the risk timeline chart — "See the spike? That's the credential stuffing attack. Risk went to 100."
4. Show the event history table — point to the blocked events
5. Now type: `USR-0197`
6. Click Search
7. Show the timeline — "This is an insider lateral movement. HR user accessing finance systems on weekends."
8. Scroll down to "Top Users by Risk" grid — "These are the highest-risk users in the system right now — click any to deep-dive"
9. Click one of the red-scored user cards

**Say (for USR-0306):**
> "USR-0306 — credential stuffing attack. The system detected multiple failed logins from Moscow, followed by a successful login from a device that had never been registered. Risk score hit 100 — Block + SOC Escalation — sessions terminated immediately."

**Say (for USR-0197):**
> "USR-0197 — this is the subtle one. This is an HR manager. They have perfectly valid credentials and normal daytime behavior. But on a Sunday night they started accessing financial databases they've never touched. Their peer group — other HR managers — has zero precedent for this. Peer deviation score went critical. Blocked and alerted."

> "This is exactly the scenario that rule-based systems and flat ML completely miss. The user has permission. Their history looks normal. But compared to their *peers* — it's an outlier."

---

## SEGMENT 5 — PEER MAP (4 minutes)
### Click "Peer Map" in nav

**Actions:**
1. Wait for the force-directed graph to render (5-7 seconds)
2. Point to the colored clusters: "Each color is a peer group — automatically discovered by Louvain community detection on GraphSAGE embeddings"
3. Click on a node — show the radar chart popup on the right
4. Point to the radar: "5 signals — peer deviation, geo velocity, temporal, device trust, entity affinity"
5. Click on a node with high risk (larger/darker circle) — show their anomaly panel
6. Point to the Peer Group Details table below — "Engineering cluster: 81 members, avg risk 15.5. Finance cluster tends to be higher."

**Say:**
> "This is the identity graph. 500 users, each a node, colored by their peer community. These clusters weren't defined by us — GraphSAGE learned the embedding space, and Louvain found natural communities based on behavioral similarity."

> "The critical innovation: when a new employee joins, they get assigned to the nearest peer group on Day 1 — before they have any history. That's inductive learning. Traditional UEBA systems are blind to new users for weeks or months."

> "Click any node — you get the full risk radar. Five signals. You can immediately see *which* signal is driving the risk score. That's explainability — not a black box."

---

## SEGMENT 6 — GEO ANOMALY (3 minutes)
### Click "Geo Anomaly" in nav

**Actions:**
1. Show the KPI cards: unique cities, high-risk cities, blocked events
2. Point to the city risk table — sorted by average risk
3. Show Moscow near the top: "Moscow has high average risk — that's where our credential stuffing attacks originated"
4. Show the geographic spread: Mumbai, Bangalore, New York, London, São Paulo — "real global enterprise footprint"

**Say:**
> "Geo-velocity is one of our 5 signals. If a user logs in from Mumbai and then London 30 minutes later — that's impossible. 6,700 km in 30 minutes requires 13,400 km/h. We flag that immediately."

> "But we don't just block all foreign logins — that would be useless for a global enterprise. We combine geo-velocity with the other 4 signals. A user logging in from their usual London office? Fine. Same user, new device, 3am, from a new city? That's when the composite score spikes."

---

## SEGMENT 7 — COMPLIANCE & METRICS (3 minutes)
### Click "Compliance" in nav

**Actions:**
1. Show the 4 compliance cards: NIS2 PASS, GDPR ACTIVE, K-Anonymity, AES-256 Audit
2. Point to the metrics panel: Precision 51.2%, Recall 85.5%, F1 64%
3. Point to false positive rate display

**Say:**
> "Privacy by design. No PII is ever stored or transmitted — only pseudonymized user IDs. We implement k-Anonymity with k=5, meaning no individual can be re-identified from quasi-identifiers. And differential privacy with epsilon=1.0 is applied during GNN training — mathematical privacy guarantees."

> "This is deployable in GDPR, HIPAA, SOX regulated environments without modification. For Atos clients in financial services, healthcare, government — that's the difference between a product they can buy and one they can't."

### Click "Metrics" in sidebar

**Actions:**
1. Show the confusion matrix: TP, FP, FN, TN numbers
2. Show AUC-ROC: "0.99 — nearly perfect discrimination"
3. Show metric bars

**Say:**
> "85.5% recall means we catch 85.5% of all attacks. 1.3% false positive rate means we almost never wrongly block legitimate access. AUC-ROC of 0.993 — that's the overall discrimination ability of the model. For context, a perfect model is 1.0. Random guessing is 0.5. We're at 0.993."

---

## SEGMENT 8 — API LIVE DEMO (3 minutes)
### Switch to Tab 3 — http://localhost:8000/docs

**Actions:**
1. Show the Swagger UI — "This is live API documentation — every endpoint is callable right here"
2. Click on POST `/score-event` → "Try it out"
3. Paste this sample payload:
```json
{
  "user_id": "USR-0197",
  "resource_id": "RES-0080",
  "timestamp": "2026-04-09T02:30:00",
  "ip_city": "Moscow",
  "device_fingerprint": "NEW_DEVICE_XYZ",
  "device_registered": false,
  "login_success": true
}
```
4. Click Execute — show the response
5. Point to: risk_score, decision, signals breakdown, explanation, peer_group

**Say:**
> "This is the actual engine. Real-time. We're scoring an event for USR-0197 — our HR insider — accessing a new resource at 2:30am from Moscow on a device they've never used before. Watch the response..."

> "Risk score 90+. Decision: Block + SOC Escalation. And here's what makes this enterprise-grade: the explanation field. 'Peer deviation critical — behavior inconsistent with HR peer group. Geo-velocity elevated — new city. Device unregistered.' A SOC analyst gets a human-readable explanation, not just a score."

6. Click GET `/metrics` — show live numbers
7. Click GET `/peer-groups` — show community structure

---

## SEGMENT 9 — THE COMPARISON (2 minutes)
### Back to PPT slide

**Say:**
> "Let's be direct about where we stand against alternatives."

| | Rule-Based | ML-Only | Sentinel-Graph |
|--|--|--|--|
| Recall | 13.2% | 84.2% | **85.5%** |
| Precision | 100% | 20.7% | **51.2%** |
| F1 | 23.3% | 33.2% | **64.0%** |
| False Positive Rate | 0% | 5.0% | **1.3%** |
| AUC-ROC | N/A | 0.97 | **0.993** |
| New User Scoring | ❌ | ❌ | ✅ |
| Insider Detection | ❌ | ❌ | ✅ |
| Privacy Compliant | ❌ | ❌ | ✅ |

> "Rule-based systems catch only 13% of attacks — the easy, obvious ones. ML-only has 5% false positive rate — in a 10,000 user enterprise that's 500 wrong blocks per day. We achieve 85% detection with 1.3% false positives. That's the best of both worlds."

---

## SEGMENT 10 — BUSINESS IMPACT & CLOSE (3 minutes)
### PPT slide — Business Impact

**Say:**
> "Why does this matter for Atos specifically? IAM is a core Atos service line. Every enterprise client Atos serves has the same problem — compromised credentials, insider threats, alert fatigue. Sentinel-Graph gives Atos a differentiator: graph-native AI identity protection, not just another rule-based SIEM."

> "The roadmap: Temporal Graph Networks for time-evolving behavior. Federated learning for cross-organization intelligence without sharing data. Native connectors for Okta, Azure AD, and major SIEM platforms."

> "We're not proposing a research project. This is a working engine — 3,000+ lines of production Python, containerized with Docker, fully documented API, live dashboard. The foundation is built."

**Closing line:**
> "Sentinel-Graph — because when an attacker has your password, the only thing that can stop them is knowing that *no one like you* would ever do what they're doing."

---

## Q&A — TRANSITION

> "We have time for questions. My team will take technical deep-dives, architecture questions, or business case discussions — whatever the jury wants to explore."

---

## TIMING GUIDE

| Segment | Time |
|---------|------|
| Problem framing | 2 min |
| Landing page | 2 min |
| Live Feed + KPIs | 4 min |
| User Risk Analysis | 4 min |
| Peer Map | 4 min |
| Geo Anomaly | 3 min |
| Compliance + Metrics | 3 min |
| API live demo | 3 min |
| Comparison table | 2 min |
| Business impact + close | 3 min |
| **TOTAL** | **30 min** |

---

## BACKUP PHRASES (if something breaks)

- **If API is down:** "Let me show you the architecture while this reconnects — [switch to PPT]"
- **If peer map is slow:** "The force simulation is computing 500 node positions — this is O(n²) physics, which is also why production would use a pre-computed layout. While it loads — [explain Louvain]"
- **If user search returns no data:** Use `USR-0222`, `USR-0197`, `USR-0353`, or `USR-0306`
- **If a jury question stumps you:** "That's a great design question — our current implementation does X, and the production path would be Y. Let me explain the tradeoff."
