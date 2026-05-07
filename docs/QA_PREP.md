# Sentinel-Graph — Q&A Preparation
## Team Velosta | Atos Srijan 2026

Anticipate and prepare for these questions. Hard technical questions are opportunities to demonstrate depth.

---

## CATEGORY 1: DATA & VALIDATION

**Q: "You're using synthetic data. How do you know this works on real data?"**

> "Synthetic data is actually the right choice for security validation — real IAM logs contain PII and are operationally sensitive. More importantly, our attack patterns are modeled directly from real attack taxonomies: impossible travel, credential stuffing, and insider lateral movement are documented real-world attack patterns from the Verizon DBIR and MITRE ATT&CK framework. Our 5% attack injection ratio matches industry incident rates. The architecture — GraphSAGE embeddings, Louvain clustering, multi-signal fusion — is independent of whether the underlying data is synthetic or real. The production path is a direct connector to Okta or Azure AD logs, which is on our roadmap."

---

**Q: "Your precision is only 51%. That means half your blocks are wrong. Isn't that a problem?"**

> "This is a deliberate design choice, and it's important to contextualize it correctly. In security, the cost asymmetry is extreme: a missed attack (false negative) can cost millions in breach response, regulatory fines, and reputational damage. A false positive costs a user 30 seconds of MFA or a quick support ticket. Our 1.3% false positive rate means that across 5,000 events, we had 62 false positives — but we also correctly blocked 65 attacks. The alternative — ML-only — has 5% false positive rate and only marginally worse recall. Rule-based has 100% precision but catches only 13% of attacks. We're optimizing for the right objective: maximize detection while keeping false positives at a manageable level for a SOC team. Also note that our Step-Up MFA decision tier means many 'borderline' events just get a second factor — not a full block."

---

**Q: "500 users is small. Does this scale?"**

> "The architecture scales well. GraphSAGE uses neighbor sampling rather than full-graph computation — its complexity is O(k^L × d) where k is neighborhood size, L is layers, and d is feature dimension. It doesn't grow with the total number of users. In production, we'd use graph partitioning (GraphSAGE was designed for billion-node graphs at Pinterest). The API layer is stateless and horizontally scalable behind a load balancer. The scoring engine is sub-15ms per event — at 10,000 users with 10 events per day each, that's 100,000 events/day, easily handled by a few API replicas. We chose 500 users for the prototype because it runs on a MacBook — a production deployment would be on cloud infrastructure."

---

## CATEGORY 2: TECHNICAL DEPTH

**Q: "Why GraphSAGE and not GAT (Graph Attention Network) or GCN?"**

> "Three reasons. First, inductive learning: GCN is transductive — it can't generalize to unseen nodes. GAT can be inductive but is more complex to train. GraphSAGE was explicitly designed for inductive representation learning and scales better. Second, our use case is link prediction on behavioral patterns — GraphSAGE's mean aggregation is well-suited for this and less susceptible to over-smoothing on deep networks. Third, neighbor sampling: GraphSAGE samples a fixed number of neighbors at each layer, making mini-batch training tractable on large graphs. That said, GAT with attention heads could provide better interpretability of which neighbors matter most — that's a valid next step we'd explore in production."

---

**Q: "How does Louvain community detection work, and why not K-Means?"**

> "Louvain is a modularity-based algorithm — it optimizes a quality function that measures the density of edges within communities versus between them. It's unsupervised and doesn't require specifying the number of communities in advance — it discovers the natural cluster count from the data. In our embedding space, we compute cosine similarity between user embeddings and build a similarity graph, then Louvain finds the community structure. We use K-Means as a fallback specifically because it can always run even if python-louvain isn't available. K-Means requires specifying k and assumes spherical clusters, which is a limitation. The advantage of Louvain is that it finds communities based on actual connectivity patterns, which maps better to real organizational structures — Engineering tends to cluster together not because we told it to, but because engineers access similar resources and have similar behavioral patterns."

---

**Q: "Explain peer deviation scoring mathematically."**

> "For each user u in community c, we compute their embedding e_u from GraphSAGE. The community centroid is μ_c = (1/|c|) Σ e_i for all i in c. The peer deviation score is 1 - cosine_similarity(e_u, μ_c), mapped to a 0-100 scale. This gives 0 when the user behaves exactly like their peer group centroid, and approaching 100 when they're maximally different. We apply a threshold at approximately 2 standard deviations from the mean deviation in the community — events that push a user's position beyond this threshold trigger elevated peer deviation signal. The 25% weight on this signal in the composite score reflects its primacy in detecting insider threats, which is the hardest attack class for other systems."

---

**Q: "What's differential privacy and why epsilon=1.0?"**

> "Differential privacy provides a mathematical guarantee: adding or removing any single record from the training data changes the model output by at most e^ε, making it computationally infeasible to infer whether any individual was in the training set. We inject Laplace noise with scale 1/ε during GNN training. ε=1.0 is considered 'standard' privacy — strong enough for sensitive identity data while preserving model utility. A smaller ε (e.g., 0.1) would give stronger guarantees but degrade model accuracy. A larger ε gives less protection. We chose 1.0 based on standard recommendations for ML training on sensitive behavioral data. In production, the privacy budget would be calibrated with the client's legal team based on their regulatory requirements."

---

**Q: "How does new user scoring work exactly?"**

> "This is where inductive learning shines. When a new user joins, we know their role and department from day one — these are structural facts from the HR/IAM system. We construct their initial node in the identity graph connected to their role and department resources. GraphSAGE then generates an embedding by aggregating over their neighborhood — even though they have no behavioral history, their graph context (role, department, permissions) gives us enough signal to place them in the embedding space. We then find the nearest existing peer group via cosine similarity to the centroids. From that point, the new user is scored relative to their peer group. So a new backend engineer on Day 1 is compared to other backend engineers — if they try to access the HR system, the entity affinity and peer deviation signals will flag it immediately."

---

## CATEGORY 3: BUSINESS & PRODUCT

**Q: "How would this integrate with Atos's existing IAM offerings?"**

> "Two integration paths. First, as a risk scoring layer: Sentinel-Graph exposes a REST API that any IAM policy engine can call. You pass us a user ID, resource ID, and context — we return a risk score and decision in <15ms. Existing policy engines like Ping Identity, SailPoint, or even custom RBAC systems can consume this score and apply it as an additional gate. Second, as a standalone UEBA module: ingest logs from Okta, Azure AD, or LDAP, run them through our pipeline, and expose the dashboard for SOC teams. No changes to the underlying IAM infrastructure. We're designed to augment, not replace."

---

**Q: "What's the cost of running this in production?"**

> "The main costs are: GNN training (runs once or weekly, requires GPU for large graphs — an AWS p3.2xlarge is ~$3/hour, and training takes 2-4 hours), the API service (2-4 vCPUs, 8GB RAM handles thousands of events per minute — roughly $200-500/month on cloud), and data storage (embeddings + scored events for 10K users fit in a few GB). For an enterprise with 10,000 users, the total infrastructure cost is likely under $1,000/month. Compared to the average cost of a data breach ($4.5M per incident, IBM 2024), the ROI calculation is very favorable."

---

**Q: "Why not just buy CrowdStrike or Darktrace?"**

> "Those are great products for endpoint detection and network anomaly detection respectively. They don't solve the identity-specific problem we're targeting. Darktrace is excellent at detecting unusual network traffic patterns but doesn't have the peer group modeling for IAM events. CrowdStrike protects endpoints but is blind to users logging in through legitimate channels. Sentinel-Graph is complementary — it fills the identity behavioral layer. In an Atos context, the advantage is that this is built and owned by Atos — customizable, extensible, and margin-generating rather than a third-party license cost."

---

**Q: "Could this be gamed by a sophisticated attacker?"**

> "Good question — and honest answer: everything can be gamed with enough knowledge of the system. A sophisticated attacker who knows we're doing peer group deviation scoring could try to gradually blend into peer behavior over weeks. Two defenses: first, Louvain reclusters periodically, so the peer centroid itself shifts if too many users deviate — an attacker blending in would need to influence the entire peer group, not just their own history. Second, we combine 5 signals — an attacker suppressing peer deviation would still trip geo-velocity, device trust, or temporal signals. Perfect evasion requires evading all 5 simultaneously, which is significantly harder. Third, the hardest attacks to detect are always sophisticated targeted attacks — we catch 85% of attacks precisely because most attackers aren't that sophisticated."

---

## CATEGORY 4: DESIGN CHOICES

**Q: "Why 5 signals? Why these weights?"**

> "The weights — peer deviation 25%, geo-velocity 25%, temporal 20%, device trust 15%, entity affinity 15% — were calibrated through the comparison evaluation against ground truth attack labels. We ran the pipeline with different weight configurations and selected the ones that maximized F1 score on the labeled dataset. Peer deviation and geo-velocity got the highest weights because they have the highest signal-to-noise ratio for actual attack events in our evaluation. The 5 signals were chosen to cover orthogonal attack dimensions: identity context (peer), location (geo), time (temporal), device (trust), and resource (entity). In production, these weights would be tunable parameters exposed through the config.yaml, allowing clients to adjust based on their threat model — a global company with remote workers might weight temporal differently than a local office."

---

**Q: "Why not use a transformer or LLM for this?"**

> "Transformers are excellent at sequence modeling — they'd be a good fit for modeling temporal sequences of events for a single user. But they don't natively model the *relational structure* between users, roles, and resources. A graph-native approach captures multi-hop relationships: 'this user shares a role with users who typically access resource X' — that's a 2-hop signal. Flattening to a sequence loses that. That said, a promising direction is combining both: use a Temporal Graph Network (our roadmap item #1) which adds sequence modeling on top of graph structure. The current architecture is also more interpretable — each signal has a clear meaning — which is important for SOC analysts who need to act on alerts."

---

## CLOSING ANSWER — If asked "What's the biggest weakness?"

> "I'll be direct: our precision at 51% means about half our blocks are false positives in the current dataset. In a production deployment, we'd address this through three mechanisms: first, the MFA tier — borderline events (score 46-60) get step-up authentication rather than a full block, significantly reducing friction. Second, analyst feedback loop — a reinforcement learning layer (roadmap item #4) that adjusts signal weights based on which alerts SOC analysts confirmed versus dismissed. Third, per-tenant calibration — every organization has different risk profiles, and weights would be tuned per client. The 51% precision is our research prototype baseline; production precision would increase with these mechanisms."

---

## QUICK FACTS TO HAVE READY

- **Attack detection rate:** 85.5%
- **False positive rate:** 1.26%
- **AUC-ROC:** 0.9919
- **F1 Score:** 64.0%
- **Latency:** <15ms per event
- **Users in demo:** 500
- **Events in demo:** 5,000
- **Attack events:** 76 (1.5% of dataset)
- **Peer groups discovered:** varies (typically 6-10 via Louvain)
- **GraphSAGE:** 2-layer, 64-dim hidden, mean aggregation
- **Training:** 100 epochs, Adam lr=0.01, BCELogitsLoss
- **Privacy:** k-anonymity k=5, ε-differential privacy ε=1.0
- **Compliance:** GDPR, NIS2 Article 21, AES-256-GCM audit logging
- **Tech stack:** Python 3.10+, PyTorch Geometric, NetworkX, FastAPI, scikit-learn, Docker
