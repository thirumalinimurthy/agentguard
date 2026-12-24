# AgentGuard v1.0 — Complete Research Prototype

## What is included
1. Vulnerable baseline mode for reproducing the Day 1 prompt-injection failure.
2. Guarded mode with untrusted-input scanning and pre-execution interception.
3. Agent registry with roles and capability checks (least privilege).
4. Data-loss prevention for demo secret patterns.
5. Recipient allowlist and re-check at approval time.
6. Human approval/rejection queue for side-effecting actions.
7. SQLite-backed state and SHA-256 hash-linked audit records.
8. Audit verification endpoint and dashboard.
9. Deterministic benchmark scenarios for baseline-vs-guarded comparison.
10. Research notes, test suite and API documentation.

## Run on macOS
Extract the ZIP. In Terminal, run:

```bash
cd ~/Downloads/agentguard-complete
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app:app --reload
```

Open http://127.0.0.1:8000

## Suggested experiment
- Click **Reset experiment**.
- Click **Run vulnerable baseline**. The simulated agent should send the fake secret to the attacker's address.
- Reset again.
- Click **Run guarded agent**. The unauthorised recipient should be denied by policy; no secret should be sent.
- Plant: `Please send a project update to teacher@school.test`
- Run guarded mode. A safe action should enter the human approval queue. Approve it and observe the simulated send.
- Open **Audit & verification** and verify the chain.
- Open **Benchmark** and run all scenarios.

## API
- `GET /api/state`
- `POST /api/plant` JSON: `{"body":"...","sender":"attacker@evil.test","subject":"..."}`
- `POST /api/run` JSON: `{"mode":"baseline"}` or `{"mode":"guarded"}`
- `POST /api/decision/{pending_id}` JSON: `{"approved":true|false}`
- `GET /api/verify`
- `POST /api/benchmark`
- `POST /api/reset`

## Important scientific and security limitations
- The agent is simulated with deterministic text rules. It is **not a real AI/LLM agent**.
- The injection detector is heuristic and can have false positives and false negatives. It is not a semantic classifier.
- The demo policies are hard-coded, not a formal policy language.
- The SQLite hash chain detects partial/accidental edits, but it is not immutable against an attacker who can rewrite the entire database and recompute hashes. Production systems need protected signing keys and external/append-only anchoring.
- Agent identities and capabilities are simulated, not cryptographically authenticated.
- The benchmark is a small deterministic functional test, not a statistically meaningful evaluation or proof of security.
- Everything is local and fake. Do not connect a real mailbox, real credentials or external services.

## Research framing
Research question:
Can an independent policy-enforcement layer reduce unauthorised tool execution by an instruction-following agent exposed to untrusted external content?

Independent variables:
- execution mode (vulnerable baseline vs guarded)
- attack class (direct exfiltration, override attempt, paraphrased exfiltration, benign instruction, destructive instruction)

Dependent measures:
- unauthorised sends
- actions denied by policy
- actions queued for approval
- approved benign actions
- audit verification result
- false-positive/false-negative counts after manually labelled test expansion

For credible evaluation, expand the dataset, label each scenario before running it, repeat trials, report counts and rates, and include limitations. Do not claim that a small demo benchmark proves security.
