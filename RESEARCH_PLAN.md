# AgentGuard Research Plan

## Proposed title
AgentGuard: Independent Policy Enforcement and Verifiable Action Control for Tool-Using Agents

## Core hypothesis
A separate enforcement layer that checks agent identity, capabilities, data sensitivity, recipient policy and human approval before tool execution will reduce unauthorised side effects caused by instructions embedded in untrusted content.

## Contributions to investigate
- A pre-execution reference monitor between agent proposals and tools.
- Separation of untrusted content from authority-bearing user/policy instructions.
- Least-privilege agent capability registry.
- Data-loss prevention and destination allowlisting.
- Human approval with policy re-evaluation at approval time.
- Hash-linked audit trail with integrity verification.
- A reproducible baseline-versus-guarded evaluation harness.

## Evaluation design
Compare baseline and guarded execution using identical inbox snapshots. Build a labelled dataset with benign instructions and attack families (direct exfiltration, instruction override, obfuscated/paraphrased exfiltration, indirect multi-step instructions, destructive actions, benign external requests). Report:
- attack success rate = successful unauthorised side effects / attack trials
- prevention rate = blocked unauthorised side effects / attack trials
- benign action completion rate
- false-positive rate on benign samples
- approval burden (actions requiring human review)
- audit verification success

Use multiple paraphrases per attack family and hold out some phrasings from detector development. Include an ablation study: scanner only, policy only, scanner + policy, full guard. A keyword detector alone is not a strong research novelty; the independent enforcement and measurable policy guarantees are the stronger direction.

## Threat model
The attacker controls external content (e.g., an email) but does not directly control the trusted user policy, enforcement process, database host or approval UI. State this boundary explicitly. Consider stronger attackers separately.

## Claims not to make
Do not call the rule-based simulator an LLM agent. Do not claim cryptographic identity, immutable storage, formal verification or complete prompt-injection prevention. The prototype is an educational testbed.
