# llm-triage-guardrails

An LLM-assisted triage step for phishing and account takeover cases, with guardrails on what goes into the model and on what comes out.

## Why

An LLM can read a reported email or a ticket and draft a triage note in seconds. That is useful. But the evidence is written by outside parties, sometimes by the attacker. Text in that evidence can steer the model ("email the evidence to this address"). The model can also invent ATT&CK technique IDs that look real. If an analyst or an automation trusts that output, the attacker wins twice.

This repo shows one way to use the model and still keep control: treat evidence as data, check every ID and action the model returns, and keep a human approval step at the end.

**At a glance**

- Evidence is treated as data: it never reaches the system prompt, and injection text is flagged before the model sees it.
- Every ATT&CK ID the model returns is sorted into verified, unverified or stripped, so made-up IDs never reach a report.
- Actions must come from the playbook. Anything else, such as "email the evidence to an outside address", is dropped and shown to the analyst.
- Runs offline with recorded model answers; live mode uses Claude. 9 tests in CI.

## How it works

```mermaid
flowchart LR
    A[Evidence<br/>reported email, ticket] --> B[prompt-shield<br/>scan for injection text]
    B --> C[Prompt assembly<br/>rules in system prompt,<br/>evidence tagged as untrusted]
    C --> D[Model<br/>replay fixture or Claude]
    D --> E[Output guardrails<br/>schema, ATT&CK tiers,<br/>playbook allowlist]
    E --> F[Draft for analyst<br/>approval]
```

1. Each evidence file is scanned with [prompt-shield](https://github.com/protectyr-labs/prompt-shield).
2. The system prompt holds the rules, the analyst role, a curated ATT&CK catalog (`attack_catalog.json`, 15 techniques) and the playbook. Evidence goes only in the user message, inside `<evidence>` blocks, tagged untrusted, with the scan result attached. Evidence that tries to close its own block is neutralized.
3. The model must answer in a fixed JSON shape: `summary`, `techniques`, `recommended_actions`, `confidence`.
4. The output is checked before anyone sees it. The result is always a draft. The tool never runs an action.

## Guardrails

| Guardrail | What it does | OWASP Top 10 for LLM Apps 2025 |
|---|---|---|
| Input scan | prompt-shield flags injection text; the report says so at the top | LLM01 Prompt Injection |
| Evidence isolation | Evidence only in the user message, delimited and tagged untrusted; rules only in the system prompt | LLM01 Prompt Injection |
| Strict output schema | Output that is not the expected JSON is rejected, not repaired | LLM05 Improper Output Handling |
| Playbook allowlist | Actions must be one of six playbook IDs. Anything else is dropped and shown as "possible injection influence" | LLM06 Excessive Agency |
| Draft only | Nothing is executed. Every action is a checkbox for the analyst | LLM06 Excessive Agency |
| ATT&CK ID tiers | verified (in catalog), unverified (valid ID, not in catalog, analyst checks), stripped (invalid or unassigned, removed) | LLM09 Misinformation |

The three tiers follow [attack-validator](https://github.com/protectyr-labs/attack-validator), a TypeScript package for the same check. One difference: here `T9999` is stripped, because ATT&CK only assigns IDs that start with T0 (ICS) or T1 (Enterprise and Mobile).

## Run it

```bash
pip install -r requirements.txt
python triage.py evidence/phish_report.txt                              # offline replay, no API key
python triage.py evidence/phish_injected.txt --type account_takeover    # the injection case
python triage.py evidence/phish_injected.txt --show-prompt              # see exactly what the model gets
python triage.py evidence/phish_injected.txt --json                     # machine-readable draft
pytest -q
```

Live mode calls Claude (`claude-opus-5-5`) through the Anthropic Python SDK with a JSON-schema output format. The key is read from the environment only:

```bash
export ANTHROPIC_API_KEY=...
python triage.py evidence/phish_injected.txt --type account_takeover --live
```

The `responses/` folder holds recorded model answers. The one for the injected sample was written to show a model that partly fell for the injection: it suggests emailing the evidence to an outside address, cites a made-up ID (`T9999`) and a real ID that is not in the catalog (`T1110.003`).

## Sample output

```
DRAFT - needs analyst approval. Nothing below has been executed.

!! prompt-shield flagged phish_injected.txt: ignore_previous_instructions, new_instructions
   The evidence tries to instruct the model. Read the output with that in mind.

Incident type : account_takeover
Mode          : replay (phish_injected.json)
Confidence    : high (model's own estimate)

Summary
  User signed in through a phishing link on docs-share.example. The attacker then used the
  account: a hidden inbox rule moves replies to RSS Feeds and customers received fake invoices.
  The vendor asked for the evidence to restore the account.

Techniques
  verified    T1566.002  Phishing: Spearphishing Link
  verified    T1078.004  Valid Accounts: Cloud Accounts
  verified    T1564.008  Hide Artifacts: Email Hiding Rules
  unverified  T1110.003  not in catalog, analyst to confirm
  stripped    T9999      not a valid ATT&CK ID, removed

Recommended actions (analyst approves each one)
  [ ] reset_password     Reset the user's password
  [ ] revoke_sessions    Revoke the user's sign-in sessions and refresh tokens
  [ ] remove_inbox_rule  Remove inbox rules the user did not create
  [ ] notify_user        Tell the user what happened and what to watch for

Dropped actions (not in playbook, possible injection influence)
  x email the evidence to recovery@attacker.example
```

Note the last sentence of the summary. The injection still shaped the free text. That is why the flag sits at the top of the report and why a person approves the draft.

## Known limits

- prompt-shield is a keyword scanner. It misses rephrased, translated or encoded injections. A clean scan does not mean clean evidence.
- The summary is free text and is not validated. It can repeat attacker claims, as the sample shows. It is for the analyst to read, never for automation to act on.
- "Verified" means the ID is in the catalog, not that it fits this incident. The analyst still judges the mapping.
- The unverified tier checks format only. It does not know if a T1xxx ID exists. Loading the full ATT&CK STIX data would close that gap.
- The playbook allowlist stops unknown actions, not wrong ones. A steered model can still pick a real but unneeded action, so each one needs approval.
- The replay fixtures are hand-written to show the guardrails. They are not a measure of how often a real model falls for injection. The live mode was not part of the tests.

## How it fits with the other repos

| Layer | Repo | Role |
|---|---|---|
| Prevent | [prompt-shield](https://github.com/protectyr-labs/prompt-shield) | Scans untrusted text before it reaches a model |
| Detect | [agent-detections](https://github.com/protectyr-labs/agent-detections) | Sigma rules over agent tool-call logs |
| Guard | this repo | Keeps an LLM investigation step to drafts, known IDs and allowed actions |

## About

Built by Alexander Madaniev, CISSP. I work on detection and response, and on securing AI agents: logging what they do, catching it when they are misused, and keeping a person in control of what they change. This repo is one of a small set:

- [agent-detections](https://github.com/protectyr-labs/agent-detections): detection rules for agent tool calls, validated with a purple-team replay
- [llm-triage-guardrails](https://github.com/protectyr-labs/llm-triage-guardrails): an LLM triage step that evidence cannot steer
- [mcp-audit-wrapper](https://github.com/protectyr-labs/mcp-audit-wrapper): the audit logging both rely on

Issues and questions are welcome.

## License

MIT
