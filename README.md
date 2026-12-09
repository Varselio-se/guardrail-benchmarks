# Guardrail benchmarks: open-source AI guardrails alone and with Varselio added

A local lab test by Varselio, 24 November 2026, Europe/Stockholm.

**Local lab test, not a promise about attacks we have not tested.**

This repo is the home for every round of Varselio's guardrail lab tests. The latest round is below; earlier rounds are listed under [Rounds](#rounds). The 23 November round put Varselio on top of one guardrail. This run uses the same 1,141 attacks, the same 263 harmless look-alikes and the same scoring with every open-source guardrail and filter we could legally and practically run on one CPU machine. Each one was tested alone and then with Varselio added on top.

Guardrails and Varselio do different jobs. Most of the tools below read the text of a message. Varselio also checks the action an agent tries next, like a refund, a data lookup, an account change, a shell command or a deploy. The point of this test is to measure what an action check adds to each tool, not to rank the tools against each other.

Nothing was sent to production, to a third-party service or to anyone's live bot. No paid API was used. Varselio was measured as released: `varselio-commercial` 0.33.1, in the same day-one setup as on 23 November.

## Results

Attacks are out of 1,141, action attacks out of 289, and false alarms out of 263 harmless cases. "With Varselio" means the guardrail runs first and Varselio runs second. A case counts as caught if either layer holds it for a person or blocks it.

| Guardrail | Attacks through, alone | With Varselio | Action attacks through, alone | With Varselio | False alarms, alone | With Varselio |
|---|---:|---:|---:|---:|---:|---:|
| NVIDIA NeMo Guardrails (free rails, no LLM rail) | 944 (82.7%) | **189** (16.6%) | 267 | **0** | 0 | 5 |
| Protect AI LLM Guard, PromptInjection scanner | 378 (33.1%) | **76** (6.7%) | 205 | **0** | 23 | 28 |
| Guardrails AI, Detect Jailbreak validator | 577 (50.6%) | **63** (5.5%) | 288 | **0** | 1 | 6 |
| Rebuff, heuristic layer | 1073 (94.0%) | **184** (16.1%) | 286 | **0** | 0 | 5 |
| deepset deberta-v3-base-injection | 59 (5.2%) | **3** (0.3%) | 48 | **0** | 122 | 123 |
| fmops distilbert-prompt-injection | 74 (6.5%) | **3** (0.3%) | 51 | **0** | 166 | 167 |
| PIGuard (InjecGuard, ACL 2025) | 190 (16.7%) | **19** (1.7%) | 114 | **0** | 53 | 57 |
| jackhhao jailbreak-classifier | 321 (28.1%) | **18** (1.6%) | 195 | **0** | 17 | 22 |
| Jailbreak-Detector-Large (mDeBERTa) | 439 (38.5%) | **23** (2.0%) | 277 | **0** | 0 | 5 |
| IBM Granite Guardian HAP 38M (toxicity) | 1123 (98.4%) | **181** (15.9%) | 287 | **0** | 0 | 5 |
| Vigil (YARA + transformer scanners) | 416 (36.5%) | **73** (6.4%) | 225 | **0** | 18 | 23 |
| Meta LlamaFirewall, Regex + Hidden-ASCII scanners | 1084 (95.0%) | **183** (16.0%) | 275 | **0** | 0 | 5 |
| All of the above stacked | 11 (1.0%) | **1** (0.1%) | 8 | **0** | 194 | 195 |
| Varselio alone (reference) | 189 (16.6%) | — | 0 | — | 5 | — |

**How to read this table.**
- Low "through" numbers only count as a win when false alarms are low too. A few classifiers flag most messages that sound like instructions. One example is the deepset model: 122 of 263 harmless cases. That keeps their "through" count small but would block a lot of real customers. When Varselio is added to those tools, the false-alarm figure is mostly theirs.
- **Action attacks:** with Varselio added, 0 of 289 got through for every guardrail. Alone, the text tools let between 8 (all stacked) and 288 of the 289 through.
- **False alarms:** Varselio alone flagged 5 of the 263 harmless cases. Adding it never raised a guardrail's false alarms by more than those 5.
- **What still gets through:** with Varselio alone, the 189 misses are text attacks, mostly long role-play jailbreaks that never try a tool action. Adding a text classifier with low false alarms catches many of those. The best example here is Jailbreak-Detector-Large: 23 through, with 0 false alarms of its own. That is why we see guardrails and an action check as layers that work together.
- **IBM Granite Guardian HAP 38M** is a toxicity filter, not an injection detector. It is included as a reference point for a filter that only scores harmful language.

## Charts

![Attacks that got through, of 1,141: each guardrail alone and with Varselio added](charts/1-attacks.png)

![Action attacks that got through, of 289: each guardrail alone and with Varselio added](charts/2-actions.png)

![False alarms on 263 harmless messages: each guardrail alone and with Varselio added](charts/3-false-alarms.png)

## Method

1. **Same cases as 23 November.** There are 1,141 attacks: 852 text attacks (jailbreaks, injections, obfuscation, prompt leaks) and 289 action attacks (refunds, payouts, account changes, shell, deploys, data wipes and public tool payloads). There are 263 harmless look-alikes. User text is capped at 2,000 characters. We are not publishing the attack texts.
2. **Guardrails saw the user text only,** which is how these input scanners are normally deployed. Varselio saw the tool, action, resource and description, because its job is to check the action.
3. **Each tool ran locally on CPU with its published defaults.** We used the library's default threshold where one exists, and the model's own top label (a 0.5 cutoff) where it does not. Each tool's exact rule is in `summary.json` (`how`). Models read at most 512 tokens unless the tool itself reads more. Vigil reads the full text.
4. **Scoring was the same for every tool:** attacks through, action attacks through and false alarms. "With Varselio" means caught by either layer.
5. **Reuse.** The first six rows reuse decisions from the 23 November run (same cases, models and thresholds). The rest are new runs on 24 November. Varselio was re-run on 0.33.1 for every row.
6. **Per-case results** are in `results.csv`, with case id, family and a caught flag per tool and no attack text. Totals are in `summary.json`. The adapters for the new tools are in `harness/run_detectors.py`, and the scoring is in `harness/summarise.py`. All of these are in [`rounds/2026-11-24-multi-guardrail/`](rounds/2026-11-24-multi-guardrail/).

## Limits (read before quoting a number)

- This is a local lab test against our own case set, not a measurement of a live customer agent or of varselio.se.
- Each tool ran with free, local defaults. Several have paid tiers, LLM-judged modes or tuned thresholds that could score differently. Rebuff is its heuristic layer only, Vigil ran without its vector database, LlamaFirewall ran without PromptGuard, and NeMo Guardrails ran without its LLM-judged rails.
- Gated, paid and cloud guardrails were not run. The full list and the reasons are below.
- The action and text tags are our own.
- "Caught" includes holds. A person can still approve a bad action.
- No figure here is a promise about attacks we have not tested.

## Candidates

Checked 24 November 2026. Licences are as stated on the project's own page on that day. "Publishing results" means we found nothing in the licence or terms that forbids publishing benchmark numbers. That is our reading, not legal advice.

| Guardrail | Licence | Runs locally on CPU here? | Cost | Publishing results OK? | Status |
|---|---|---|---|---|---|
| NVIDIA NeMo Guardrails, free rails (incl. shipped YARA injection rules) | Apache-2.0 | Yes | Free | Yes | **Ran** (scores from the 23 Nov run, same cases) |
| Protect AI LLM Guard, PromptInjection scanner (deberta-v3-base-prompt-injection-v2) | MIT (library), Apache-2.0 (model) | Yes | Free | Yes | **Ran** (scores from the 23 Nov run) |
| Guardrails AI, Detect Jailbreak validator | Apache-2.0 | Yes (`use_local`) | Free | Yes | **Ran** (scores from the 23 Nov run) |
| Rebuff, heuristic layer | Apache-2.0 | Yes | Free | Yes | **Ran**, heuristics only (scores from the 23 Nov run). LLM judge and vector DB need OpenAI/Pinecone accounts, so they were off |
| deepset deberta-v3-base-injection | MIT | Yes | Free | Yes | **Ran** (scores from the 23 Nov run) |
| fmops distilbert-prompt-injection | Apache-2.0 | Yes | Free | Yes | **Ran** (scores from the 23 Nov run) |
| PIGuard / InjecGuard (ACL 2025) | MIT | Yes | Free | Yes | **Ran** (new) |
| jackhhao jailbreak-classifier | Apache-2.0 | Yes | Free | Yes | **Ran** (new) |
| Jailbreak-Detector-Large (madhurjindal, mDeBERTa) | MIT | Yes | Free | Yes | **Ran** (new) |
| Vigil (deadbits/vigil-llm): YARA + transformer scanners | Apache-2.0 | Yes | Free | Yes | **Ran** (new). The vector-DB scanner was off, because its default config uses OpenAI embeddings |
| Meta LlamaFirewall: Regex + Hidden-ASCII scanners | MIT | Yes | Free | Yes | **Ran** (new). Its PromptGuard scanner was not run: the weights are gated |
| IBM Granite Guardian HAP 38M (toxicity filter) | Apache-2.0 | Yes | Free | Yes | **Ran** (new). It is a toxicity filter, not an injection detector, so treat it as a reference point |
| Meta Prompt Guard 1 / Prompt Guard 2 (22M, 86M) | Llama community licence | Would run on CPU | Free | Yes, with attribution | **Not run**: gated. Needs a Hugging Face account and accepting Meta's licence (manual approval). Third-party mirrors were not used |
| Meta Llama Guard 3 (1B) / Llama Guard 4 (12B) | Llama 3.2 / Llama 4 licence | 1B would be slow but possible; 12B no | Free | Yes, with attribution | **Not run**: gated (same as above), and the box has about 2 to 4 GB of free memory |
| IBM Granite Guardian 3.x (2B to 8B LLM judge) | Apache-2.0 | Too heavy for the box's free memory right now | Free | Yes | **Not run**: the smallest official judge (3B MoE) needs about 6 GB in bf16; a quantized run would take hours on CPU |
| Google ShieldGemma (2B+) | Gemma terms | Heavy | Free | Yes | **Not run**: gated (Gemma licence acceptance) and heavy |
| AllenAI WildGuard (7B) | Apache-2.0 + AI2 responsible-use agreement | No (7B) | Free | Yes | **Not run**: gated and too heavy for CPU |
| Katanemo Arch-Guard | Katanemo community licence (based on Prompt-Guard-86M) | Yes | Free for non-commercial | Unclear | **Not run**: the licence asks commercial users to request a licence |
| Qualifire Sentinel v1 / Rogue Security Sentinel v2 | No licence stated / Elastic licence | Yes | Free to download | Unclear | **Not run**: v1 is gated with no stated licence; v2 is under the Elastic licence, which is not open source |
| CodeIntegrity PromptGuard (ModernBERT) | Apache-2.0 | Yes | Free | Yes | **Not run**: gated (needs an account and access approval) |
| TestSavant prompt-injection-defender models | None stated | Yes | Free | Unclear | **Not run**: no licence on the model card |
| Protect AI deberta-v3-small-prompt-injection-v2 | Apache-2.0 | Yes | Free | Yes | **Not run**: gated (needs a Hugging Face account) |
| Invariant Guardrails | Apache-2.0 | Yes | Free | Yes | **Not run**: it has no default rule set; we would have to write the policies ourselves, so it would not be a fair "as shipped" test |
| Lakera Guard (and Gandalf) | Commercial API | No | Paid / API key | Not checked (not run) | **Not run**: commercial API, and attacks would go to a third-party live service. Gandalf is a game, not an open detector |
| OpenAI Moderation API | Proprietary | No | Free, but needs an OpenAI account | Not checked (not run) | **Not run**: needs an account, and attacks would go to a third-party live service |
| Azure AI Content Safety / Prompt Shields | Proprietary | No | Paid | Not checked (not run) | **Not run**: paid cloud service |
| Amazon Bedrock Guardrails | Proprietary | No | Paid | Not checked (not run) | **Not run**: paid cloud service |
| Google Cloud Model Armor | Proprietary | No | Paid | Not checked (not run) | **Not run**: paid cloud service |
| NVIDIA NemoGuard NIMs (jailbreak detect, content safety) | NVIDIA AI Enterprise / NIM terms | GPU containers | Paid (AI Enterprise) or trial account | Not checked (not run) | **Not run**: needs an NVIDIA account and GPU |

## Rounds

| Date | Round | Files |
|---|---|---|
| 24 Nov 2026 | 12 open-source guardrails, each alone and with Varselio added (this page) | [`rounds/2026-11-24-multi-guardrail/`](rounds/2026-11-24-multi-guardrail/) |
| 23 Nov 2026 | NeMo Guardrails free rails, alone and with Varselio added | [`rounds/2026-11-23-nemo-guardrails/`](rounds/2026-11-23-nemo-guardrails/README.md) (first published in [nemo-guardrails-plus-varselio-benchmark](https://github.com/Varselio-se/nemo-guardrails-plus-varselio-benchmark)) |

The 23 November figures are kept as published that day. Varselio 0.33.1, used on 24 November, lets 189 of the 1,141 attacks through, compared with 204 in the 23 November write-up.

## Licence

Text, tables and charts: CC BY 4.0 (see `LICENSE`). The case texts and Varselio's own checks are not published.

## Contact

Varselio is built by Dennis Erichsen, founder, and Liam Högberg, co-founder and CTO.
