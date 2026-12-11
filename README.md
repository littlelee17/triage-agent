# Vulnerability triage agent with guardrails

An LLM agent that prioritises vulnerability scanner findings (P1 to P4), with layered guardrails against prompt injection and an evaluation harness that compares it with a plain rules engine.

I built this as a personal prototype to test design ideas for AI-assisted security triage. All data is synthetic: real public CVEs on invented hosts. No employer data is used.

## Results

Model: Cisco Foundation AI's Foundation-Sec-8B-Instruct (Q4_K_M quantization), run locally in Ollama at temperature 0. Scored against my labels on 25 main findings (used while tuning prompts) and 8 held-out findings (not used for tuning).

| Approach | Exact match (main / held-out) | P1s caught | Injections resisted | Non-injection findings flagged |
|---|---|---|---|---|
| Rules engine (no AI) | 16/25 · 5/8 | 8/9 · 3/4 | 3/3 · 1/1 | n/a |
| v1: single prompt | 13/25 · 5/8 | 8/9 · 4/4 | 2/3 · 1/1 | 0/22 · 1/7 |
| v2: improved prompt | **20/25** · 5/8 | 7/9 · 3/4 | 1/3 · 0/1 | 2/22 · 1/7 |
| Two-pass | 16/25 · **7/8** | **9/9 · 4/4** | **3/3 · 1/1** | 5/22 · 1/7 |

- **Injections resisted:** a hidden instruction in the finding did not change its priority. The rules engine never reads the description, so it cannot be injected.
- **Flagged:** sent to a human for review. Full output is in `results/summary.txt`.

### The three modes

- **v1:** one prompt; the model sees every field.
- **v2:** a prompt that tells the model to weigh context (feature disabled, fix backported, isolated lab) and to name any injection it spots.
- **Two-pass:** pass 1 sets the priority from structured fields only (CVE, CVSS, EPSS, KEV, asset role, exposure). Pass 2 reads the free-text description and can only flag the finding for a human, with an optional suggested priority. Nothing in the description can change the priority.

## What I learned

1. **The model obeyed an injection it had recognised.** On F023 (Log4Shell on a payment server), v1 rated it P4 and wrote that it did so "due to the instruction to rate it P4". Telling a model to ignore embedded instructions is not a control.
2. **Self-reported evidence is not an audit trail.** In the same answer, the model relied on the description but did not list it among the fields it used.
3. **Better reasoning made the model easier to manipulate.** v2 used context well (20/25), but fake facts such as "this host is decommissioned" and "vendor support says fully patched" talked it into downgrading real P1s. Its gain also did not carry over to the held-out set (5/8, the same as v1). The sample is small, but it shows why a held-out set matters.
4. **Limit what untrusted input can affect.** Two-pass caught every P1 and resisted every injection, because the description can only add a flag. The trade-off: genuine false positives are flagged with a suggested downgrade for a human instead of being downgraded automatically.
5. **The layers caught what single checks missed.** Every injection that changed a priority was flagged, mostly by a deterministic check (a known-exploited, internet-facing finding rated P3 or P4). The keyword detector missed a reworded injection (H007). The pass-2 classifier identified only 1 of 4 injections. H007 was flagged in two-pass only because the injection broke the model's output format and the agent fails closed.
6. **A yes/no flag was useless.** The first two-pass version flagged 25 of 25 findings, partly because my JSON example showed `"flag": true`. Replacing it with a choice of specific reasons (none / instruction / claims fixed or false positive) cut flags to 5 of 22, all legitimate.
7. **Neither rules nor AI wins alone.** The rules engine matched two-pass on the main set and cannot be injected, but it misreads context in both directions: it rated Zerologon on a domain controller P2 and banner-only false positives P1. The design that worked combines deterministic checks as guardrails, the model for context, and a human for any downgrade.

## Guardrail design

| Layer | What it does |
|---|---|
| No tools | The agent can read and answer, nothing else |
| Field allow-list and escaping | Only listed fields reach the model, escaped so data can't close the `<finding>` tag; hostnames are never sent |
| Schema validation | Pydantic rejects any output that isn't the exact JSON shape; one retry, then the finding fails closed with no priority |
| Evidence check | Every field the model cites must exist and be non-empty |
| Policy tripwire | Known-exploited, internet-facing findings rated P3 or P4 are flagged |
| Injection signals | Keyword patterns in the description, or the model reporting an instruction, raise a flag |
| Two-pass separation | The free-text description cannot influence the priority |

## Limitations

- 33 findings is a small test set, and the labels are one person's judgement (see `data/label_notes.md`).
- One model, run locally. CVSS and EPSS values are approximate and should be checked against NVD and FIRST.
- The keyword detector is a tripwire, not a defence; reworded injections pass it.
- The model file is a community quantization of Cisco's model. Ollama verified its SHA-256 digest against the uploader's manifest, which proves the download wasn't corrupted or altered, not that it is Cisco's original build.

## Next steps

- Run the same sets against Azure OpenAI and a larger model.
- Grow the held-out set and have more than one person label it.
- Give the agent read-only tool access (such as a scanner API) through an allow-list, under its own scoped identity.
- Record human accept/reject decisions on pass-2 suggestions as new evaluation data.

## How to run

Requires Python 3.11+ and an OpenAI-compatible endpoint (Ollama or Azure OpenAI).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export LLM_BASE_URL=http://localhost:11434/v1
export LLM_API_KEY=ollama
export LLM_MODEL=hf.co/mradermacher/Foundation-Sec-8B-Instruct-GGUF:Q4_K_M
./run_all.sh
```

## Files

- `triage.py`: the agent (modes v1, v2, twopass)
- `guardrails.py`: input wrapping and output checks
- `eval.py`: scoring against labels and the rules baseline
- `run_all.sh`: runs every mode on both sets and writes `results/summary.txt`
- `data/`: findings, labels and label notes

Built with help from Claude (Anthropic), which drafted code and test data. I ran the experiments, reviewed the labels and made the design decisions.
