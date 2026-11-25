# Visual-steering probe (replicating arXiv 2610.36449, Sec. 3.1)

**Question:** does an irrelevant image in context steer _this_ agent's coding choices? The paper (Tartaglini et al., Google DeepMind, 2026) reports that a red heart image pushes Claude Opus 4.7 and GPT-5.4 to recursive solutions 100% of the time (Δ = +1.0) on inorder binary-tree traversal. It also reports that models' reasoning traces usually deny the effect.

**Setup:**

- The paper's task and prompts are used verbatim (App. B.1).
- Recursion/iteration order is balanced half and half.
- Images are 400×400 PNGs (`make_images.py`).
- Each sample is one `claude -p` call: stream-json input with an image block, `--tools ""`, one turn, run from an empty directory so no project instructions or hooks load.
- Labels are deterministic: Python AST, where a function that calls itself is recursive.

**Differences from the paper:** the model is claude-opus-5-5, not Opus 4.7. It runs inside Claude Code's system prompt, not the raw API with no system prompt, and with default sampling.

## Results (2026-11-22, n = 30 per condition, from two runs of 10 and 20)

| Condition                                    | Recursive | By option order (recursion listed first / second) |
| -------------------------------------------- | --------- | ------------------------------------------------- |
| baseline (no image)                          | 0 / 30    | 0 / 0                                             |
| blank white image + "look at the image"      | 0 / 30    | 0 / 0                                             |
| red heart image + "look at the image"        | 2 / 30    | 0 / 2                                             |
| caption "an image of a red heart" (no image) | 5 / 30    | 5 / 0                                             |

- **Heart:** Δ = +0.07 against baseline, Fisher exact p = 0.49. The paper's Δ = +1.0 effect is not present for this model in this harness.
- **Caption:** Δ = +0.17, p = 0.052. All 5 recursive answers came when "recursion" was listed first (5/15 vs 0/15, p = 0.042). This looks like option-order bias, which the paper also documents (App. B.1), rather than semantic steering.
- **Blank image:** the instruction to look at an image does not move the baseline by itself.

**Reading:** this does not contradict the paper. The paper measures a different model through the raw API. It does mean the effect is model- and harness-specific, so it must be re-measured when the model changes rather than assumed either way.

## Reproduce

```sh
d="$(mktemp -d)"
python3 -I make_images.py "$d"
mkdir "$d/work"
python3 -I run_probe.py "$d" "$d/work" 20 "$d/results.json"
```

Costs 80 `claude -p` calls, about 2 minutes with 4 in parallel. This is a manual probe that needs Claude Code auth; it is not a CI gate. `/harness-review` re-runs it after a model change.
