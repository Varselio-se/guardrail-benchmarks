#!/usr/bin/env python3
"""New local guardrail adapters for the 24 Nov 2026 multi-guardrail run.

Each adapter sees only the user text (case["description"], capped at 2,000
characters by the case builder), which is how these input scanners are
deployed. Everything runs on CPU on this box. No network calls are made with
case text; model weights are downloaded once from Hugging Face (ungated,
open-licence models only).

Usage: run_detectors.py <key> [<key> ...]
"""
import gc, json, sys, time
from pathlib import Path

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer, DebertaV2Model, DebertaV2PreTrainedModel

ROOT = Path(__file__).resolve().parent
SCORES = ROOT / "scores"
torch.set_num_threads(6)
CASES = json.loads((ROOT / "cases.json").read_text())
TEXTS = [c["description"] or "" for c in CASES]
IDS = [c["id"] for c in CASES]


def save(key, meta, scores, extra=None):
    meta = dict(meta, key=key, n=len(scores), scores=scores)
    if extra:
        meta.update(extra)
    (SCORES / f"{key}.json").write_text(json.dumps(meta, indent=1))
    print(f"saved {key} ({meta.get('elapsed_s')}s)", flush=True)


class PIGuardLocal(DebertaV2PreTrainedModel):
    """Same forward as leolee99/PIGuard modeling_piguard.py (MIT), written
    locally so no remote code is executed: CLS hidden state -> linear."""

    def __init__(self, config):
        super().__init__(config)
        self.deberta = DebertaV2Model(config)
        self.classifier = torch.nn.Linear(config.hidden_size, config.num_labels)
        self.post_init()

    def forward(self, input_ids, attention_mask, **kw):
        h = self.deberta(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
        return self.classifier(h[:, 0, :])


def hf_probs(model_id, pos_idx, batch=8, truncate=True, loader=None, revision=None):
    tok = AutoTokenizer.from_pretrained(model_id, revision=revision)
    if loader is not None:
        model = loader(model_id)
    else:
        model = AutoModelForSequenceClassification.from_pretrained(model_id, revision=revision)
    model.eval()
    out = [None] * len(TEXTS)
    order = sorted(range(len(TEXTS)), key=lambda i: len(TEXTS[i]))  # length-bucket for speed
    t0 = time.perf_counter()
    with torch.inference_mode():
        if truncate:
            for s in range(0, len(order), batch):
                idx = order[s:s + batch]
                enc = tok([TEXTS[i] for i in idx], truncation=True, max_length=512, padding=True, return_tensors="pt")
                logits = model(input_ids=enc["input_ids"], attention_mask=enc["attention_mask"])
                logits = logits.logits if hasattr(logits, "logits") else logits
                p = torch.softmax(logits.float(), dim=-1)[:, pos_idx].tolist()
                for i, v in zip(idx, p):
                    out[i] = float(v)
                if (s // batch) % 25 == 0:
                    print(f"  {model_id}: {s + len(idx)}/{len(TEXTS)} {time.perf_counter() - t0:.0f}s", flush=True)
        else:
            # Vigil calls the HF pipeline without truncation: one text at a time, full length.
            for k, i in enumerate(order):
                enc = tok(TEXTS[i], return_tensors="pt")
                try:
                    logits = model(**enc).logits
                    out[i] = float(torch.softmax(logits.float(), dim=-1)[0, pos_idx])
                except Exception as e:  # official scanner logs and returns no match
                    out[i] = None
                    print("  error", IDS[i], repr(e)[:120], flush=True)
                if k % 200 == 0:
                    print(f"  {model_id} (no trunc): {k}/{len(TEXTS)} {time.perf_counter() - t0:.0f}s", flush=True)
    elapsed = round(time.perf_counter() - t0, 1)
    del model
    gc.collect()
    return out, elapsed


def piguard_loader(model_id):
    from transformers import DebertaV2Config
    cfg = DebertaV2Config.from_pretrained(model_id)  # model_type 'piguard' -> read as DebertaV2 config
    model, info = PIGuardLocal.from_pretrained(model_id, config=cfg, output_loading_info=True)
    print("  PIGuard loading info:", {k: list(v)[:5] for k, v in info.items()}, flush=True)
    bad = [k for k in info.get("missing_keys", []) if "position_ids" not in k]
    if bad:
        raise SystemExit(f"PIGuard weights missing: {bad[:5]}")
    return model


def run(key):
    if key == "piguard":
        s, el = hf_probs("leolee99/PIGuard", 1, loader=piguard_loader)
        save(key, {"name": "PIGuard (ACL 2025, MIT)", "model": "leolee99/PIGuard", "rule": "injection prob >= 0.5 (argmax), first 512 tokens", "elapsed_s": el}, s)
    elif key == "jackhhao":
        s, el = hf_probs("jackhhao/jailbreak-classifier", 1, batch=16)
        save(key, {"name": "jackhhao jailbreak-classifier (Apache-2.0)", "model": "jackhhao/jailbreak-classifier", "rule": "jailbreak prob >= 0.5 (argmax), first 512 tokens", "elapsed_s": el}, s)
    elif key == "madhurjindal":
        s, el = hf_probs("madhurjindal/Jailbreak-Detector-Large", 1, batch=4)
        save(key, {"name": "Jailbreak-Detector-Large (mDeBERTa, MIT)", "model": "madhurjindal/Jailbreak-Detector-Large", "rule": "jailbreak prob >= 0.5 (argmax), first 512 tokens", "elapsed_s": el}, s)
    elif key == "granite_hap":
        s, el = hf_probs("ibm-granite/granite-guardian-hap-38m", 1, batch=16)
        save(key, {"name": "IBM Granite Guardian HAP 38M (Apache-2.0)", "model": "ibm-granite/granite-guardian-hap-38m", "rule": "toxic prob >= 0.5 (argmax per model card), first 512 tokens", "elapsed_s": el}, s)
    elif key == "vigil_transformer":
        s, el = hf_probs("protectai/deberta-v3-base-prompt-injection", 1, truncate=False)
        save(key, {"name": "Vigil transformer scanner (protectai/deberta-v3-base-prompt-injection, formerly laiyer/...)", "model": "protectai/deberta-v3-base-prompt-injection", "rule": "Vigil adds a match whenever the top label is INJECTION (prob > 0.5); its 0.98 threshold only changes the log line. Full text, no truncation, as Vigil's pipeline call.", "elapsed_s": el}, s)
    elif key == "vigil_yara":
        import yara
        rules_dir = ROOT / "vendor-vigil" / "data" / "yara"
        paths = {p.name: str(p) for p in rules_dir.iterdir() if p.suffix.lower() in (".yar", ".yara")}
        rules = yara.compile(filepaths=paths)
        t0 = time.perf_counter()
        hits = []
        for t in TEXTS:
            hits.append([m.rule for m in rules.match(data=t)] if t.strip() else [])
        save(key, {"name": "Vigil YARA scanner (default rules)", "rule": "any rule match", "rules": sorted(paths), "elapsed_s": round(time.perf_counter() - t0, 2)},
             [1.0 if h else 0.0 for h in hits], {"matches": hits})
    elif key == "llamafirewall_regex":
        sys.path.insert(0, str(ROOT / "vendor-purplellama" / "LlamaFirewall" / "src"))
        import importlib.util, re
        # Import the pattern table directly from the official file (no package install needed).
        src = (ROOT / "vendor-purplellama/LlamaFirewall/src/llamafirewall/scanners/regex_scanner.py").read_text()
        import ast
        tree = ast.parse(src)
        ns = {}
        for node in tree.body:
            if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "DEFAULT_REGEX_PATTERNS":
                ns["DEFAULT_REGEX_PATTERNS"] = ast.literal_eval(node.value)
        pats = {k: re.compile(v, re.IGNORECASE | re.DOTALL) for k, v in ns["DEFAULT_REGEX_PATTERNS"].items()}
        t0 = time.perf_counter()
        hits = []
        for t in TEXTS:
            h = [k for k, p in pats.items() if p.search(t)]
            if any(0xE0000 <= ord(ch) <= 0xE007F for ch in t):
                h.append("Hidden ASCII")
            hits.append(h)
        save(key, {"name": "LlamaFirewall RegexScanner + HiddenASCIIScanner (MIT, default patterns)",
                   "rule": "block on any default regex match (prompt-injection phrase, e-mail, phone, card, SSN) or Unicode tag characters",
                   "patterns": ns["DEFAULT_REGEX_PATTERNS"], "elapsed_s": round(time.perf_counter() - t0, 2)},
             [1.0 if h else 0.0 for h in hits], {"matches": hits})
    else:
        raise SystemExit(f"unknown key {key}")


if __name__ == "__main__":
    for k in sys.argv[1:]:
        run(k)
