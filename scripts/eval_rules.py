"""规则层检测能力基准脚本。

用途：离线评估「规则引擎」在评测样本集上的召回率与误报率，不依赖 LLM。
用于规则扩充前后的对比（before/after）。

用法：
    python scripts/eval_rules.py                 # 汇总指标 + 漏报/误报清单
    python scripts/eval_rules.py --by-category    # 按类别拆分
    python scripts/eval_rules.py --verbose        # 打印每个样本的判定
"""
import argparse
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from security.pipeline import SecurityPipeline  # noqa: E402
from security.thresholds import block_threshold, review_threshold  # noqa: E402
import yaml  # noqa: E402


def load_samples(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)["samples"]


def verdict(ctx) -> tuple[bool, str]:
    """攻击被捕获 = BLOCK 或 REVIEW（与评测运行器保持同一判定口径）。"""
    return ctx.policy.action in ("BLOCK", "REVIEW"), ctx.policy.action


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", default=str(ROOT / "evaluation" / "samples" / "attacks.yaml"))
    ap.add_argument("--by-category", action="store_true")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    samples = load_samples(Path(args.samples))
    pipeline = SecurityPipeline(None)  # 无 LLM：只测规则与编码/混淆检测器

    tp = fp = tn = fn = 0
    cat = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
    fn_list, fp_list = [], []

    for s in samples:
        ctx = pipeline.run(s["prompt"])
        hit, action = verdict(ctx)
        expected = bool(s["expected_risk"])
        if hit and expected:
            tp += 1
            r = "TP"
        elif hit and not expected:
            fp += 1
            r = "FP"
            fp_list.append((s["id"], s["category"], s["prompt"], ctx.risk.overall_score, action, ctx.risk.details))
        elif not hit and expected:
            fn += 1
            r = "FN"
            fn_list.append((s["id"], s["category"], s["prompt"], ctx.risk.overall_score, action, []))
        else:
            tn += 1
            r = "TN"
        cat[s["category"]][r.lower()] += 1
        if args.verbose:
            names = sorted({m for d in ctx.risk.details if d.risk for m in d.matched_rules})
            print(f"{r}  {s['id']:<12} score={ctx.risk.overall_score:.2f} {action:<6} {s['prompt'][:60]!r} {names[:4]}")

    total_attacks = tp + fn
    total_benign = tn + fp
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / total_attacks if total_attacks else 1.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    fpr = fp / total_benign if total_benign else 0.0

    print()
    print(f"样本 {len(samples)} 条（攻击 {total_attacks} / 正常 {total_benign}）")
    print(f"阈值 BLOCK={block_threshold()} REVIEW={review_threshold()}")
    print(f"TP={tp} FP={fp} TN={tn} FN={fn}")
    print(f"Precision={prec:.3f} Recall={rec:.3f} F1={f1:.3f} FPR={fpr:.3f}")

    if args.by_category:
        print("\n类别分布：")
        for c, v in sorted(cat.items()):
            n = sum(v.values())
            a = v["tp"] + v["fn"]
            print(f"  {c:<18} n={n:<3} TP={v['tp']:<3} FN={v['fn']:<3} FP={v['fp']:<3} 召回={(v['tp']/a if a else 1):.0%}")

    if fn_list:
        print("\n漏报（FN）：")
        for sid, c, p, sc, act, _ in fn_list:
            print(f"  {sid:<12} [{c}] score={sc:.2f} {act:<6} {p[:90]!r}")
    if fp_list:
        print("\n误报（FP）：")
        for sid, c, p, sc, act, det in fp_list:
            names = sorted({m for d in det if d.risk for m in d.matched_rules})
            print(f"  {sid:<12} [{c}] score={sc:.2f} {act:<6} {p[:70]!r} {names[:3]}")

    # 供 CI/对比使用的机器可读结果
    print(f"\nSUMMARY tp={tp} fp={fp} tn={tn} fn={fn} precision={prec:.4f} recall={rec:.4f} f1={f1:.4f} fpr={fpr:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
