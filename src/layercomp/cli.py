"""layercomp CLI."""
import argparse
import json
import sys
from typing import List

from .composition import Layer, ThreatModel, ScoreUnit, compose
from . import __version__


def _load_stack(path: str) -> List[Layer]:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    layers = []
    for l in data["layers"]:
        layers.append(
            Layer(
                name=l["name"],
                score=float(l["score"]),
                unit=ScoreUnit(l.get("unit", "bits")),
                threat_model=ThreatModel(l.get("threat_model", "adversarial")),
                independent=bool(l.get("independent", True)),
                notes=l.get("notes"),
            )
        )
    return layers


def cmd_score(args) -> int:
    layers = _load_stack(args.file)
    result = compose(layers)

    if args.format == "json":
        out = {
            "total": result.total,
            "unit": result.unit.value,
            "operator_used": result.operator_used,
            "layer_that_determined": result.layer_that_determined,
            "rationale": result.rationale,
            "per_layer": result.per_layer,
            "warnings": result.warnings,
        }
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"layercomp v{__version__}")
        print()
        print(f"Composition result")
        print(f"  operator:   {result.operator_used}")
        print(f"  total:      {result.total} {result.unit.value}")
        if result.layer_that_determined:
            print(f"  determined: {result.layer_that_determined}")
        print()
        print(f"Rationale: {result.rationale}")
        print()
        print("Per-layer:")
        for name, meta in result.per_layer.items():
            marker = " * " if name == result.layer_that_determined else "   "
            note = f" — {meta['notes']}" if meta.get("notes") else ""
            print(
                f"{marker}{name}: {meta['score']} {meta['unit']} "
                f"[{meta['threat_model']}, indep={meta['independent']}]{note}"
            )
        if result.warnings:
            print()
            print("Warnings:")
            for w in result.warnings:
                print(f"  ! {w}")

    return 0


def cmd_explain(args) -> int:
    """Show the decision tree used by compose()."""
    print(
        """layercomp decision tree
=======================

Given a stack of defense layers, the operator is chosen as follows:

  1. If ANY layer has threat_model = ADVERSARIAL, or if threat models are mixed
     → use min (weakest-link, most conservative). This matches:
        - ZK security: lambda_efetiva = min{lambda_alg, lambda_FRI, ...}
        - Container escape: attacker needs to break just one namespace/cap
        - Jurisdictional gates: one regulator denying is enough

  2. If ALL layers are CONSENSUS
     → use max (honest-majority; system fails only if majority fails). Matches:
        - BFT protocols
        - Multi-sig (m-of-n where n-m+1 must fail)

  3. If ALL layers are PASSIVE and all independent
     → use sum-in-dB (equivalent to product in linear). Matches:
        - EM shielding: SE_total_dB = SE_ns + SE_cgroup + ...
        - Statistical decorrelation of independent side channels
        - Noise attenuation stages

  4. If PASSIVE but layers are dependent
     → downgrade to min (with warning). Correlation invalidates additivity.

Notes
-----
- Mixed units emit a warning; composition assumes homogeneous units.
- "Independent" means: attacker cannot use one layer's weakness to bypass another.
- "Adversarial" is the default and safest assumption when in doubt.
"""
    )
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="layercomp",
        description="Compose defense layers with the correct algebraic operator (min/sum-dB/max)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subs = parser.add_subparsers(dest="command", required=True)

    p_score = subs.add_parser("score", help="Compute composed score for a defense stack")
    p_score.add_argument("file", help="Path to JSON file describing the layer stack")
    p_score.add_argument("--format", choices=["text", "json"], default="text")
    p_score.set_defaults(func=cmd_score)

    p_explain = subs.add_parser("explain", help="Show the decision tree used by compose()")
    p_explain.set_defaults(func=cmd_explain)

    args = parser.parse_args()
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
