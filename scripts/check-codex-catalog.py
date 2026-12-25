"""Compare a local Codex release snapshot with SecretMask's explicit rules.

Usage: python3 -I scripts/check-codex-catalog.py models.rs models.json
Use codex-rs/protocol/src/models.rs and codex-rs/models-manager/models.json
from the same trusted tag. This audit tool never downloads or updates rules.
"""
import json
from pathlib import Path
import re
import sys


def region(text, start, end):
    if text.count(start) != 1 or end not in text.split(start, 1)[1]:
        raise ValueError("Source structure changed. Review the comparison script.")
    return text.split(start, 1)[1].split(end, 1)[0]


def id_pairs(rust):
    body = region(rust, "pub fn id_prefix(&self)", "\n    }")
    arms = region(body, "match self {", "\n        }")
    pairs = set()
    for arm in arms.split(","):
        if not arm.strip():
            continue
        left, right = arm.strip().split("=>")
        match = re.fullmatch(r'Some\("([a-z0-9]+)"\)|None', right.strip())
        for variant in left.split("|"):
            kind = re.fullmatch(r"Self::([A-Za-z0-9]+)(?:\s*\{ \.\. \})?", variant.strip())
            if not kind or not match:
                raise ValueError("Review Codex ID rules manually. Unexpected Rust syntax.")
            if match[1]:
                name = re.sub(r"(?<!^)(?=[A-Z])", "_", kind[1]).lower()
                pairs.add((name, match[1]))
    if ("agent_message", "amsg") not in pairs:
        raise ValueError("Missing reference ID in Codex source. Check the selected version.")
    return pairs


def policy_pairs(policy):
    body = region(policy, "static Item? Describe(", "};")
    pairs = set()
    for line in body.splitlines():
        if '=> new(' in line:
            kinds, rule = line.split("=>")
            prefix = re.match(r'\s*new\("([a-z0-9]+)_",', rule)
            if not prefix:
                raise ValueError("Review SecretMask's ID table format.")
            for kind in re.findall(r'"([a-z_]+)"', kinds):
                pairs.add((kind, prefix[1]))
    return pairs


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    root = Path(__file__).resolve().parents[1]
    policy = (root / "src/CodexProtocol.cs").read_text()
    upstream = id_pairs(Path(sys.argv[1]).read_text())
    slugs = {model["slug"] for model in json.loads(Path(sys.argv[2]).read_text())["models"]}
    models = set(re.findall(r'"([a-z0-9.-]+)"', region(policy, "public static bool IsKnownModel(", ";")))
    if not slugs or not models:
        raise ValueError("Empty model catalog. Review manually.")
    accepted = policy_pairs(policy)
    # File search is also supported for Responses. Generated images are refused.
    extra = {("file_search_call", "fs")}
    blocked = {("image_generation_call", "ig")}
    problems = {
        "Unreviewed Codex ID pairs": upstream - accepted - blocked,
        "Review stale or unexpected SecretMask pairs": accepted - upstream - extra,
        "Blocked type in ID exceptions": accepted & blocked,
        "Unreviewed Codex models": slugs - models,
        "Review stale model entries": models - slugs,
    }
    if any(problems.values()):
        for reason, entries in problems.items():
            if entries:
                print(reason, sorted(entries))
        raise SystemExit(1)
    print(f"Reviewed {len(upstream)} Codex ID pairs ({len(upstream & blocked)} blocked) and {len(slugs)} model slugs.")
    print("This comparison checks names only. Run the synthetic masking and replay checks separately.")


if __name__ == "__main__":
    main()
