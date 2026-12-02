"""Pick the calibration corpus from the HACS default integration list.

Samples the list with a fixed seed, asks GitHub (via the `gh` CLI) for stars and the
default-branch commit, then keeps the N most popular and N obscure ones. Commits are pinned
so the corpus is a stable regression set. Run once; re-run only to refresh deliberately.

    python calibration/select_corpus.py --default-list list.json --out calibration/corpus.json
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess

QUERY_REPO = (
    'r{i}: repository(owner: "{o}", name: "{n}") '
    "{{ nameWithOwner stargazerCount isArchived pushedAt defaultBranchRef {{ target {{ oid }} }} }}"
)


def graphql(pairs: list[tuple[str, str]]) -> dict:
    body = "query {" + " ".join(QUERY_REPO.format(i=i, o=o, n=n) for i, (o, n) in enumerate(pairs)) + "}"
    proc = subprocess.run(["gh", "api", "graphql", "-f", f"query={body}"], capture_output=True, text=True)
    # Missing/renamed repos make GraphQL return partial data plus errors: keep the data.
    return json.loads(proc.stdout).get("data") or {}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--default-list", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--sample", type=int, default=160)
    ap.add_argument("--per-bucket", type=int, default=15)
    ap.add_argument("--seed", type=int, default=2026)
    args = ap.parse_args()

    names = json.load(open(args.default_list, encoding="utf-8"))
    rng = random.Random(args.seed)
    sample = rng.sample(names, args.sample)

    rows = []
    for i in range(0, len(sample), 40):
        chunk = [tuple(n.split("/", 1)) for n in sample[i : i + 40]]
        for v in graphql(chunk).values():
            if v and v["defaultBranchRef"] and not v["isArchived"]:
                rows.append(
                    {
                        "repo": v["nameWithOwner"],
                        "stars": v["stargazerCount"],
                        "pushed_at": v["pushedAt"],
                        "sha": v["defaultBranchRef"]["target"]["oid"],
                    }
                )
    rows.sort(key=lambda r: -r["stars"])
    popular = rows[: args.per_bucket]
    # Obscure: the least-starred of the sample, so rules face unpolished code.
    obscure = rows[-args.per_bucket :]
    corpus = [dict(r, bucket="popular") for r in popular] + [dict(r, bucket="obscure") for r in obscure]
    json.dump({"seed": args.seed, "source": "hacs/default integration", "repos": corpus},
              open(args.out, "w", encoding="utf-8"), indent=2)
    print(f"{len(rows)} usable of {len(sample)} sampled; kept {len(corpus)}")


if __name__ == "__main__":
    main()
