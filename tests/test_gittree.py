"""Reading a repository: only the commits audited are fetched, and memory stays bounded."""

import subprocess

import pytest
from test_diff import BASE, Repo

from ha_customs import gittree
from ha_customs.diff import diff
from ha_customs.gittree import GitError, clone, materialize, resolve


@pytest.fixture
def hosted(tmp_path, monkeypatch):
    """A repository published as OWNER/REPO "o/r" on a fake GitHub: a bare copy served over file://."""
    repo = Repo(tmp_path / "work")
    repo.release("v1", {BASE + "__init__.py": "X = 1\n"}, manifest={})
    repo.release("v2", {BASE + "__init__.py": "X = 2\n"})
    repo.release("v3", {BASE + "__init__.py": "import os\nos.system('ls')\n"})
    repo.git("tag", "-a", "annotated", "-m", "a release", "v2")
    server = tmp_path / "github"
    (server / "o").mkdir(parents=True)
    subprocess.run(["git", "clone", "-q", "--bare", str(repo.path), str(server / "o" / "r.git")], check=True)
    # As on GitHub: a commit reachable from a ref can be fetched by its full SHA.
    subprocess.run(["git", "-C", str(server / "o" / "r.git"), "config", "uploadpack.allowReachableSHA1InWant", "true"],
                   check=True)
    monkeypatch.setattr(gittree, "GITHUB", server.as_uri() + "/")
    return repo


def shallow(path):
    return subprocess.run(["git", "-C", str(path), "rev-parse", "--is-shallow-repository"], check=True,
                          capture_output=True, text=True).stdout.strip() == "true"


def commits(path):
    out = subprocess.run(["git", "-C", str(path), "rev-list", "--all"], check=True, capture_output=True, text=True)
    return len(out.stdout.split())


def test_only_the_audited_tags_are_fetched(hosted, tmp_path):
    dest = clone("o/r", tmp_path / "c.git", ["v1", "v3"])
    assert shallow(dest) and commits(dest) == 2
    assert resolve(dest, "v3") == resolve(hosted.path, "v3")
    tree = materialize(dest, "v3", tmp_path / "t" / "repo")
    assert (tree.root / BASE / "__init__.py").read_text() == "import os\nos.system('ls')\n"


def test_an_annotated_tag_resolves_to_its_commit(hosted, tmp_path):
    dest = clone("o/r", tmp_path / "c.git", ["annotated"])
    assert shallow(dest) and resolve(dest, "annotated") == resolve(hosted.path, "v2")


def test_a_full_commit_sha_is_fetched_alone(hosted, tmp_path):
    sha = resolve(hosted.path, "v2")
    dest = clone("o/r", tmp_path / "c.git", [sha])
    assert shallow(dest) and resolve(dest, sha) == sha


def test_an_abbreviated_sha_falls_back_to_the_whole_history(hosted, tmp_path):
    ref = resolve(hosted.path, "v2")[:7]  # GitHub cannot serve one by name
    dest = clone("o/r", tmp_path / "c.git", ["v1", ref])
    assert not shallow(dest) and commits(dest) == 3
    assert resolve(dest, ref) == resolve(hosted.path, "v2")


def test_head_is_the_repository_default_branch(hosted, tmp_path):
    dest = clone("o/r", tmp_path / "c.git", ["HEAD"])
    assert shallow(dest) and resolve(dest, "HEAD") == resolve(hosted.path, "v3")


def test_an_unknown_ref_is_still_an_error(hosted, tmp_path):
    dest = clone("o/r", tmp_path / "c.git", ["v9"])
    with pytest.raises(GitError):
        resolve(dest, "v9")


def test_diff_of_a_hosted_repository_reads_only_two_commits(hosted, tmp_path, monkeypatch):
    seen = []
    real = gittree.clone
    monkeypatch.setattr("ha_customs.diff.clone", lambda repo, dest, refs=(): seen.append(refs) or real(repo, dest, refs))
    report = diff("o/r", "v2", "v3")
    assert seen == [["v2", "v3"]] and [f.rule_id for f in report.findings] == ["CODE010"]


def test_blobs_are_read_in_bounded_batches(tmp_path, monkeypatch):
    repo = Repo(tmp_path / "big")
    files = {BASE + "a.py": "a" * 30, BASE + "b.py": "b" * 5, BASE + "c.py": "c" * 5, BASE + "d.bin": b"\0" * 40}
    repo.release("v1", files, manifest={})
    batches = []
    real = gittree.git

    def spy(path, *args, data=None):
        out = real(path, *args, data=data)
        if args[:2] == ("cat-file", "--batch"):
            batches.append(len(out))
        return out

    monkeypatch.setattr(gittree, "git", spy)
    monkeypatch.setattr(gittree, "BATCH_BYTES", 12)
    tree = materialize(repo.path, "v1", tmp_path / "t" / "repo")
    for name, content in files.items():
        expected = content if isinstance(content, bytes) else content.encode()
        assert (tree.root / name).read_bytes() == expected
    # A blob larger than a batch is read alone; small ones share one. Never the whole tree at once.
    assert len(batches) > 2 and max(batches) < sum(len(c) for c in files.values()) + 200
