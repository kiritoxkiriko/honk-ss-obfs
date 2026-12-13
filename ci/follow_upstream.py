"""Build each new Honk release from its exact upstream commit, without checkout."""

import json
import os
import re
import subprocess
import tempfile

UPSTREAM = "https://github.com/daeuniverse/honk.git"
PATCH = "498e76902362d59e60ab754b215ab62e8763ddf1"


def git(*args, **kwargs):
    return subprocess.check_output(["git", *args], **kwargs).decode().strip()


def tags(remote):
    refs = git("ls-remote", "--refs", "--tags", remote, "refs/tags/v*")
    return {line.split("refs/tags/")[1]: line.split()[0] for line in refs.splitlines()}


def eligible(tag):
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)(?:[-.](beta|rc)[.-]?(\d*))?", tag, re.I)
    if not match:
        return False
    version = tuple(map(int, match.groups()[:3]))
    stage = (match[4] or "stable").lower()
    return (*version, {"beta": 0, "rc": 1, "stable": 2}[stage], int(match[5] or 0)) >= (0, 1, 0, 0, 7)


def patched_tree(base):
    # Keep untrusted upstream files out of the runner's working tree.
    with tempfile.TemporaryDirectory() as directory:
        env = dict(os.environ, GIT_INDEX_FILE=directory + "/index")
        git("read-tree", base, env=env)
        patch = subprocess.check_output(
            ["git", "diff", "--binary", PATCH + "^", PATCH, "--", "crates"]
        )
        git("apply", "--cached", "--3way", input=patch, env=env)
        git("restore", "--source=HEAD", "--staged", "--", ".github/workflows",
            "ci/package-ss-core.sh", "ci/build-musl.sh", "ci/musl-builder.Dockerfile",
            "ci/follow_upstream.py", env=env)
        return git("write-tree", env=env)


def prepare(tag, expected):
    git("fetch", "--no-tags", UPSTREAM, "refs/tags/" + tag)
    if git("rev-parse", "FETCH_HEAD") != expected:
        raise ValueError("Upstream tag changed during fetch")
    base = git("rev-parse", "FETCH_HEAD^{commit}")
    tree = patched_tree(base)
    release = tag + "-obfs"
    sha = git("-c", "user.name=github-actions[bot]", "-c",
              "user.email=41898282+github-actions[bot]@users.noreply.github.com",
              "commit-tree", tree, "-p", base, "-m", "Apply SS HTTP obfs to " + tag)
    git("push", "origin", sha + ":refs/tags/" + release)
    return {"source_sha": sha, "release_tag": release}


def main():
    existing = tags("origin")
    releases = []
    failed = False
    for tag, oid in tags(UPSTREAM).items():
        if eligible(tag) and tag + "-obfs" not in existing:
            try:
                releases.append(prepare(tag, oid))
            except (subprocess.CalledProcessError, ValueError) as error:
                print(f"::error::Cannot prepare {tag}: {error}")
                failed = True
    print("Prepared", releases)
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print("releases=" + json.dumps(releases), file=output)
        print("failed=" + json.dumps(failed), file=output)


if __name__ == "__main__":
    main()
