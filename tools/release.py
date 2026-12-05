"""Validate workspace releases and publish versions not already on crates.io."""

import argparse
import json
from pathlib import Path
import subprocess
from urllib.error import HTTPError
from urllib.request import Request, urlopen


REPO_ROOT = Path(__file__).resolve().parents[1]


def workspace_packages():
    result = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=REPO_ROOT,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    metadata = json.loads(result.stdout)
    members = set(metadata["workspace_members"])
    return [package for package in metadata["packages"] if package["id"] in members]


def release_version(packages):
    versions = {package["version"] for package in packages}
    if len(versions) != 1:
        raise ValueError("All workspace packages must have the same release version")
    for package in packages:
        if package["publish"] != ["crates-io"]:
            raise ValueError(f"{package['name']} must publish only to crates.io")
    return versions.pop()


def is_published(package):
    name, version = package["name"], package["version"]
    request = Request(
        f"https://crates.io/api/v1/crates/{name}/{version}",
        headers={"User-Agent": "zstdr-release (https://github.com/jafreck/zstdr)"},
    )
    try:
        with urlopen(request, timeout=30) as response:
            published = json.load(response)["version"]
    except HTTPError as error:
        error.close()
        if error.code == 404:
            return False
        raise
    if published["num"] != version or published["yanked"]:
        raise ValueError(f"Unexpected or yanked registry version for {name} {version}")
    return True


def publish(packages):
    release_version(packages)
    excluded = []
    for package in packages:
        if is_published(package):
            print(f"Already published: {package['name']} {package['version']}", flush=True)
            excluded.extend(["--exclude", package["name"]])
    if len(excluded) == 2 * len(packages):
        print("All workspace crate versions are already published.")
        return
    subprocess.run(
        ["cargo", "publish", "--workspace", "--locked", *excluded],
        cwd=REPO_ROOT,
        check=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["check", "publish"])
    args = parser.parse_args()
    packages = workspace_packages()
    if args.command == "check":
        print(release_version(packages))
    else:
        publish(packages)


if __name__ == "__main__":
    main()
