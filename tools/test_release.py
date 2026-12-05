import unittest
from urllib.error import HTTPError
from unittest.mock import patch

import release


def package(name, version="0.1.0"):
    return {"name": name, "version": version, "publish": ["crates-io"]}


class ReleaseTests(unittest.TestCase):
    def test_mixed_versions_rejected_before_publishing(self):
        with patch.object(release, "is_published") as query:
            with self.assertRaises(ValueError):
                release.publish([package("zstdr-accel"), package("zstdr", "0.2.0")])
            query.assert_not_called()

    def test_registry_failures_not_treated_as_unpublished(self):
        for status in [403, 429, 500]:
            with self.subTest(status=status):
                error = HTTPError("https://crates.io", status, "failure", {}, None)
                with patch.object(release, "urlopen", side_effect=error):
                    with self.assertRaises(HTTPError):
                        release.is_published(package("zstdr"))

    def test_missing_registry_version_is_unpublished(self):
        error = HTTPError("https://crates.io", 404, "not found", {}, None)
        with patch.object(release, "urlopen", side_effect=error):
            self.assertFalse(release.is_published(package("zstdr")))

    def test_yanked_version_prevents_release(self):
        with patch.object(release, "urlopen"):
            with patch.object(
                release.json, "load", return_value={"version": {"num": "0.1.0", "yanked": True}}
            ):
                with self.assertRaises(ValueError):
                    release.is_published(package("zstdr"))

    def test_resume_excludes_only_previously_published_packages(self):
        packages = [package("zstdr-accel"), package("zstdr"), package("zstdr-cli")]
        with patch.object(release, "is_published", side_effect=[True, False, False]):
            with patch.object(release.subprocess, "run") as run:
                release.publish(packages)
                run.assert_called_once_with(
                    [
                        "cargo", "publish", "--workspace", "--locked",
                        "--exclude", "zstdr-accel",
                    ],
                    cwd=release.REPO_ROOT,
                    check=True,
                )

    def test_bootstrapped_workspace_does_not_republish(self):
        with patch.object(release, "is_published", return_value=True):
            with patch.object(release.subprocess, "run") as run:
                release.publish([package("zstdr-accel"), package("zstdr"), package("zstdr-cli")])
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
