"""Tests for the Lotus Store repository generator.

Run: python3 -I -m unittest discover -s tools/lotus-repo/tests -v
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import lotus_repo as lr  # noqa: E402

KEY = "a" * 64
OTHER = "b" * 64


def app(**kw) -> lr.AppConfig:
    base = dict(
        id="org.example.app",
        github="example/app",
        signer=KEY,
        name="Example",
        summary="An example",
        categories=["System"],
        license="GPL-3.0-only",
        source="https://github.com/example/app",
        reviewed="test",
        asset=r"app-.*\.apk",
    )
    base.update(kw)
    return lr.AppConfig(**base)


def info(code=2, signers=(KEY,), package="org.example.app", abis=(), debuggable=False):
    return lr.ApkInfo(
        package=package,
        version_code=code,
        version_name=f"{code}.0",
        min_sdk=23,
        target_sdk=35,
        nativecode=list(abis),
        permissions=[{"name": "android.permission.INTERNET"}],
        features=[],
        debuggable=debuggable,
        signers=list(signers),
    )


_ids = iter(range(1000, 10**6))


def release(tag, *assets, published="2026-12-01T00:00:00Z", pre=False, draft=False):
    return {
        "tag_name": tag,
        "published_at": published,
        "prerelease": pre,
        "draft": draft,
        "assets": [
            {
                "id": next(_ids),
                "name": name,
                "size": size,
                "browser_download_url": f"https://github.com/example/app/releases/download/{tag}/{name}",
            }
            for name, size in assets
        ],
    }


class Fetcher:
    """Pretends to download: each URL gives the ApkInfo registered for it."""

    def __init__(self, infos):
        self.infos = infos
        self.calls = []

    def __call__(self, asset, limit):
        self.calls.append(asset["name"])
        url = asset["browser_download_url"]
        return hashlib.sha256(url.encode()).hexdigest(), 100, self.infos[asset["name"]]


def listed_codes(state):
    return sorted(r["code"] for r in state["releases"])


class Rules(unittest.TestCase):
    def test_the_pinned_signer_is_taken(self):
        f = Fetcher({"app-1.apk": info(1)})
        s = lr.update_app(app(), {}, [release("v1", ("app-1.apk", 100))], [], f)
        self.assertEqual(listed_codes(s), [1])
        self.assertEqual(s["max_code"], 1)

    def test_another_signer_is_refused(self):
        f = Fetcher({"app-1.apk": info(1, signers=(OTHER,))})
        s = lr.update_app(app(), {}, [release("v1", ("app-1.apk", 100))], [], f)
        self.assertEqual(s["releases"], [])
        self.assertIn("not the pinned", next(iter(s["seen"].values())))

    def test_a_key_rotation_goes_back_to_review(self):
        f = Fetcher({"app-1.apk": info(1, signers=(KEY, OTHER))})
        s = lr.update_app(app(), {}, [release("v1", ("app-1.apk", 100))], [], f)
        self.assertEqual(s["releases"], [])
        self.assertIn("back to review", next(iter(s["seen"].values())))

    def test_a_lower_version_is_refused(self):
        f = Fetcher({"app-5.apk": info(5), "app-3.apk": info(3)})
        s = lr.update_app(app(), {}, [release("v5", ("app-5.apk", 100))], [], f)
        later = release("v3", ("app-3.apk", 100), published="2026-12-10T00:00:00Z")
        s = lr.update_app(app(), s, [later], [], f)
        self.assertEqual(listed_codes(s), [5])
        self.assertTrue(any("lower than 5" in v for v in s["seen"].values()))

    def test_the_same_version_again_only_as_another_cpu_split(self):
        f = Fetcher(
            {
                "app-arm64.apk": info(7, abis=("arm64-v8a",)),
                "app-x86_64.apk": info(7, abis=("x86_64",)),
                "app-arm64-again.apk": info(7, abis=("arm64-v8a",)),
                "app-universal.apk": info(7),
            }
        )
        rel = release(
            "v7",
            ("app-arm64.apk", 100),
            ("app-x86_64.apk", 100),
            ("app-arm64-again.apk", 100),
            ("app-universal.apk", 100),
        )
        s = lr.update_app(app(), {}, [rel], [], f)
        self.assertEqual(len(s["releases"]), 2)
        refused = [v for v in s["seen"].values() if v.startswith("refused")]
        self.assertEqual(len(refused), 2)

    def test_wrong_package_and_debuggable_builds_are_refused(self):
        f = Fetcher(
            {
                "app-a.apk": info(1, package="org.evil.lookalike"),
                "app-b.apk": info(2, debuggable=True),
            }
        )
        s = lr.update_app(app(), {}, [release("v1", ("app-a.apk", 1), ("app-b.apk", 1))], [], f)
        self.assertEqual(s["releases"], [])

    def test_only_stable_releases_matching_files_under_the_limit(self):
        f = Fetcher({"app-1.apk": info(1)})
        rels = [
            release("beta", ("app-2.apk", 100), pre=True),
            release("draft", ("app-3.apk", 100), draft=True),
            release("v1", ("app-1.apk", 100), ("other.apk", 100), ("app-1.apk.idsig", 5)),
            release("big", ("app-9.apk", 200 << 20), published="2026-11-01T00:00:00Z"),
        ]
        s = lr.update_app(app(), {}, rels, [], f)
        self.assertEqual(f.calls, ["app-1.apk"], "nothing else is even downloaded")
        self.assertEqual(listed_codes(s), [1])
        self.assertTrue(any("over the limit" in v for v in s["seen"].values()))

    def test_a_seen_asset_is_not_fetched_again_and_a_network_error_is_retried(self):
        f = Fetcher({"app-1.apk": info(1)})
        rel = release("v1", ("app-1.apk", 100))
        s = lr.update_app(app(), {}, [rel], [], f)
        lr.update_app(app(), s, [rel], [], f)
        self.assertEqual(f.calls, ["app-1.apk"])

        def flaky(asset, limit):
            raise lr.Transient("offline")

        rel2 = release("v2", ("app-2.apk", 100))
        s2 = lr.update_app(app(), s, [rel2], [], flaky)
        self.assertNotIn(str(rel2["assets"][0]["id"]), s2["seen"])

    def test_a_github_digest_that_disagrees_is_refused(self):
        f = Fetcher({"app-1.apk": info(1)})
        rel = release("v1", ("app-1.apk", 100))
        rel["assets"][0]["digest"] = "sha256:" + "0" * 64
        s = lr.update_app(app(), {}, [rel], [], f)
        self.assertEqual(s["releases"], [])

    def test_revoked_versions_are_never_listed(self):
        pulls = lr.parse_revoked("org.example.app <3 * security\n")
        f = Fetcher({"app-2.apk": info(2), "app-4.apk": info(4)})
        s = lr.update_app(app(), {}, [release("v2", ("app-2.apk", 1))], [], f)
        self.assertEqual([r["code"] for r in lr.shown(app(), s, pulls)], [])
        s = lr.update_app(
            app(), s, [release("v4", ("app-4.apk", 1), published="2026-12-09T00:00:00Z")], pulls, f
        )
        self.assertEqual([r["code"] for r in lr.shown(app(), s, pulls)], [4])
        pulls = lr.parse_revoked(f"org.example.app * {KEY} stolen-key\n")
        self.assertEqual(lr.shown(app(), s, pulls), [])

    def test_only_the_newest_versions_are_shown(self):
        f = Fetcher({f"app-{n}.apk": info(n) for n in range(1, 6)})
        rels = [
            release(f"v{n}", (f"app-{n}.apk", 1), published=f"2026-12-0{n}T00:00:00Z")
            for n in range(1, 6)
        ]
        s = lr.update_app(app(keep=5), {}, rels, [], f)
        self.assertEqual([r["code"] for r in lr.shown(app(keep=2), s, [])], [5, 4])


class Parsing(unittest.TestCase):
    APKSIGNER = """Verifies
Verified using v1 scheme (JAR signing): true
Verified using v2 scheme (APK Signature Scheme v2): true
Verified using v3 scheme (APK Signature Scheme v3): true
Number of signers: 1
V3.0 Signer: certificate DN: CN=Christian Schabesberger, C=DE
V3.0 Signer: certificate SHA-256 digest: cb84069bd68116bafae5ee4ee5b08a567aa6d898404e7cb12f9e756df5cf5cab
V3.0 Signer: public key SHA-256 digest: e3852537c83a234edbe5d6f393a760c413e013c00177a440172d75074b980a62
"""
    BADGING = """package: name='org.schabi.newpipe' versionCode='1017' versionName='0.29.3' platformBuildVersionName='17'
install-location:'auto'
minSdkVersion:'23'
targetSdkVersion:'35'
uses-permission: name='android.permission.INTERNET'
uses-permission: name='android.permission.WRITE_EXTERNAL_STORAGE' maxSdkVersion='28'
uses-permission: name='android.permission.INTERNET'
feature-group: label=''
  uses-feature: name='android.hardware.touchscreen'
  uses-feature-not-required: name='android.software.leanback'
native-code: 'arm64-v8a' 'armeabi-v7a' 'x86' 'x86_64'
"""

    def test_apksigner_output(self):
        self.assertEqual(
            lr.parse_signers(self.APKSIGNER),
            ["cb84069bd68116bafae5ee4ee5b08a567aa6d898404e7cb12f9e756df5cf5cab"],
        )
        with self.assertRaises(lr.Refused):
            lr.parse_signers("DOES NOT VERIFY\n")

    def test_badging_output(self):
        b = lr.parse_badging(self.BADGING)
        self.assertEqual((b["package"], b["version_code"], b["version_name"]),
                         ("org.schabi.newpipe", 1017, "0.29.3"))
        self.assertEqual((b["min_sdk"], b["target_sdk"]), (23, 35))
        self.assertEqual(b["nativecode"], ["arm64-v8a", "armeabi-v7a", "x86", "x86_64"])
        self.assertEqual(
            b["permissions"],
            [
                {"name": "android.permission.INTERNET"},
                {"name": "android.permission.WRITE_EXTERNAL_STORAGE", "maxSdkVersion": 28},
            ],
        )
        self.assertEqual(b["features"], ["android.hardware.touchscreen"])
        self.assertFalse(b["debuggable"])
        self.assertTrue(lr.parse_badging(self.BADGING + "application-debuggable\n")["debuggable"])

    def test_the_revoke_list_reads_as_the_store_reads_it(self):
        pulls = lr.parse_revoked(
            "# comment\norg.bad * * malware\norg.old <40 * security # fixed in 40\n"
            f"org.key * {KEY.upper()} stolen-key\n"
        )
        self.assertEqual(lr.pulled(pulls, "org.bad", 1, None), "malware")
        self.assertEqual(lr.pulled(pulls, "org.old", 39, None), "security")
        self.assertIsNone(lr.pulled(pulls, "org.old", 40, None))
        self.assertEqual(lr.pulled(pulls, "org.key", 5, KEY), "stolen-key")
        self.assertIsNone(lr.pulled(pulls, "org.key", 5, OTHER))
        self.assertIsNone(lr.pulled(pulls, "org.key", 5, None))
        for bad in ("org.x sometimes * malware", "org.x * * bad-reason", "org.x * *", "org.x * zz malware"):
            with self.assertRaises(ValueError, msg=bad):
                lr.parse_revoked(bad)

    def test_the_published_lists_read(self):
        public = Path(__file__).resolve().parent.parent / "public"
        if not (public / "apps.toml").exists():  # in the public repo, the lists sit above bot/
            public = Path(__file__).resolve().parent.parent.parent
        self.assertGreaterEqual(len(lr.load_apps(public / "apps.toml")), 1)
        lr.parse_revoked((public / "revoked.txt").read_text())

    def test_a_bad_app_list_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "apps.toml"
            p.write_text('[[app]]\nid = "org.x.y"\ngithub = "x/y"\nsigner = "zz"\nname = "X"\n'
                         'summary = "s"\ncategories = []\nlicense = "MIT"\n'
                         'source = "https://x"\nreviewed = "t"\n')
            with self.assertRaises(ValueError):
                lr.load_apps(p)


def build_args(d: Path, revoked: str, unsigned=True) -> argparse.Namespace:
    (d / "apps.toml").write_text(
        '[[app]]\nid = "org.example.app"\ngithub = "example/app"\n'
        f'signer = "{KEY}"\nname = "Example"\nsummary = "An example"\n'
        'categories = ["System"]\nlicense = "GPL-3.0-only"\n'
        'source = "https://github.com/example/app"\nreviewed = "test"\nasset = "app-.*\\\\.apk"\n'
    )
    (d / "revoked.txt").write_text(revoked)
    f = Fetcher({"app-1.apk": info(1), "app-2.apk": info(2)})

    def fetch_apk(r, dest):
        dest.write_bytes(b"apk")
        return r["sha256"]

    return argparse.Namespace(
        apps=str(d / "apps.toml"),
        state=str(d / "state.json"),
        revoked=str(d / "revoked.txt"),
        out=str(d / "site"),
        address="https://example.org/repo",
        icon=None,
        unsigned=unsigned,
        offline=True,
        releases=lambda repo: [
            release("v1", ("app-1.apk", 1), published="2026-12-01T00:00:00Z"),
            release("v2", ("app-2.apk", 1), published="2026-12-02T00:00:00Z"),
        ],
        fetch_and_inspect=f,
        fetch_apk=fetch_apk,
    )


class Index(unittest.TestCase):
    def test_the_index_is_f_droid_index_v2_and_its_entry_vouches_for_it(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            lr.build(build_args(d, ""))
            site = d / "site"
            entry = json.loads((site / "entry.json").read_text())
            index_bytes = (site / "index-v2.json").read_bytes()
            self.assertEqual(entry["index"]["name"], "/index-v2.json")
            self.assertEqual(entry["index"]["sha256"], hashlib.sha256(index_bytes).hexdigest())
            self.assertEqual(entry["index"]["size"], len(index_bytes))
            self.assertEqual(entry["index"]["numPackages"], 1)
            index = json.loads(index_bytes)
            self.assertEqual(index["repo"]["timestamp"], entry["timestamp"])
            pkg = index["packages"]["org.example.app"]
            self.assertEqual(pkg["metadata"]["preferredSigner"], KEY)
            self.assertEqual(pkg["metadata"]["name"], {"en-US": "Example"})
            codes = []
            for key, v in pkg["versions"].items():
                self.assertEqual(key, v["file"]["sha256"])
                self.assertEqual(v["manifest"]["signer"]["sha256"], [KEY])
                self.assertTrue((site / v["file"]["name"].lstrip("/")).exists())
                codes.append(v["manifest"]["versionCode"])
            self.assertEqual(sorted(codes), [1, 2])
            with zipfile.ZipFile(site / "entry.jar") as z:
                self.assertEqual(z.read("entry.json"), (site / "entry.json").read_bytes())
                self.assertEqual(z.read("revoked.txt"), b"")

    def test_the_timestamp_moves_only_on_a_change_and_never_back(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            lr.build(build_args(d, ""))
            first = json.loads((d / "site" / "entry.json").read_text())["timestamp"]
            lr.build(build_args(d, ""))
            again = json.loads((d / "site" / "entry.json").read_text())["timestamp"]
            self.assertEqual(first, again)
            lr.build(build_args(d, "org.example.app <2 * security\n"))
            site = d / "site"
            later = json.loads((site / "entry.json").read_text())["timestamp"]
            self.assertGreater(later, first)
            index = json.loads((site / "index-v2.json").read_text())
            versions = index["packages"]["org.example.app"]["versions"].values()
            self.assertEqual([v["manifest"]["versionCode"] for v in versions], [2])

    @unittest.skipUnless(
        shutil.which("keytool") and shutil.which("jarsigner"), "needs keytool and jarsigner"
    )
    def test_entry_jar_is_signed_as_f_droid_signs_it(self):
        try:
            lr.build_tools()
        except SystemExit:
            self.skipTest("needs Android build-tools (apksigner)")
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            ks = d / "test.p12"
            env = dict(os.environ, LOTUS_REPO_KEYSTORE=str(ks), LOTUS_REPO_KEYSTORE_PASSWORD="test-pass")
            subprocess.run(
                ["keytool", "-genkeypair", "-keystore", str(ks), "-storetype", "PKCS12",
                 "-alias", lr.KEY_ALIAS, "-keyalg", "RSA", "-keysize", "2048",
                 "-validity", "2", "-dname", "CN=test", "-storepass", "test-pass"],
                check=True, capture_output=True,
            )
            old = dict(os.environ)
            os.environ.update(env)
            try:
                lr.build(build_args(d, "org.bad * * malware\n", unsigned=False))
            finally:
                os.environ.clear()
                os.environ.update(old)
            jar = d / "site" / "entry.jar"
            v = subprocess.run(["jarsigner", "-verify", "-verbose", str(jar)],
                               capture_output=True, text=True)
            self.assertIn("jar verified", v.stdout)
            with zipfile.ZipFile(jar) as z:
                names = z.namelist()
                sf = next(n for n in names if n.endswith(".SF"))
                self.assertIn("SHA-256-Digest-Manifest", z.read(sf).decode())
                self.assertIn("Created-By: 1.0 (Android)", z.read(sf).decode())
                self.assertTrue(any(n.endswith(".RSA") for n in names))
                self.assertEqual(z.read("revoked.txt"), b"org.bad * * malware\n")
            # Tampering is caught.
            forged = d / "forged.jar"
            with zipfile.ZipFile(jar) as src, zipfile.ZipFile(forged, "w") as dst:
                for n in src.namelist():
                    data = src.read(n)
                    if n == "revoked.txt":
                        data = b""
                    dst.writestr(n, data)
            v = subprocess.run(["jarsigner", "-verify", "-strict", str(forged)],
                               capture_output=True, text=True)
            self.assertTrue(v.returncode != 0 or "jar verified" not in v.stdout, v.stdout)


if __name__ == "__main__":
    unittest.main()
