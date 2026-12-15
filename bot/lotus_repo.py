#!/usr/bin/env python3
"""The Lotus Store's own app repository ("developers' own releases", D105, D141).

Follows each listed app's GitHub releases and publishes them as an F-Droid index v2
repository (`entry.json`, `index-v2.json`, the signed `entry.jar`), which the Lotus Store
checks exactly as it checks F-Droid's (apps/store/src/jar.rs, catalog.rs).

Rules the bot keeps (docs/plans/lotus-platform.md, M1, "More safeguards"):
- An app is in the list only after its first version was reviewed by us; the list pins
  the SHA-256 of its signing certificate at that review.
- Only stable releases (no drafts, no pre-releases), only the release's own `.apk`
  assets, over HTTPS, under a size limit.
- Every APK must verify with apksigner, have exactly one signer, and that signer must be
  the pinned one. A key change (even a v3.1 rotation) is refused: it goes back to review.
- Its package must be the listed one, and it must not be debuggable.
- Never a lower versionCode than the highest already listed for the app, so an old build
  can't be pushed as an update. The same versionCode again only as another CPU kind's
  split of the same release.
- A version on the revoke list (`revoked.txt`, the Store's own format) is never listed;
  the list is also signed inside `entry.jar` for the Store to read.

What it accepted is kept in `state.json` (committed back by the bot), so each run only
downloads new releases to check them, plus the listed APKs to publish them.

Usage (stdlib only; run with `python3 -I`):
  lotus_repo.py build --apps apps.toml --state state.json --revoked revoked.txt \
      --out _site/repo --address https://example.org/repo
Signing needs LOTUS_REPO_KEYSTORE (path to the PKCS#12 keystore) and
LOTUS_REPO_KEYSTORE_PASSWORD; `--unsigned` skips it (tests, dry runs).
GITHUB_TOKEN, if set, is used for GitHub's API (more requests an hour).
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path

INDEX_VERSION = 30000  # what F-Droid's own entry.json says (checked 2026-12-15)
KEY_ALIAS = "lotus-repo"
DEFAULT_SIZE_LIMIT_MB = 95  # GitHub Pages refuses files over 100 MB
DEFAULT_KEEP = 3  # versions listed per app
SITE_BUDGET = 900 << 20  # GitHub Pages sites should stay under 1 GB
REASONS = {"malware", "stolen-key", "privacy", "security"}
HEX64 = re.compile(r"^[0-9a-f]{64}$")
PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
USER_AGENT = "lotus-repo-bot"


class Refused(Exception):
    """An asset the bot won't list, and why. Remembered: it isn't tried again."""


class Transient(Exception):
    """Couldn't check an asset this time (network); tried again on the next run."""


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------- the list


@dataclasses.dataclass
class AppConfig:
    id: str
    github: str
    signer: str
    name: str
    summary: str
    categories: list[str]
    license: str
    source: str
    reviewed: str
    issues: str = ""
    website: str = ""
    asset: str = r".*\.apk"
    metadata: str = ""  # fastlane folder in the app's repo, for its icon and description
    size_limit_mb: int = DEFAULT_SIZE_LIMIT_MB
    keep: int = DEFAULT_KEEP


def load_apps(path: Path) -> list[AppConfig]:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    apps = []
    for raw in data.get("app", []):
        fields = {f.name for f in dataclasses.fields(AppConfig)}
        unknown = set(raw) - fields
        if unknown:
            raise ValueError(f"{raw.get('id', '?')}: unknown fields {sorted(unknown)}")
        app = AppConfig(**raw)
        app.signer = app.signer.lower()
        if not PACKAGE.match(app.id):
            raise ValueError(f"{app.id}: not a package name")
        if not REPO.match(app.github):
            raise ValueError(f"{app.id}: github must be owner/repo")
        if not HEX64.match(app.signer):
            raise ValueError(f"{app.id}: signer must be a certificate's SHA-256, hex")
        if not app.name or not app.summary or not app.license or not app.source:
            raise ValueError(f"{app.id}: name, summary, license and source are needed")
        if not app.source.startswith("https://"):
            raise ValueError(f"{app.id}: source must be an https link")
        re.compile(app.asset)
        if not 1 <= app.size_limit_mb <= DEFAULT_SIZE_LIMIT_MB:
            raise ValueError(f"{app.id}: size_limit_mb must be 1..{DEFAULT_SIZE_LIMIT_MB}")
        if not 1 <= app.keep <= 10:
            raise ValueError(f"{app.id}: keep must be 1..10")
        apps.append(app)
    ids = [a.id for a in apps]
    if len(set(ids)) != len(ids):
        raise ValueError("an app is listed twice")
    return apps


# ---------------------------------------------------------------------- the revoke list


@dataclasses.dataclass(frozen=True)
class Pull:
    package: str
    below: int | None  # version codes below this; None: every version
    signer: str | None
    reason: str

    def matches(self, package: str, code: int, signer: str | None) -> bool:
        return (
            self.package == package
            and (self.below is None or code < self.below)
            and (self.signer is None or (signer or "").lower() == self.signer)
        )


def parse_revoked(text: str) -> list[Pull]:
    """`package versions signer reason` lines, as apps/store/src/revoke.rs reads them.
    Stricter than the Store: a line that doesn't read is an error, not skipped."""
    pulls = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        f = line.split()
        if len(f) != 4:
            raise ValueError(f"revoked.txt:{n}: needs 4 fields")
        package, versions, signer, reason = f
        if versions == "*":
            below = None
        elif versions.startswith("<") and versions[1:].isdigit():
            below = int(versions[1:])
        else:
            raise ValueError(f"revoked.txt:{n}: versions must be * or <N")
        if signer != "*" and not HEX64.match(signer.lower()):
            raise ValueError(f"revoked.txt:{n}: signer must be * or a SHA-256")
        if reason not in REASONS:
            raise ValueError(f"revoked.txt:{n}: reason must be one of {sorted(REASONS)}")
        pulls.append(Pull(package, below, None if signer == "*" else signer.lower(), reason))
    return pulls


def pulled(pulls: list[Pull], package: str, code: int, signer: str | None) -> str | None:
    return next((p.reason for p in pulls if p.matches(package, code, signer)), None)


# ------------------------------------------------------------------- Android's own tools


def build_tools() -> Path:
    """The newest Android build-tools folder (apksigner, aapt2)."""
    if os.environ.get("LOTUS_BUILD_TOOLS"):
        return Path(os.environ["LOTUS_BUILD_TOOLS"])
    for var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        root = os.environ.get(var)
        if root and (Path(root) / "build-tools").is_dir():
            dirs = sorted(
                (Path(root) / "build-tools").iterdir(),
                key=lambda p: [int(x) if x.isdigit() else 0 for x in re.split(r"[.-]", p.name)],
            )
            for d in reversed(dirs):
                if (d / "apksigner").exists() and (d / "aapt2").exists():
                    return d
    raise SystemExit("no Android build-tools found: set ANDROID_HOME or LOTUS_BUILD_TOOLS")


@dataclasses.dataclass
class ApkInfo:
    package: str
    version_code: int
    version_name: str
    min_sdk: int
    target_sdk: int | None
    nativecode: list[str]
    permissions: list[dict]
    features: list[str]
    debuggable: bool
    signers: list[str]  # distinct certificate SHA-256s


def parse_signers(out: str) -> list[str]:
    """Certificate SHA-256s from `apksigner verify --print-certs --verbose`."""
    if not out.startswith("Verifies"):
        raise Refused("apksigner doesn't verify it")
    found = re.findall(r"certificate SHA-256 digest: ([0-9a-f]{64})", out)
    return sorted(set(found))


def parse_badging(out: str) -> dict:
    """What the index needs from `aapt2 dump badging`."""

    def attr(line: str, key: str) -> str | None:
        m = re.search(rf"\b{key}='([^']*)'", line)
        return m.group(1) if m else None

    info = {
        "nativecode": [],
        "permissions": [],
        "features": [],
        "debuggable": False,
        "min_sdk": 1,
        "target_sdk": None,
    }
    for line in out.splitlines():
        if line.startswith("package:"):
            info["package"] = attr(line, "name")
            info["version_code"] = int(attr(line, "versionCode") or "0")
            info["version_name"] = attr(line, "versionName") or ""
        elif line.startswith(("minSdkVersion:", "sdkVersion:")):
            v = line.split(":", 1)[1].strip("'")
            info["min_sdk"] = int(v) if v.isdigit() else 1
        elif line.startswith("targetSdkVersion:"):
            v = line.split(":", 1)[1].strip("'")
            info["target_sdk"] = int(v) if v.isdigit() else None
        elif line.startswith("native-code:"):
            info["nativecode"] = re.findall(r"'([^']+)'", line)
        elif line.startswith(("uses-permission:", "uses-permission-sdk-23:")):
            name = attr(line, "name")
            if name and name not in {p["name"] for p in info["permissions"]}:
                perm = {"name": name}
                if attr(line, "maxSdkVersion"):
                    perm["maxSdkVersion"] = int(attr(line, "maxSdkVersion"))
                info["permissions"].append(perm)
        elif line.strip().startswith("uses-feature:"):
            name = attr(line, "name")
            if name and name not in info["features"]:
                info["features"].append(name)
        elif line.startswith("application-debuggable"):
            info["debuggable"] = True
    if not info.get("package"):
        raise Refused("aapt2 couldn't read its manifest")
    return info


def inspect_apk(path: Path) -> ApkInfo:
    tools = build_tools()
    v = subprocess.run(
        [str(tools / "apksigner"), "verify", "--print-certs", "--verbose", str(path)],
        capture_output=True,
        text=True,
    )
    if v.returncode != 0:
        raise Refused("apksigner doesn't verify it")
    signers = parse_signers(v.stdout)
    b = subprocess.run(
        [str(tools / "aapt2"), "dump", "badging", str(path)], capture_output=True, text=True
    )
    if b.returncode != 0:
        raise Refused("aapt2 couldn't read it")
    return ApkInfo(signers=signers, **parse_badging(b.stdout))


# ------------------------------------------------------------------------------ network


def _request(url: str) -> urllib.request.Request:
    if not url.startswith("https://"):
        raise Refused(f"not https: {url}")
    headers = {"User-Agent": USER_AGENT}
    host = urllib.parse.urlparse(url).hostname or ""
    if host == "api.github.com":
        headers["Accept"] = "application/vnd.github+json"
        if os.environ.get("GITHUB_TOKEN"):
            headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    return urllib.request.Request(url, headers=headers)


class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.startswith("https://"):
            raise Refused(f"redirected off https: {newurl}")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        # Never carry our token to another host (release downloads redirect away).
        if new is not None and urllib.parse.urlparse(newurl).hostname != "api.github.com":
            new.remove_header("Authorization")
        return new


_opener = urllib.request.build_opener(_HttpsOnly)


def get_json(url: str):
    with _opener.open(_request(url), timeout=60) as r:
        return json.load(r)


def download(url: str, dest: Path, limit: int) -> str:
    """Saves `url` to `dest`, refusing anything over `limit` bytes; returns its SHA-256."""
    h = hashlib.sha256()
    got = 0
    with _opener.open(_request(url), timeout=120) as r, open(dest, "wb") as out:
        length = r.headers.get("Content-Length")
        if length and int(length) > limit:
            raise Refused(f"{int(length)} bytes, over the limit")
        while chunk := r.read(1 << 16):
            got += len(chunk)
            if got > limit:
                raise Refused("over the size limit")
            h.update(chunk)
            out.write(chunk)
    return h.hexdigest()


def fetch_small(url: str, limit: int) -> bytes | None:
    """A small file, or None if it isn't there."""
    try:
        with _opener.open(_request(url), timeout=60) as r:
            data = r.read(limit + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise
    return data if len(data) <= limit else None


def releases(repo: str) -> list[dict]:
    return get_json(f"https://api.github.com/repos/{repo}/releases?per_page=30")


# --------------------------------------------------------------------- the bot's rules


def now_ms() -> int:
    return int(time.time() * 1000)


def stable(rels: list[dict], keep: int) -> list[dict]:
    """The newest `keep` stable releases, oldest first (so codes are seen rising)."""
    ok = [r for r in rels if not r.get("draft") and not r.get("prerelease")]
    ok.sort(key=lambda r: r.get("published_at") or "", reverse=True)
    return list(reversed(ok[:keep]))


def check_apk(app: AppConfig, info: ApkInfo, listed: list[dict], pulls: list[Pull]) -> None:
    """Raises Refused unless the APK may be listed beside `listed` (the app's state)."""
    if info.package != app.id:
        raise Refused(f"package is {info.package}, not {app.id}")
    if len(info.signers) != 1:
        raise Refused(
            f"{len(info.signers)} signing certificates (a key change or rotation): back to review"
        )
    if info.signers[0] != app.signer:
        raise Refused(f"signed by {info.signers[0]}, not the pinned {app.signer}")
    if info.debuggable:
        raise Refused("a debuggable build")
    if info.version_code <= 0:
        raise Refused("no versionCode")
    highest = max((r["code"] for r in listed), default=0)
    if info.version_code < highest:
        raise Refused(f"versionCode {info.version_code} is lower than {highest}, already listed")
    for r in listed:
        if r["code"] == info.version_code:
            # Only another CPU kind's split of the same release.
            if not info.nativecode or not r["nativecode"]:
                raise Refused(f"versionCode {info.version_code} is already listed")
            if set(info.nativecode) & set(r["nativecode"]):
                raise Refused(f"versionCode {info.version_code} is already listed for that CPU")
    reason = pulled(pulls, app.id, info.version_code, info.signers[0])
    if reason:
        raise Refused(f"on the revoke list ({reason})")


def update_app(
    app: AppConfig,
    state: dict,
    rels: list[dict],
    pulls: list[Pull],
    fetch_and_inspect,
) -> dict:
    """Takes in new releases for one app. `state` is the app's entry in state.json;
    `fetch_and_inspect(asset, limit)` downloads an asset and returns (sha256, size, ApkInfo).
    Returns the new state."""
    state = json.loads(json.dumps(state or {}))
    listed: list[dict] = state.setdefault("releases", [])
    seen: dict = state.setdefault("seen", {})
    limit = app.size_limit_mb << 20
    pattern = re.compile(app.asset)
    for rel in stable(rels, app.keep):
        for asset in rel.get("assets", []):
            name = asset.get("name", "")
            if not name.endswith(".apk") or not pattern.fullmatch(name):
                continue
            key = str(asset["id"])
            if key in seen:
                continue
            if asset.get("size", 0) > limit:
                seen[key] = f"refused: {asset.get('size')} bytes, over the limit"
                log(f"  {app.id} {name}: {seen[key]}")
                continue
            digest = (asset.get("digest") or "").removeprefix("sha256:")
            if digest and any(r["sha256"] == digest for r in listed):
                seen[key] = "same file as one listed"
                continue
            try:
                sha, size, info = fetch_and_inspect(asset, limit)
                if digest and sha != digest:
                    raise Refused("its SHA-256 isn't the one GitHub gives")
                if any(r["sha256"] == sha for r in listed):
                    seen[key] = "same file as one listed"
                    continue
                check_apk(app, info, listed, pulls)
            except Transient as e:
                log(f"  {app.id} {name}: not checked this time ({e})")
                continue
            except Refused as e:
                seen[key] = f"refused: {e}"
                log(f"  {app.id} {name}: {seen[key]}")
                continue
            listed.append(
                {
                    "sha256": sha,
                    "size": size,
                    "code": info.version_code,
                    "name": info.version_name,
                    "url": asset["browser_download_url"],
                    "tag": rel.get("tag_name", ""),
                    "added": now_ms(),
                    "min_sdk": info.min_sdk,
                    "target_sdk": info.target_sdk,
                    "nativecode": info.nativecode,
                    "permissions": info.permissions,
                    "features": info.features,
                    "signer": info.signers[0],
                }
            )
            seen[key] = "listed"
            log(f"  {app.id} {name}: listed {info.version_name} ({info.version_code})")
    state["max_code"] = max([state.get("max_code", 0)] + [r["code"] for r in listed])
    return state


def shown(app: AppConfig, state: dict, pulls: list[Pull]) -> list[dict]:
    """The releases to publish: the newest `keep` versionCodes, none revoked, newest first."""
    ok = [
        r
        for r in state.get("releases", [])
        if r["signer"] == app.signer and not pulled(pulls, app.id, r["code"], r["signer"])
    ]
    codes = sorted({r["code"] for r in ok}, reverse=True)[: app.keep]
    return sorted((r for r in ok if r["code"] in codes), key=lambda r: -r["code"])


# ------------------------------------------------------------------------- the index


def file_ref(name: str, data: bytes) -> dict:
    return {"name": name, "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


def apk_name(app_id: str, r: dict, all_shown: list[dict]) -> str:
    twins = [x for x in all_shown if x["code"] == r["code"]]
    if len(twins) > 1:
        return f"/{app_id}_{r['code']}_{r['sha256'][:8]}.apk"
    return f"/{app_id}_{r['code']}.apk"


def build_index(
    apps: list[AppConfig],
    states: dict,
    pulls: list[Pull],
    address: str,
    extras: dict,
    repo_icon: dict | None,
) -> tuple[dict, dict[str, dict]]:
    """index-v2 (without its timestamp), and for each APK file name its release."""
    packages = {}
    files: dict[str, dict] = {}
    categories: set[str] = set()
    for app in apps:
        rels = shown(app, states.get(app.id, {}), pulls)
        if not rels:
            continue
        extra = extras.get(app.id, {})
        meta = {
            "added": min(r["added"] for r in states[app.id]["releases"]),
            "categories": app.categories,
            "license": app.license,
            "sourceCode": app.source,
            "lastUpdated": max(r["added"] for r in rels),
            "name": {"en-US": app.name},
            "summary": {"en-US": app.summary},
            "description": {"en-US": extra.get("description") or app.summary},
            "preferredSigner": app.signer,
        }
        if app.issues:
            meta["issueTracker"] = app.issues
        if app.website:
            meta["webSite"] = app.website
        if extra.get("icon"):
            meta["icon"] = {"en-US": extra["icon"]}
        categories.update(app.categories)
        versions = {}
        for r in rels:
            name = apk_name(app.id, r, rels)
            files[name] = r
            manifest = {
                "versionName": r["name"],
                "versionCode": r["code"],
                "usesSdk": {"minSdkVersion": r["min_sdk"]},
                "signer": {"sha256": [r["signer"]]},
            }
            if r.get("target_sdk"):
                manifest["usesSdk"]["targetSdkVersion"] = r["target_sdk"]
            if r["nativecode"]:
                manifest["nativecode"] = r["nativecode"]
            if r["permissions"]:
                manifest["usesPermission"] = r["permissions"]
            if r["features"]:
                manifest["features"] = [{"name": f} for f in r["features"]]
            versions[r["sha256"]] = {
                "added": r["added"],
                "file": {"name": name, "sha256": r["sha256"], "size": r["size"]},
                "manifest": manifest,
            }
        packages[app.id] = {"metadata": meta, "versions": versions}
    repo = {
        "name": {"en-US": "Lotus Store: developers' own releases"},
        "description": {
            "en-US": "Apps published by their own developers on GitHub, signed with their "
            "own keys, for the Lotus Store on Heion OS. Each app's first version is "
            "reviewed; later releases are taken in only if signed with the key pinned "
            "at that review."
        },
        "address": address,
        "timestamp": 0,
        "antiFeatures": {},
        "categories": {c: {"name": {"en-US": c}} for c in sorted(categories)},
        "releaseChannels": {},
    }
    if repo_icon:
        repo["icon"] = {"en-US": repo_icon}
    return {"repo": repo, "packages": packages}, files


def dumps(obj) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def write_jar(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, data)


def sign_jar(path: Path, keystore: str, password_env: str) -> None:
    """Signs as F-Droid signs its entry.jar (fdroidserver's signindex.sign_jar): apksigner,
    v1 (JAR) signing only, SHA-256 with RSA."""
    tools = build_tools()
    subprocess.run(
        [
            str(tools / "apksigner"),
            "sign",
            "--min-sdk-version", "23",
            "--max-sdk-version", "24",
            "--v1-signing-enabled", "true",
            "--v2-signing-enabled", "false",
            "--v3-signing-enabled", "false",
            "--v4-signing-enabled", "false",
            "--ks", keystore,
            "--ks-type", "PKCS12",
            "--ks-pass", f"env:{password_env}",
            "--ks-key-alias", KEY_ALIAS,
            str(path),
        ],
        check=True,
    )


def check_jar(path: Path, entry: bytes, revoked: bytes) -> None:
    """A light self-check after signing: the files are there, unchanged, and vouched for
    by the manifest (the Store and tests check the signature itself)."""
    import base64

    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        if z.read("entry.json") != entry or z.read("revoked.txt") != revoked:
            raise SystemExit("entry.jar holds other files than written")
        manifest = z.read("META-INF/MANIFEST.MF").decode()
        for name, data in (("entry.json", entry), ("revoked.txt", revoked)):
            want = base64.b64encode(hashlib.sha256(data).digest()).decode()
            if f"Name: {name}\r\nSHA-256-Digest: {want}" not in manifest:
                raise SystemExit(f"entry.jar's manifest doesn't vouch for {name}")
        if not any(n.startswith("META-INF/") and n.endswith(".RSA") for n in names):
            raise SystemExit("entry.jar isn't signed")


# -------------------------------------------------------------------------- metadata


def app_extras(app: AppConfig, state: dict, out: Path) -> dict:
    """Icon and description from the app's fastlane folder at its newest listed tag."""
    if not app.metadata or not state.get("releases"):
        return {}
    tag = max(state["releases"], key=lambda r: r["code"])["tag"]
    base = (
        f"https://raw.githubusercontent.com/{app.github}/"
        f"{urllib.parse.quote(tag, safe='')}/{app.metadata.strip('/')}"
    )
    extra = {}
    try:
        text = fetch_small(f"{base}/full_description.txt", 64 << 10)
        if text:
            extra["description"] = text.decode("utf-8", "replace").strip()[:4000]
        icon = fetch_small(f"{base}/images/icon.png", 1 << 20)
        if icon and icon.startswith(b"\x89PNG\r\n\x1a\n"):
            sha = hashlib.sha256(icon).hexdigest()
            name = f"/{app.id}/en-US/icon_{sha[:16]}.png"
            dest = out / name.lstrip("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(icon)
            extra["icon"] = file_ref(name, icon)
    except (urllib.error.URLError, OSError, Refused) as e:
        log(f"  {app.id}: no metadata ({e})")
    return extra


# ------------------------------------------------------------------------------- run


def real_fetch_and_inspect(tmp: Path):
    def run(asset: dict, limit: int):
        dest = tmp / f"{asset['id']}.apk"
        try:
            sha = download(asset["browser_download_url"], dest, limit)
            info = inspect_apk(dest)
            return sha, dest.stat().st_size, info
        except (urllib.error.URLError, OSError) as e:
            raise Transient(f"couldn't download it ({e})") from e
        finally:
            dest.unlink(missing_ok=True)

    return run


def build(args) -> int:
    apps = load_apps(Path(args.apps))
    revoked_bytes = Path(args.revoked).read_bytes() if args.revoked else b""
    pulls = parse_revoked(revoked_bytes.decode("utf-8"))
    state_path = Path(args.state)
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    states = state.setdefault("apps", {})
    out = Path(args.out)
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)

    with tempfile.TemporaryDirectory() as tmp:
        fetch = args.fetch_and_inspect or real_fetch_and_inspect(Path(tmp))
        for app in apps:
            log(f"{app.id} ({app.github})")
            try:
                rels = args.releases(app.github) if args.releases else releases(app.github)
            except (urllib.error.URLError, OSError) as e:
                log(f"  couldn't ask GitHub ({e}); keeping what was listed")
                rels = []
            states[app.id] = update_app(app, states.get(app.id, {}), rels, pulls, fetch)

    # Apps no longer in the list keep their state (max_code) but aren't published.
    extras = {}
    if not args.offline:
        for app in apps:
            extras[app.id] = app_extras(app, states.get(app.id, {}), out)
    repo_icon = None
    if args.icon:
        data = Path(args.icon).read_bytes()
        (out / "icons").mkdir(exist_ok=True)
        (out / "icons" / "lotus.png").write_bytes(data)
        repo_icon = file_ref("/icons/lotus.png", data)

    index, files = build_index(apps, states, pulls, args.address, extras, repo_icon)

    # The APKs themselves, checked again against what was accepted.
    total = 0
    for name, r in sorted(files.items()):
        dest = out / name.lstrip("/")
        if args.fetch_apk:
            sha = args.fetch_apk(r, dest)
        else:
            sha = download(r["url"], dest, r["size"])
        if sha != r["sha256"]:
            raise SystemExit(f"{name}: the file on GitHub changed since it was checked")
        total += r["size"]
    if total > SITE_BUDGET:
        raise SystemExit(f"{total} bytes of APKs: over GitHub Pages' budget, lower `keep`")

    # A new timestamp only when something changed, and never going back.
    content = dumps(index) + revoked_bytes
    content_sha = hashlib.sha256(content).hexdigest()
    published = state.setdefault("published", {})
    if published.get("content") != content_sha:
        published["timestamp"] = max(now_ms(), published.get("timestamp", 0) + 1)
        published["content"] = content_sha
    timestamp = published["timestamp"]
    index["repo"]["timestamp"] = timestamp

    index_bytes = dumps(index)
    (out / "index-v2.json").write_bytes(index_bytes)
    entry = {
        "timestamp": timestamp,
        "version": INDEX_VERSION,
        "index": {**file_ref("/index-v2.json", index_bytes), "numPackages": len(index["packages"])},
        "diffs": {},
    }
    entry_bytes = dumps(entry)
    (out / "entry.json").write_bytes(entry_bytes)
    (out / "revoked.txt").write_bytes(revoked_bytes)

    jar = out / "entry.jar"
    write_jar(jar, {"entry.json": entry_bytes, "revoked.txt": revoked_bytes})
    if not args.unsigned:
        keystore = os.environ.get("LOTUS_REPO_KEYSTORE")
        if not keystore or "LOTUS_REPO_KEYSTORE_PASSWORD" not in os.environ:
            raise SystemExit("set LOTUS_REPO_KEYSTORE and LOTUS_REPO_KEYSTORE_PASSWORD")
        sign_jar(jar, keystore, "LOTUS_REPO_KEYSTORE_PASSWORD")
        check_jar(jar, entry_bytes, revoked_bytes)

    state_path.write_text(json.dumps(state, indent=1, sort_keys=True) + "\n")
    log(f"published {len(index['packages'])} apps, {len(files)} APKs, timestamp {timestamp}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="fetch, check, and write the repository")
    b.add_argument("--apps", required=True)
    b.add_argument("--state", required=True)
    b.add_argument("--revoked")
    b.add_argument("--out", required=True)
    b.add_argument("--address", required=True, help="the repository's public URL")
    b.add_argument("--icon", help="the repository's icon (PNG)")
    b.add_argument("--unsigned", action="store_true")
    b.add_argument("--offline", action="store_true", help="skip icons and descriptions")
    c = sub.add_parser("check", help="read apps.toml and revoked.txt, and stop")
    c.add_argument("--apps", required=True)
    c.add_argument("--revoked")
    args = p.parse_args(argv)
    if args.cmd == "check":
        apps = load_apps(Path(args.apps))
        pulls = parse_revoked(Path(args.revoked).read_text()) if args.revoked else []
        print(f"{len(apps)} apps, {len(pulls)} pulls: fine")
        return 0
    args.releases = args.fetch_and_inspect = args.fetch_apk = None
    return build(args)


if __name__ == "__main__":
    sys.exit(main())
