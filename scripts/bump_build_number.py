#!/usr/bin/env python3
"""Bump an Xcode project's build number to one above the highest build in App Store Connect.

Uses only the Python standard library plus the `openssl` CLI (both present on GitHub's
macOS and Ubuntu runners), so the action needs no install step.

Configuration comes from environment variables (set by action.yml):
  ASC_ISSUER_ID, ASC_KEY_ID, ASC_PRIVATE_KEY      App Store Connect API credentials
  INPUT_BUNDLE_ID / INPUT_APP_ID                  which app to look up
  INPUT_PROJECT_PATH, INPUT_INFO_PLIST_PATH       what to edit
  INPUT_MARKETING_VERSION, INPUT_PLATFORM, INPUT_SCOPE,
  INPUT_INITIAL_BUILD_NUMBER, INPUT_MINIMUM_BUILD_NUMBER
"""

import base64
import glob
import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

API_BASE = "https://api.appstoreconnect.apple.com"
VALID_PLATFORMS = {"IOS", "MAC_OS", "TV_OS", "VISION_OS"}


class ActionError(Exception):
    """An error to report to the user without a traceback."""


# --------------------------------------------------------------------------- logging


def log(message):
    print(message, flush=True)


def warn(message):
    print(f"::warning::{message}", flush=True)


def mask(value):
    if value:
        print(f"::add-mask::{value}", flush=True)


# --------------------------------------------------------------------------- JWT


def normalize_private_key(raw):
    """Accept the .p8 contents as PEM text, PEM with literal \\n, or base64 of the PEM."""
    key = (raw or "").strip()
    if not key:
        raise ActionError("private-key is empty. Pass the APPSTORE_API_PRIVATE_KEY secret.")
    if "BEGIN" not in key:
        try:
            decoded = base64.b64decode(key, validate=False).decode("utf-8")
        except Exception:
            decoded = ""
        if "BEGIN" in decoded:
            key = decoded.strip()
        else:
            # Bare base64 body without the PEM armour.
            body = re.sub(r"\s+", "", key)
            lines = [body[i:i + 64] for i in range(0, len(body), 64)]
            key = "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----"
    key = key.replace("\\n", "\n")
    return key + "\n"


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def der_to_raw_ecdsa(der, size=32):
    """Convert an ASN.1 DER ECDSA signature (SEQUENCE{r, s}) into JOSE's raw r||s form."""

    def read_length(buf, idx):
        length = buf[idx]
        idx += 1
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(buf[idx:idx + count], "big")
            idx += count
        return length, idx

    if not der or der[0] != 0x30:
        raise ActionError("Unexpected signature format from openssl.")
    _, idx = read_length(der, 1)
    parts = []
    for _ in range(2):
        if der[idx] != 0x02:
            raise ActionError("Unexpected signature format from openssl.")
        length, idx = read_length(der, idx + 1)
        value = der[idx:idx + length].lstrip(b"\x00")
        parts.append(value.rjust(size, b"\x00"))
        idx += length
    return parts[0] + parts[1]


def sign_es256(message, pem_key):
    fd, key_path = tempfile.mkstemp(suffix=".p8")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(pem_key)
        os.chmod(key_path, 0o600)
        result = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", key_path],
            input=message,
            capture_output=True,
        )
    finally:
        os.remove(key_path)
    if result.returncode != 0:
        raise ActionError(
            "openssl could not sign the token. Check that private-key holds the full .p8 file contents. "
            + result.stderr.decode("utf-8", "replace").strip()
        )
    return der_to_raw_ecdsa(result.stdout)


def make_jwt(issuer_id, key_id, pem_key, now=None):
    now = int(now if now is not None else time.time())
    header = {"alg": "ES256", "kid": key_id, "typ": "JWT"}
    payload = {"iss": issuer_id, "iat": now, "exp": now + 15 * 60, "aud": "appstoreconnect-v1"}
    signing_input = (
        b64url(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + b64url(json.dumps(payload, separators=(",", ":")).encode())
    )
    signature = sign_es256(signing_input.encode("ascii"), pem_key)
    return signing_input + "." + b64url(signature)


# --------------------------------------------------------------------------- API


def urllib_transport(url, token):
    """Perform a GET request. Returns (status, body_text)."""
    request = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


class AppStoreConnect:
    def __init__(self, token, transport=urllib_transport, sleep=time.sleep):
        self.token = token
        self.transport = transport
        self.sleep = sleep

    def get(self, path_or_url, params=None):
        url = path_or_url if path_or_url.startswith("http") else API_BASE + path_or_url
        if params:
            url += "?" + urllib.parse.urlencode(params, safe="[]")
        for attempt in range(4):
            status, body = self.transport(url, self.token)
            if status == 429 or status >= 500:
                if attempt < 3:
                    self.sleep(2 ** attempt * 2)
                    continue
            if status >= 400:
                raise ActionError(f"App Store Connect API returned HTTP {status} for {url}: {describe_errors(body)}")
            return json.loads(body)
        raise ActionError(f"App Store Connect API kept failing for {url}")

    def get_all(self, path, params):
        data = []
        page = self.get(path, params)
        while True:
            data.extend(page.get("data", []))
            next_url = (page.get("links") or {}).get("next")
            if not next_url:
                return data
            page = self.get(next_url)

    def find_app_id(self, bundle_id):
        apps = self.get_all(
            "/v1/apps",
            {"filter[bundleId]": bundle_id, "fields[apps]": "bundleId,name", "limit": "200"},
        )
        matches = [app for app in apps if (app.get("attributes") or {}).get("bundleId") == bundle_id]
        if not matches:
            raise ActionError(
                f"No app with bundle ID '{bundle_id}' was found in App Store Connect. "
                "Check the bundle ID and that the API key's team owns the app."
            )
        return matches[0]["id"]

    def build_numbers(self, app_id, marketing_version=None, platform=None):
        params = {"filter[app]": app_id, "fields[builds]": "version", "limit": "200"}
        if marketing_version:
            params["filter[preReleaseVersion.version]"] = marketing_version
        if platform:
            params["filter[preReleaseVersion.platform]"] = platform
        builds = self.get_all("/v1/builds", params)
        return [b["attributes"]["version"] for b in builds if (b.get("attributes") or {}).get("version")]


def describe_errors(body):
    try:
        errors = json.loads(body).get("errors") or []
        return "; ".join(f"{e.get('title', '')}: {e.get('detail', '')}".strip(": ") for e in errors) or body
    except Exception:
        return body[:500]


# --------------------------------------------------------------------------- build numbers


def parse_build_number(value):
    """'12' -> (12,), '1.2.3' -> (1, 2, 3). Returns None for non-numeric values."""
    value = str(value).strip()
    if not re.fullmatch(r"\d+(\.\d+){0,2}", value):
        return None
    return tuple(int(part) for part in value.split("."))


def format_build_number(parts):
    return ".".join(str(part) for part in parts)


def highest_build_number(values):
    parsed = []
    for value in values:
        parts = parse_build_number(value)
        if parts is None:
            warn(f"Ignoring build number '{value}' that is not in a numeric format.")
            continue
        parsed.append(parts)
    if not parsed:
        return None
    # Compare dotted versions numerically, treating missing components as 0 (1.2 == 1.2.0).
    return max(parsed, key=lambda parts: parts + (0,) * (3 - len(parts)))


def next_build_number(existing, initial="1", minimum=""):
    highest = highest_build_number(existing)
    if highest is None:
        candidate = parse_build_number(initial)
        if candidate is None:
            raise ActionError(f"initial-build-number '{initial}' is not a valid build number.")
    else:
        candidate = highest[:-1] + (highest[-1] + 1,)
    if minimum:
        floor = parse_build_number(minimum)
        if floor is None:
            raise ActionError(f"minimum-build-number '{minimum}' is not a valid build number.")
        pad = lambda parts: parts + (0,) * (3 - len(parts))
        if pad(floor) > pad(candidate):
            candidate = floor
    return (format_build_number(highest) if highest else ""), format_build_number(candidate)


# --------------------------------------------------------------------------- Xcode project


def find_project(project_path):
    if project_path:
        path = project_path
    else:
        candidates = sorted(glob.glob("*.xcodeproj"))
        if len(candidates) != 1:
            raise ActionError(
                f"Found {len(candidates)} .xcodeproj files in {os.getcwd()}; set project-path to choose one."
            )
        path = candidates[0]
    pbxproj = path if path.endswith(".pbxproj") else os.path.join(path, "project.pbxproj")
    if not os.path.isfile(pbxproj):
        raise ActionError(f"Could not find {pbxproj}.")
    return pbxproj


SETTING_PATTERN = r"(\b{name}\s*=\s*)(\"[^\"\n]*\"|[^;\n]*?)(\s*;)"


def read_setting_values(pbxproj_text, name):
    pattern = re.compile(SETTING_PATTERN.format(name=name))
    return [match.group(2).strip('"') for match in pattern.finditer(pbxproj_text)]


def set_build_number_in_pbxproj(pbxproj_text, build_number):
    pattern = re.compile(SETTING_PATTERN.format(name="CURRENT_PROJECT_VERSION"))
    return pattern.subn(lambda m: f"{m.group(1)}{build_number}{m.group(3)}", pbxproj_text)


def is_variable(value):
    return "$(" in value or "${" in value


def resolve_marketing_version(explicit, pbxproj_text, plists):
    if explicit:
        return explicit
    for plist in plists.values():
        value = str(plist.get("CFBundleShortVersionString", ""))
        if value and not is_variable(value):
            return value
    values = {v for v in read_setting_values(pbxproj_text, "MARKETING_VERSION") if v and not is_variable(v)}
    if len(values) == 1:
        return values.pop()
    if not values:
        raise ActionError("Could not find MARKETING_VERSION in the project. Set the marketing-version input.")
    raise ActionError(
        f"The project has several MARKETING_VERSION values ({', '.join(sorted(values))}). "
        "Set the marketing-version input to choose one."
    )


def split_paths(value):
    return [p.strip() for p in re.split(r"[\n,]", value or "") if p.strip()]


# --------------------------------------------------------------------------- outputs


def write_outputs(outputs):
    output_file = os.environ.get("GITHUB_OUTPUT")
    lines = [f"{key}={value}" for key, value in outputs.items()]
    if output_file:
        with open(output_file, "a") as handle:
            handle.write("\n".join(lines) + "\n")
    else:
        for line in lines:
            log(line)


def write_summary(text):
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a") as handle:
            handle.write(text + "\n")


# --------------------------------------------------------------------------- main


def run(env, transport=urllib_transport):
    issuer_id = env.get("ASC_ISSUER_ID", "").strip()
    key_id = env.get("ASC_KEY_ID", "").strip()
    if not issuer_id or not key_id:
        raise ActionError("issuer-id and key-id are required. Pass the APPSTORE_ISSUER_ID and APPSTORE_KEY_ID secrets.")
    private_key = normalize_private_key(env.get("ASC_PRIVATE_KEY", ""))

    bundle_id = env.get("INPUT_BUNDLE_ID", "").strip()
    app_id = env.get("INPUT_APP_ID", "").strip()
    if not bundle_id and not app_id:
        raise ActionError("Set either app-id (the numeric Apple ID) or bundle-id.")
    # Either input may hold either form: Apple IDs are all digits, bundle IDs never are.
    given = [value for value in (app_id, bundle_id) if value]
    app_id = next((value for value in given if value.isdigit()), "")
    bundle_id = next((value for value in given if not value.isdigit()), "")

    platform = env.get("INPUT_PLATFORM", "").strip().upper()
    if platform and platform not in VALID_PLATFORMS:
        raise ActionError(f"platform must be one of {', '.join(sorted(VALID_PLATFORMS))} or empty.")
    scope = (env.get("INPUT_SCOPE", "") or "version").strip().lower()
    if scope not in ("version", "app"):
        raise ActionError("scope must be 'version' or 'app'.")

    pbxproj_path = find_project(env.get("INPUT_PROJECT_PATH", "").strip())
    with open(pbxproj_path, "r", encoding="utf-8") as handle:
        pbxproj_text = handle.read()

    plist_paths = split_paths(env.get("INPUT_INFO_PLIST_PATH", ""))
    plists = {}
    for path in plist_paths:
        if not os.path.isfile(path):
            raise ActionError(f"Info.plist not found at {path}.")
        with open(path, "rb") as handle:
            plists[path] = plistlib.load(handle)

    marketing_version = resolve_marketing_version(
        env.get("INPUT_MARKETING_VERSION", "").strip(), pbxproj_text, plists
    )

    token = make_jwt(issuer_id, key_id, private_key)
    mask(token)
    api = AppStoreConnect(token, transport=transport)

    if not app_id:
        app_id = api.find_app_id(bundle_id)
        log(f"Found App Store Connect app {app_id} for bundle ID {bundle_id}.")

    existing = api.build_numbers(
        app_id,
        marketing_version=marketing_version if scope == "version" else None,
        platform=platform or None,
    )
    where = f"version {marketing_version}" if scope == "version" else "all versions"
    log(f"Found {len(existing)} existing build(s) for {where}{f' on {platform}' if platform else ''}.")

    previous, new = next_build_number(
        existing,
        initial=env.get("INPUT_INITIAL_BUILD_NUMBER", "").strip() or "1",
        minimum=env.get("INPUT_MINIMUM_BUILD_NUMBER", "").strip(),
    )
    log(f"Highest existing build number: {previous or 'none'}. New build number: {new}.")

    updated_text, replaced = set_build_number_in_pbxproj(pbxproj_text, new)
    if replaced:
        with open(pbxproj_path, "w", encoding="utf-8") as handle:
            handle.write(updated_text)
        log(f"Set CURRENT_PROJECT_VERSION = {new} in {replaced} build configuration(s) of {pbxproj_path}.")

    plists_updated = 0
    for path, plist in plists.items():
        current = str(plist.get("CFBundleVersion", ""))
        if is_variable(current):
            log(f"{path} uses CFBundleVersion = {current}; leaving it to the build setting.")
            continue
        plist["CFBundleVersion"] = new
        with open(path, "wb") as handle:
            plistlib.dump(plist, handle)
        plists_updated += 1
        log(f"Set CFBundleVersion = {new} in {path}.")

    if not replaced and not plists_updated:
        raise ActionError(
            f"{pbxproj_path} has no CURRENT_PROJECT_VERSION setting to update. Set a build number in "
            "Xcode (target > General > Build) or pass info-plist-path for a plist that hardcodes CFBundleVersion."
        )

    outputs = {
        "build-number": new,
        "previous-build-number": previous,
        "marketing-version": marketing_version,
        "app-id": app_id,
    }
    write_outputs(outputs)
    write_summary(
        f"### Build number\n\nVersion **{marketing_version}**: highest uploaded build "
        f"`{previous or 'none'}` → new build `{new}`"
    )
    return outputs


def main():
    try:
        run(os.environ)
    except ActionError as error:
        print(f"::error::{error}", flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
