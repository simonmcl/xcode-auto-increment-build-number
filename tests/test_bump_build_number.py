import base64
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))

import bump_build_number as bump  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def generate_key(directory):
    """Create a P-256 key in the same PKCS#8 form as an App Store Connect .p8 file."""
    ec = subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout"], capture_output=True, check=True
    ).stdout
    p8 = subprocess.run(
        ["openssl", "pkcs8", "-topk8", "-nocrypt"], input=ec, capture_output=True, check=True
    ).stdout.decode()
    key_path = os.path.join(directory, "key.p8")
    with open(key_path, "w") as handle:
        handle.write(p8)
    pub_path = os.path.join(directory, "pub.pem")
    subprocess.run(["openssl", "ec", "-in", key_path, "-pubout", "-out", pub_path], capture_output=True, check=True)
    return p8, pub_path


def raw_to_der(raw):
    def integer(value):
        value = value.lstrip(b"\x00") or b"\x00"
        if value[0] & 0x80:
            value = b"\x00" + value
        return b"\x02" + bytes([len(value)]) + value

    body = integer(raw[:32]) + integer(raw[32:])
    return b"\x30" + bytes([len(body)]) + body


class FakeAPI:
    """Stands in for api.appstoreconnect.apple.com and records requests."""

    def __init__(self, apps, builds, page_size=2):
        self.apps = apps
        self.builds = builds  # list of dicts: version, marketing, platform
        self.page_size = page_size
        self.requests = []

    def __call__(self, url, token):
        self.requests.append(url)
        parsed = urllib.parse.urlparse(url)
        query = dict(urllib.parse.parse_qsl(parsed.query))
        if parsed.path == "/v1/apps":
            data = [
                {"id": app_id, "attributes": {"bundleId": bundle}}
                for app_id, bundle in self.apps.items()
                if bundle.startswith(query["filter[bundleId]"])
            ]
            return 200, json.dumps({"data": data, "links": {}})
        if parsed.path == "/v1/builds":
            rows = [
                b for b in self.builds
                if b["app"] == query["filter[app]"]
                and ("filter[preReleaseVersion.version]" not in query
                     or b["marketing"] == query["filter[preReleaseVersion.version]"])
                and ("filter[preReleaseVersion.platform]" not in query
                     or b["platform"] == query["filter[preReleaseVersion.platform]"])
            ]
            offset = int(query.get("cursor", "0"))
            page = rows[offset:offset + self.page_size]
            links = {}
            if offset + self.page_size < len(rows):
                next_query = dict(query, cursor=str(offset + self.page_size))
                links["next"] = bump.API_BASE + parsed.path + "?" + urllib.parse.urlencode(next_query)
            data = [{"id": str(i), "type": "builds", "attributes": {"version": b["version"]}} for i, b in enumerate(page)]
            return 200, json.dumps({"data": data, "links": links})
        return 404, json.dumps({"errors": [{"title": "Not found", "detail": url}]})


class JWTTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.p8, self.pub = generate_key(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_jwt_is_valid_es256(self):
        token = bump.make_jwt("issuer-123", "KEY123", bump.normalize_private_key(self.p8), now=1_700_000_000)
        header_b64, payload_b64, sig_b64 = token.split(".")
        pad = lambda s: s + "=" * (-len(s) % 4)
        header = json.loads(base64.urlsafe_b64decode(pad(header_b64)))
        payload = json.loads(base64.urlsafe_b64decode(pad(payload_b64)))
        self.assertEqual(header, {"alg": "ES256", "kid": "KEY123", "typ": "JWT"})
        self.assertEqual(payload["iss"], "issuer-123")
        self.assertEqual(payload["aud"], "appstoreconnect-v1")
        self.assertLessEqual(payload["exp"] - payload["iat"], 20 * 60)

        raw = base64.urlsafe_b64decode(pad(sig_b64))
        self.assertEqual(len(raw), 64)
        sig_path = os.path.join(self.tmp, "sig.der")
        with open(sig_path, "wb") as handle:
            handle.write(raw_to_der(raw))
        verify = subprocess.run(
            ["openssl", "dgst", "-sha256", "-verify", self.pub, "-signature", sig_path],
            input=f"{header_b64}.{payload_b64}".encode(),
            capture_output=True,
        )
        self.assertEqual(verify.returncode, 0, verify.stdout + verify.stderr)

    def test_private_key_formats(self):
        expected = bump.normalize_private_key(self.p8)
        self.assertEqual(bump.normalize_private_key(base64.b64encode(self.p8.encode()).decode()), expected)
        self.assertEqual(bump.normalize_private_key(self.p8.strip().replace("\n", "\\n")), expected)
        body = "".join(line for line in self.p8.splitlines() if "-----" not in line)
        signed = bump.make_jwt("i", "k", bump.normalize_private_key(body))
        self.assertEqual(len(signed.split(".")), 3)

    def test_bad_key_reports_error(self):
        with self.assertRaises(bump.ActionError):
            bump.make_jwt("i", "k", bump.normalize_private_key("not a key"))


class BuildNumberTests(unittest.TestCase):
    def test_numeric_not_lexical(self):
        self.assertEqual(bump.next_build_number(["9", "10", "2"]), ("10", "11"))

    def test_dotted(self):
        self.assertEqual(bump.next_build_number(["1.2.9", "1.2.10", "1.3"]), ("1.3", "1.4"))

    def test_none_uses_initial(self):
        self.assertEqual(bump.next_build_number([]), ("", "1"))
        self.assertEqual(bump.next_build_number([], initial="100"), ("", "100"))

    def test_minimum(self):
        self.assertEqual(bump.next_build_number(["5"], minimum="500"), ("5", "500"))
        self.assertEqual(bump.next_build_number(["600"], minimum="500"), ("600", "601"))

    def test_ignores_non_numeric(self):
        self.assertEqual(bump.next_build_number(["abc", "3"]), ("3", "4"))


class PbxprojTests(unittest.TestCase):
    def test_replaces_all_configurations(self):
        text = (
            'CURRENT_PROJECT_VERSION = 1;\n'
            '\t\t\t\tCURRENT_PROJECT_VERSION = "7";\n'
            'DYLIB_CURRENT_VERSION = 1;\n'
        )
        updated, count = bump.set_build_number_in_pbxproj(text, "42")
        self.assertEqual(count, 2)
        self.assertIn("CURRENT_PROJECT_VERSION = 42;", updated)
        self.assertNotIn('"7"', updated)
        self.assertIn("DYLIB_CURRENT_VERSION = 1;", updated)

    def test_marketing_version(self):
        self.assertEqual(bump.resolve_marketing_version("", "MARKETING_VERSION = 2.1;\nMARKETING_VERSION = 2.1;", {}), "2.1")
        self.assertEqual(bump.resolve_marketing_version("3.0", "MARKETING_VERSION = 2.1;", {}), "3.0")
        with self.assertRaises(bump.ActionError):
            bump.resolve_marketing_version("", "MARKETING_VERSION = 2.1;\nMARKETING_VERSION = 2.2;", {})


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.p8, _ = generate_key(self.tmp)
        self.work = os.path.join(self.tmp, "work")
        os.makedirs(os.path.join(self.work, "MyApp.xcodeproj"))
        shutil.copy(os.path.join(FIXTURES, "project.pbxproj"), os.path.join(self.work, "MyApp.xcodeproj"))
        self.old_cwd = os.getcwd()
        os.chdir(self.work)
        self.output = os.path.join(self.tmp, "output")
        os.environ["GITHUB_OUTPUT"] = self.output
        self.api = FakeAPI(
            apps={"111": "com.example.myapp", "222": "com.example.myapp.widget"},
            builds=[
                {"app": "111", "marketing": "1.2.0", "platform": "IOS", "version": "8"},
                {"app": "111", "marketing": "1.2.0", "platform": "IOS", "version": "10"},
                {"app": "111", "marketing": "1.2.0", "platform": "IOS", "version": "9"},
                {"app": "111", "marketing": "1.2.0", "platform": "MAC_OS", "version": "50"},
                {"app": "111", "marketing": "1.1.0", "platform": "IOS", "version": "30"},
                {"app": "222", "marketing": "1.2.0", "platform": "IOS", "version": "99"},
            ],
        )

    def tearDown(self):
        os.chdir(self.old_cwd)
        os.environ.pop("GITHUB_OUTPUT", None)
        shutil.rmtree(self.tmp)

    def env(self, **overrides):
        env = {
            "ASC_ISSUER_ID": "issuer",
            "ASC_KEY_ID": "KEYID",
            "ASC_PRIVATE_KEY": self.p8,
            "INPUT_BUNDLE_ID": "com.example.myapp",
            "INPUT_PLATFORM": "IOS",
            "INPUT_SCOPE": "version",
        }
        env.update(overrides)
        return env

    def pbxproj(self):
        with open(os.path.join(self.work, "MyApp.xcodeproj", "project.pbxproj")) as handle:
            return handle.read()

    def test_bumps_project_for_version(self):
        outputs = bump.run(self.env(), transport=self.api)
        self.assertEqual(outputs["build-number"], "11")
        self.assertEqual(outputs["previous-build-number"], "10")
        self.assertEqual(outputs["marketing-version"], "1.2.0")
        self.assertEqual(outputs["app-id"], "111")
        self.assertEqual(bump.read_setting_values(self.pbxproj(), "CURRENT_PROJECT_VERSION"), ["11", "11"])
        with open(self.output) as handle:
            self.assertIn("build-number=11\n", handle.read())
        # Pagination was followed (3 matching builds, page size 2).
        self.assertEqual(sum("/v1/builds" in r for r in self.api.requests), 2)

    def test_scope_app(self):
        outputs = bump.run(self.env(INPUT_SCOPE="app"), transport=self.api)
        self.assertEqual(outputs["build-number"], "31")

    def test_all_platforms(self):
        outputs = bump.run(self.env(INPUT_PLATFORM=""), transport=self.api)
        self.assertEqual(outputs["build-number"], "51")

    def test_new_version_starts_at_initial(self):
        outputs = bump.run(self.env(INPUT_MARKETING_VERSION="2.0.0", INPUT_APP_ID="111"), transport=self.api)
        self.assertEqual(outputs["build-number"], "1")
        self.assertFalse(any("/v1/apps" in r for r in self.api.requests))

    def test_app_id_skips_lookup(self):
        outputs = bump.run(self.env(INPUT_BUNDLE_ID="", INPUT_APP_ID="111"), transport=self.api)
        self.assertEqual((outputs["app-id"], outputs["build-number"]), ("111", "11"))
        self.assertFalse(any("/v1/apps" in r for r in self.api.requests))

    def test_inputs_accept_either_form(self):
        # Apple ID in bundle-id, bundle ID in app-id: both are recognised by their format.
        outputs = bump.run(self.env(INPUT_BUNDLE_ID="111"), transport=self.api)
        self.assertEqual(outputs["app-id"], "111")
        self.assertFalse(any("/v1/apps" in r for r in self.api.requests))
        outputs = bump.run(self.env(INPUT_BUNDLE_ID="", INPUT_APP_ID="com.example.myapp"), transport=self.api)
        self.assertEqual(outputs["app-id"], "111")

    def test_hardcoded_info_plist(self):
        plist_path = os.path.join(self.work, "Info.plist")
        with open(plist_path, "wb") as handle:
            plistlib.dump({"CFBundleVersion": "3", "CFBundleShortVersionString": "1.2.0"}, handle)
        bump.run(self.env(INPUT_INFO_PLIST_PATH="Info.plist"), transport=self.api)
        with open(plist_path, "rb") as handle:
            self.assertEqual(plistlib.load(handle)["CFBundleVersion"], "11")

    def test_unknown_bundle_id(self):
        with self.assertRaises(bump.ActionError):
            bump.run(self.env(INPUT_BUNDLE_ID="com.other"), transport=self.api)

    def test_api_error_is_reported(self):
        def failing(url, token):
            return 401, json.dumps({"errors": [{"title": "Unauthorized", "detail": "bad token"}]})

        with self.assertRaises(bump.ActionError) as context:
            bump.run(self.env(), transport=failing)
        self.assertIn("401", str(context.exception))


if __name__ == "__main__":
    unittest.main()
