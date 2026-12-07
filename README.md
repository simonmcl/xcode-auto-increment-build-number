# xcode-auto-increment-build-number

A GitHub Action that gets the highest build number already uploaded to App Store Connect / TestFlight for your app version, adds one, and writes that number into your local Xcode project. Your next archive and upload then always has a new build number, so you never get the "bundle version must be higher" rejection.

The action only edits the checked-out copy of the project. **Nothing is committed back to git.** Your own build, archive and upload steps run afterwards as usual.

## How it works

1. It signs a short-lived (15 minute) App Store Connect API token from your API key. It uses only Python 3 and `openssl`, which GitHub's macOS and Ubuntu runners already have, so there is nothing to install.
2. It uses the app's numeric Apple ID (`app-id`). If you give a bundle ID instead, it looks the Apple ID up first.
3. It lists every build uploaded for the app version (`MARKETING_VERSION`), expired and still-processing builds included, and takes the highest build number. Numbers are compared as numbers, so `10` beats `9`, and dotted numbers such as `1.2.10` also work.
4. It adds one to that number, or uses `initial-build-number` (default `1`) if the version has no builds yet.
5. It sets `CURRENT_PROJECT_VERSION` to the new number in every build configuration in `project.pbxproj`. If you list Info.plist files that hardcode `CFBundleVersion`, it updates those too.

## Setup

### 1. Create an App Store Connect API key

In [App Store Connect → Users and Access → Integrations → App Store Connect API](https://appstoreconnect.apple.com/access/integrations/api), create a **Team Key** with at least the **Developer** role. Note the **Issuer ID** and **Key ID**, and download the `.p8` file. You can only download it once.

### 2. Add repository secrets

In your app's repository, go to **Settings → Secrets and variables → Actions** and add:

| Secret | Value |
| --- | --- |
| `APPSTORE_ISSUER_ID` | The Issuer ID (a UUID) |
| `APPSTORE_KEY_ID` | The Key ID, e.g. `ABCD123456` |
| `APPSTORE_API_PRIVATE_KEY` | The whole contents of the `.p8` file, including the `-----BEGIN PRIVATE KEY-----` lines. A base64-encoded copy of the file also works. |

### 3. Make sure the project uses a build-number setting

Xcode projects created recently already do this. Each target's build number (**General → Identity → Build**) is stored as `CURRENT_PROJECT_VERSION`, and `CFBundleVersion` resolves to `$(CURRENT_PROJECT_VERSION)`. If an older project hardcodes `CFBundleVersion` in an Info.plist, either change it to `$(CURRENT_PROJECT_VERSION)` or pass that plist in `info-plist-path`.

## Usage

Add the step after checkout and before your build or archive step:

```yaml
name: TestFlight

on:
  push:
    branches: [main]

jobs:
  deploy:
    runs-on: macos-latest
    steps:
      - uses: actions/checkout@v4

      - name: Bump build number
        id: build-number
        uses: simonmcl/xcode-auto-increment-build-number@v1
        with:
          issuer-id: ${{ secrets.APPSTORE_ISSUER_ID }}
          key-id: ${{ secrets.APPSTORE_KEY_ID }}
          private-key: ${{ secrets.APPSTORE_API_PRIVATE_KEY }}
          app-id: "1234567890"                # numeric Apple ID, or use bundle-id: com.example.myapp
          project-path: MyApp.xcodeproj        # optional if there is only one .xcodeproj

      - name: Show build number
        run: echo "Building ${{ steps.build-number.outputs.marketing-version }} (${{ steps.build-number.outputs.build-number }})"

      # ... your existing archive / export / upload steps, unchanged ...
      - name: Archive
        run: |
          xcodebuild archive \
            -project MyApp.xcodeproj \
            -scheme MyApp \
            -archivePath "$RUNNER_TEMP/MyApp.xcarchive" \
            -destination 'generic/platform=iOS'
```

> If you have not published a `v1` tag yet, use `@main` or a commit SHA in place of `@v1`.

### More examples

The project lives in a subfolder, the version is set explicitly, and the build number must never drop below 1000:

```yaml
      - uses: simonmcl/xcode-auto-increment-build-number@v1
        with:
          issuer-id: ${{ secrets.APPSTORE_ISSUER_ID }}
          key-id: ${{ secrets.APPSTORE_KEY_ID }}
          private-key: ${{ secrets.APPSTORE_API_PRIVATE_KEY }}
          bundle-id: com.example.myapp       # looked up to find the Apple ID
          working-directory: ios
          project-path: MyApp.xcodeproj
          marketing-version: 2.3.0
          minimum-build-number: 1000
```

Build numbers increase across every version of the app (this is required for macOS apps), and an Info.plist hardcodes `CFBundleVersion`:

```yaml
      - uses: simonmcl/xcode-auto-increment-build-number@v1
        with:
          issuer-id: ${{ secrets.APPSTORE_ISSUER_ID }}
          key-id: ${{ secrets.APPSTORE_KEY_ID }}
          private-key: ${{ secrets.APPSTORE_API_PRIVATE_KEY }}
          app-id: "1234567890"
          platform: MAC_OS
          scope: app
          info-plist-path: |
            MyApp/Info.plist
            MyAppWidget/Info.plist
```

## Inputs

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `issuer-id` | yes | | App Store Connect API issuer ID (`APPSTORE_ISSUER_ID`). |
| `key-id` | yes | | App Store Connect API key ID (`APPSTORE_KEY_ID`). |
| `private-key` | yes | | `.p8` key contents, as PEM or base64 (`APPSTORE_API_PRIVATE_KEY`). |
| `app-id` | this or `bundle-id` | | The app's numeric Apple ID (App Store Connect → App Information), e.g. `1234567890`. |
| `bundle-id` | this or `app-id` | | The app's bundle ID, e.g. `com.example.myapp`. The action looks up the Apple ID from it, which takes one extra API call. |
| `project-path` | no | the only `.xcodeproj` in `working-directory` | Path to the `.xcodeproj` (or its `project.pbxproj`) to edit. |
| `info-plist-path` | no | | Info.plist paths, newline or comma separated, whose hardcoded `CFBundleVersion` should also be updated. Plists that use `$(...)` are left alone. |
| `marketing-version` | no | read from the project | Version to look up builds for. When omitted, the action uses the first listed Info.plist's literal `CFBundleShortVersionString`, or else `MARKETING_VERSION` from the project. Every build configuration must agree on it. |
| `platform` | no | `IOS` | `IOS`, `MAC_OS`, `TV_OS` or `VISION_OS`. Set to `""` to count builds from every platform. |
| `scope` | no | `version` | `version`: highest build of `marketing-version`. `app`: highest build across all versions. |
| `initial-build-number` | no | `1` | Used when no builds exist yet. |
| `minimum-build-number` | no | | The new number is never lower than this. Useful when migrating from another numbering scheme. |
| `working-directory` | no | `.` | Directory that the other paths are relative to. |

Either input accepts either form. An all-digits value is always treated as the Apple ID and anything else as a bundle ID, so putting the number in `bundle-id` still works.

## Outputs

| Output | Description |
| --- | --- |
| `build-number` | The new build number written to the project. |
| `previous-build-number` | The highest build found in App Store Connect, or empty if there was none. |
| `marketing-version` | The version that builds were looked up for. |
| `app-id` | The App Store Connect app ID that was used. |

## Notes

- **Every target in the project gets the same build number.** All `CURRENT_PROJECT_VERSION` entries in the `.pbxproj` are updated, so app extensions stay in step with the app, which App Store Connect requires.
- **Parallel runs can collide.** Two workflow runs started at the same time can both read the same highest build and choose the same number. Use a [`concurrency`](https://docs.github.com/actions/using-jobs/using-concurrency) group on the upload job to avoid this.
- **Just-uploaded builds may be missing.** A build uploaded a few seconds earlier can take a short while to show up in the API.
- **The token is masked.** It is masked in the logs, and the key is written to a temporary `0600` file only while signing, then deleted.

## Development

```bash
python3 -m unittest discover -s tests -v
```

The tests use a fake App Store Connect API and a freshly generated P-256 key, and they check the token signature with `openssl`. CI runs them on macOS and Ubuntu.
