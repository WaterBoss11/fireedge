# FoxEdge Gecko Labs

This is the separate source-fork migration, not the Electron or Edge browser.
It preserves the existing Labs branch, stable releases and user profiles. No
Chromium runtime, WebView2 control or Electron shell is part of this target.

## Status and implementation

- Upstream source: Firefox ESR 153.9.0, pinned to the release commit in
  `upstream.json`. This is a development baseline, not a permanently safe engine.
- Native build: separate application basename, vendor, remoting name and ID;
  source-level branding from upstream's unofficial branding, FoxEdge's icon,
  dark toolbar styling, and the existing local FoxEdge new-tab UI. The add-on
  is included by Gecko's own built-in add-on packager, without host access or
  native messaging. The original new-tab assets remain shared with Labs.
- Native Gecko address bar, navigation, downloads, history, bookmarks, permission
  controls and password manager replace the Electron implementations. Existing
  user data is not automatically migrated.
- Strict tracking protection, third-party cookie blocking and HTTPS-only
  defaults; deny camera, microphone, location and notifications initially,
  allow users to change them through the native site permission controls.
  Search suggestions, speculative connections and telemetry upload are off.
  Upstream sandboxing, certificate verification, Safe Browsing and remote
  security settings are not disabled.
- The official Tor Browser remains a separate application. Do not treat
  ordinary Gecko tabs as Tor or add FoxEdge extensions to Tor Browser. The
  existing Labs launcher remains intact; its new-fork integration is pending.

The desktop test workflow validates source overlay preparation and exercises
the shared start page in the official preinstalled Firefox runtime, using a
disposable profile and a temporary add-on. It does not build or publish a
FoxEdge executable. No real profiles, credentials, wallet addresses or web
accounts are used. The native build, its exact startup behavior, chrome
appearance, installer, signed updater, password-library migration, YouTube
resume and test-only receive panel must be tested before distribution.

## Full source build (Windows developer workstation)

Use the official [Windows build setup](https://source.firefox.dev/docs/setup/windows_build.html)
with a dedicated checkout, adequate disk space and the supported toolchain.
Do not change antivirus settings. From the MozillaBuild shell, clone the
upstream repository at the exact reviewed release commit:

```sh
git clone --branch FIREFOX_153_9_0esr_RELEASE --depth 1 https://github.com/mozilla-firefox/firefox.git fx-gecko-dev
cd fx-gecko-dev
git rev-parse HEAD
# Prepare using the separate FoxEdge repo checkout:
python /path/to/fireedge/gecko/prepare.py --source .
export MOZCONFIG="$PWD/mozconfig.foxedge"
# After installing the supported tools, bootstrap dependencies:
./mach bootstrap --application-choice browser --no-system-changes
./mach build
```

The prepare script rejects the wrong source revision, a modified checkout and
unexpected patch contexts. It does not install or launch a browser. Do not use
artifact mode for the fully rebranded binary: native application identity
changes require a full build. Hosted Windows CI has not attempted
that full build. Linux and macOS native CI attempts are separate from the runtime tests.

The updater is intentionally absent from this unpublished developer config;
never use it for sensitive browsing or distribute it until a maintained signed
engine-update channel and patch turnaround are demonstrated. Keep the upstream
security list current. A release candidate needs a full native build, clean
install and upgrade, stable/Gecko/Tor profile separation tests, signature
verification and a redistribution/branding review. Respect MPL 2.0 and other
upstream licenses, preserve the upstream notices and make corresponding source
available. The current logo/remaining unofficial graphics and installer
branding require review before redistribution. This project is independent and
not endorsed by Mozilla or the Tor Project.

## Evidence

- [Source build docs](https://source.firefox.dev/docs/setup/windows_build.html)
- [Branding docs](https://firefox-source-docs.mozilla.org/browser/branding/docs/index.html)
- [Firefox ESR advisories](https://www.mozilla.org/en-US/security/known-vulnerabilities/firefox-esr/)
- [Mozilla distribution policy](https://www.mozilla.org/en-US/foundation/trademarks/distribution-policy/)

## Linux and macOS development

Use a dedicated 64-bit Linux or macOS build host. Follow Mozilla's
[Linux](https://source.firefox.dev/docs/setup/linux_build.html) or
[macOS](https://source.firefox.dev/docs/setup/macos_build.html) setup first.
Use the release clone command above with a fresh full checkout and install
the native browser toolchain before running this from the FoxEdge repository.

```sh
python3 gecko/build_desktop.py /absolute/path/to/fx-gecko-dev
```

This invokes mach build and package locally. Nothing is installed or uploaded.
CPU and disk checks are prerequisites only. The CI matrix runs on stock
Firefox with synthetic fixtures. It installs the clean temporary XPI, then
checks native routing with a second copy that includes a local self-test.
Only the latter loads native-tab assertions. The test script is excluded
from the source overlay. The Linux and Mac packages, platform branding,
updates, keychain integration and default-browser behavior need native QA.

## Optional launch check for an existing VPN

```sh
python3 gecko/vpn_launch.py /path/to/foxedgegeckolabs --service SERVICE_UUID
```

Only launches through this command check the selected VPN service. Linux
requires an activated NetworkManager VPN connection. macOS requires a service
known to scutil. Unsupported clients, missing status tools and unknown states
block this launch. Tests use simulated status output. No provider is bundled.
This check cannot verify routes, DNS, exit IP or protection after startup.
Use a separately configured system VPN with its own kill switch. Never rely
on this check for anonymity or use this unsigned build for sensitive data.

## Offline wallet experiment

On a disposable Windows developer checkout with Python 3.10+, PowerShell 7
and Node 22, run `python gecko/wallet_test.py PATH_TO_PREPARED_SOURCE`
after prepare.py and before mach build to opt into the wallet toolbar action.
Packaging uses the Labs dependency lock and verified QR generator download.
The extension itself has no host or storage permissions and blocks network
requests. The native packaging workflow leaves the wallet out by default.

Receive validates a public test address and renders a QR for comparison.
It cannot verify ownership or detect a payment. Send subtracts from a temporary
fictional balance after review. Mixer runs a separate fixed seven-unit
accounting example. Neither simulation signs or broadcasts anything. Closing
the popup discards the session. Never enter keys, recovery phrases or real funds.
Windows CI loads the clean extension temporarily, then exercises a test copy
of the popup document in a tab. Clicking the native toolbar and testing a
packaged executable remain separate manual checks.
