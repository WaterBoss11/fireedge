# Chrome / Edge backend notes (experimental, policy generators only)

Nothing is launched or installed. `python profiles/cli.py policy <id> --experimental-backends` prints static policy JSON.

| Item | Value | Status |
|---|---|---|
| uBlock Origin Lite (Chrome) | `ddkjiahejlhfcafbddmgiahcphecmpfh`, update URL `https://clients2.google.com/service/update2/crx` | ids as supplied; asserted by tests |
| uBlock Origin Lite (Edge) | `cimighlppcgcoapaliogpjjdehbnofhn`, update URL `https://edge.microsoft.com/extensionwebstorebase/v1/crx` | ids as supplied; asserted by tests |
| Chrome MV2 | disabled in Chrome 138 (2025-07-24); enterprise policy `ExtensionManifestV2Availability` removed in Chrome 139; Web Store removed all MV2 items 2026-08-31 | **verified** against `developer.chrome.com/docs/extensions/develop/migrate/mv2-deprecation-timeline` (page last updated 2026-09-09) |
| Chrome MV2 flags | re-enable flags removed in Chrome 151 (Jul 2026) | supplied by the owner, **not on that page, unverified** |
| Edge MV2 | `MC1467356`: enterprise rollout early Jan to late Apr 2027 | **supplied by the owner, not verified from this session** |

Limits that are always printed with the output: the policies are static-generated and **not validated inside a running Chrome or Edge binary**; policy names may be wrong or ignored; there is no wipe guarantee, no leak preference set and no fingerprinting protection; both browsers keep talking to their vendor's services. Requests for full uBO, RFP, strict DNS pinning or the wallet are refused loudly (`backends.CapabilityError`), never downgraded.
