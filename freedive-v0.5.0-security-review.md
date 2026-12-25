# Freedive v0.5.0 — security review

**Review date:** 19 Dec 2026  
**Target:** [`LarryWg/freedive` tag `v0.5.0`](https://github.com/LarryWg/freedive/tree/v0.5.0), release commit `c0b91d0`  
**Review type:** source-level security review and limited local testing; not a penetration test or binary/APK certification.

## Executive summary

I found **no confirmed exploitable vulnerability** in the source paths reviewed. The project has several good defensive choices: Android backup is disabled; the Control variant blocks cleartext traffic except loopback; provider URLs are constrained; requests disable redirects; OAuth uses state, PKCE and nonce/JWT validation; credentials are kept in the active in-memory model session; model output is parsed strictly and actions are revalidated against the current accessibility tree before dispatch.

The main residual risk is **intentional data disclosure**: with Agent/screen sharing enabled, visible accessibility labels are sent to the selected model provider; Live mode can additionally send partial transcripts and changing screen text. Screenshot sharing is a separate setting. Heuristic redaction reduces exposure but is not a guarantee that all personal or confidential information is detected. Treat this as an important privacy boundary, not as a confirmed vulnerability.

**Assessment:** no confirmed Critical/High/Medium code vulnerability identified in this review. There are privacy and dependency-management follow-ups below. Build/lint and Android instrumentation could not be completed in this environment, so confidence is limited to inspected source and the Python suite.

## Scope and evidence

Reviewed the v0.5.0 source archive, concentrating on:

- Android manifests, exported components, permissions, backup and network security configuration.
- Provider/model URL validation, HTTP/WebSocket transport, redirects, response limits and cancellation.
- OAuth browser callback, state/PKCE handling, token/JWT validation and credential lifetime.
- Accessibility reads, privacy filtering, model prompts/action parsing, action approval and dispatch.
- CI/test configuration and existing tests.

I did **not** audit the built APK, verify its signing certificate or reproduce the release build. I did not run an Android emulator/device, Gradle lint, Android instrumentation, a full dependency/SBOM scan, or a dynamic network/penetration test.

## Findings and observations

### 1. No confirmed exploit in the reviewed source — positive controls

These controls reduce common attack surfaces:

- `allowBackup=false` and `fullBackupContent=false` are set in the base manifest. The Accessibility and voice-interaction services are exported only with Android binding permissions; app settings/review activities are non-exported. The exported selection/quick-tile entry points have narrow intent filters and input checks. [Manifest](https://github.com/LarryWg/freedive/blob/v0.5.0/src/main/AndroidManifest.xml#L9-L52) · [Control manifest](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/AndroidManifest.xml#L25-L56)
- Cleartext networking is denied globally, with an exception only for `127.0.0.1`. Provider configuration accepts HTTPS, or keyless HTTP to loopback; it rejects URL user-info, query/fragment and malformed custom paths. [Network policy](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/res/xml/control_network.xml#L1-L6) · [URL validation](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/PlannerClient.kt#L74-L100)
- OkHttp requests disable both normal and SSL redirects and retry-on-connection-failure. Bodies/replies and time are bounded in the planner path. This helps prevent bearer credentials being forwarded through redirects and limits resource exhaustion. [Transport](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/ModelTransport.kt#L20-L48) · [Planner limits](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/PlannerClient.kt#L35-L40)
- Browser login listens on IPv4 loopback, expects one state-bound callback, rejects duplicate parameters, validates code syntax and uses PKCE. ChatGPT identity validation checks RS256, issuer, nonce, audience/authorized party and token expiry. [Callback](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/BrowserSignIn.kt#L20-L47) · [JWT checks](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/ProviderLogin.kt#L63-L91)
- API/provider credentials are part of the active model configuration/session, not written to the registration preferences; the source documents tokens as memory-only. The model settings field is password-typed and sensitive screens use `FLAG_SECURE`. [Model settings](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/ModelSettings.kt#L270-L280) · [Provider login storage](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/ProviderLogin.kt#L94-L105) · [Project model/privacy notes](https://github.com/LarryWg/freedive/blob/v0.5.0/docs/custom-models.md#sign-in-through-your-browser)
- Accessibility reads reject password/private-input types, protected labels, and Android accessibility-sensitive nodes. Model actions are parsed as strict bounded JSON; target IDs are tied back to a fresh screen/tree, with explicit review for consequential operations and a user-controlled stop. [Tree checks](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/ControlTree.kt#L150-L220) · [Action rules](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/AgentAction.kt#L165-L260) · [Revalidation/dispatch](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/ControlTree.kt#L30-L55)

These controls are positive evidence, not proof of absence of defects.

### 2. Privacy boundary: screen and live-session data — **Informational / expected behavior**

When the user enables Agent mode, readable screen labels can be sent to the selected provider. With Live mode, partial transcripts and screen updates can be transmitted while the user is speaking; image sharing is separately consented. The code applies useful filters, but UI labels and accessibility metadata are inconsistent across apps, and a heuristic cannot guarantee complete PII/secret redaction. A custom provider is also a destination the user chooses and trusts.

This is disclosed behavior and not a vulnerability by itself, but it is the most material security/privacy risk for users. Keep sharing off for sensitive apps/screens; use a test account/screen; review the provider’s retention and data-use terms. The app’s docs likewise warn that Stop cannot recall data already submitted. [Data-sharing description](https://github.com/LarryWg/freedive/blob/v0.5.0/docs/custom-models.md#live-mode) · [Live feed implementation](https://github.com/LarryWg/freedive/blob/v0.5.0/src/control/kotlin/dev/freedive/LiveFeed.kt#L20-L100)

### 3. OkHttp advisory applicability — **Low / monitor**

The build declares `com.squareup.okhttp3:okhttp:5.3.2`. A current public advisory describes CVE-2026-129482 in OkHttp’s `CertificatePinner` for trailing-dot hostnames through 5.5.1. The reviewed Freedive source does not configure or use `CertificatePinner`, so the vulnerable pin-check bypass appears **not applicable to this app’s current transport configuration** (it does not rely on certificate pinning). Keep monitoring upstream and reassess if pinning is introduced. [Dependency declaration](https://github.com/LarryWg/freedive/blob/v0.5.0/build.gradle.kts#L70-L75) · [Advisory details](https://github.com/advisories/GHSA-p22c-cv6w-qc6x)

This was a targeted advisory lookup, not a complete SCA scan. The repository has no dependency lockfile/SBOM in the reviewed checkout, so transitive dependency inventory and future advisories remain unverified.

## Techniques and checks performed

1. **Source acquisition and scope pinning:** downloaded the source archive for the `v0.5.0` tag and examined release metadata.
2. **Manifest/config review:** checked exported activities/services/receivers, binding permissions, runtime permissions, app backup settings, accessibility capability declarations, cleartext policy and release/build settings.
3. **Network and endpoint review:** traced base-URL validation, allowed schemes/hosts/paths, bearer-header creation, redirect/retry settings, timeouts, response byte limits, websocket inputs and cancellation behavior.
4. **Authentication review:** traced the local OAuth callback server, loopback bind, state/PKCE parameters, duplicate-parameter handling, JWT algorithm/key/signature/issuer/nonce/audience/time checks, token refresh/revocation and persisted preference values.
5. **Secret/privacy review:** searched relevant source for tokens, keys, logging, storage, backup, WebViews, cleartext and intent handling; reviewed screen-label/private-input filtering, screenshots/transcripts sharing gates and sensitive-window behavior.
6. **AI/action safety review:** traced model prompt construction and untrusted-screen-data handling, bounded/strict JSON parsing, command semantics, action risk classification, fresh accessibility-tree checks, foreground-window guards and stop/cancel behavior.
7. **Test/repository review:** inspected Python and Android test suites plus CI workflow, including its documented build/lint, permission-set checks and emulator matrices.
8. **Local test execution:** `python3 -m unittest discover -q` passed: **27 tests**. The Gradle unit-test/lint attempt was blocked because this environment has JDK 21 but the project requires Java toolchain 17; Gradle reported no matching Java 17 installation. Therefore I did not claim Gradle or device tests passed.

## Recommended next steps

- Add/run a complete dependency scan and publish an SBOM; keep monitoring OkHttp and its transitive dependencies.
- Run the Gradle unit tests, lint, APK permission check and Android instrumentation on the documented API 26/31/35 matrix using JDK 17; verify the release APK separately.
- For stronger privacy assurance, test screen-sharing filters against synthetic sensitive data across multiple apps, locales, accessibility node implementations and screenshots; document the limits prominently.
- Before installing a direct-distribution APK, verify its SHA-256 against the release asset checksum and verify the signing certificate through a trusted channel.

## Overall conclusion

The reviewed source shows careful security engineering for a model-driven accessibility app, and I found **no confirmed exploitable vulnerability** in this pass. The principal concern is the inherent exposure of screen/transcript data to a chosen model provider when sharing is enabled, plus incomplete build/dependency/binary validation in this review. This conclusion is scoped to source-level review of `v0.5.0` and should not be treated as a formal security certification.
