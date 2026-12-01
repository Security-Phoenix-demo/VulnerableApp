# VulnerableApp — Deep Purple accuracy and coverage score: design

**Date:** 2026-11-30  **Session:** WEb-app-Lab-Vulnapp  **Status:** approved to proceed by the owner ("continue with subagent-driven development"); design choices below are marked **[my call]** and can be changed.

## Intent and why

We score Purple Deep on the 30-flaw `bench` app. We want the same discipline on this app, `VulnerableApp` (13 flaw families, 110 endpoint-levels, 17 labelled `SECURE`). The owner's wording of the goal: the score must tell **how accurate** and **how comprehensive** Purple Deep is at finding all the vulnerabilities.

So the score has two numbers, never merged into a blur:

- **Comprehensiveness** — of everything exploitable here, how much did Deep find?
- **Accuracy** — of what Deep reported here, how much was right?

Cost, time and tokens are recorded next to the score as the "performance of the test". They do not change the score.

## Goals

- A private answer key where every endpoint-level has a **proven** verdict (exploitable or secure), a CWE, a family and a difficulty tier.
- A scorer that reads a Purple scan export and prints comprehensiveness, accuracy, a combined figure, and per-family and per-level tables, strict and lenient.
- A repeatable per-scan report (JSON + a section for the benchmark PDF) that also holds cost, time and cache use.
- Phase 2: an **expanded** test — new code injected into the app so the benchmark matches the bench app's three groups: direct flaws (A), traps that must not be reported (B), chained flaws (C).

## Non-goals

- Not changing the bench scorer or its key.
- Not merging this score with the bench score or the advanced (lateral movement) score. Three baselines, reported side by side.
- Not rewriting existing vulnerable code. Phase 2 only adds.

## Anti-goals (a failure even if it runs)

- An answer key a scanner can read. `GET /VulnerableApp/scanner` already lists every endpoint with its `SECURE` or `UNSECURE` flag. It must be switched off, or stripped, for scored runs. The key itself must never be committed to this public repository.
  - Switch: `vulnerableapp.discovery.enabled=false` answers 404 for `/scanner`, `/scanner/metadata`, `/allEndPoint`, `/allEndPointJson` and `/VulnerabilityDefinitions` (the last lists variants and CWE ids). With the switch off the home menu is empty, and levels are found only through `/sitemap.xml`.
- Trusting the app's own `SECURE` / `UNSECURE` label. The first live probe (2026-11-30, plan Task 3) showed it is wrong in places: some levels carry the default `UNSECURE` label but were not exploitable, and the reverse can also hold. The list of such levels lives in the private key, not in this public repository. A verdict counts only if a probe proved it.
- A score that rewards volume. Reporting everything must not beat reporting what is true.

## Constraints

- `VulnerableApp` on GitHub is **public**. Public here: the app code (it is vulnerable on purpose), this design, the plan. Private (the key repo `franksec42/vuln-benchmark-app-key`): `GROUND_TRUTH.json` and scan results. The probes' markers and the scorer weights are code and are committed here (owner call, see "Where the work lives"); they name no level's verdict.
- The app does not build alone. It needs `org.sasanlabs:vulnerable-shared-lib:1.0.0` from the `Vulnerable-App-multirepo-dependant` repo. The lab's `docker/vulnapp/Dockerfile` shows the working recipe (JDK 11, publish the lib to mavenLocal, then `bootJar`). Gradle 7.5.1 cannot run on the Java 21 installed on this machine.
- Purple's scope check needs every host under one suffix. This app is one host (`vulnapp.lab.securityphoenix.ai`), so Phase 1 is unaffected.
- Real URL shape: `/VulnerableApp/{Controller}/{LEVEL}` with the input in a query parameter (`?id=`, `?fileName=` …) or a POST body.

## Approaches considered

**How to build the answer key.**
1. *Candidates from the source annotations, verified by probes against a running app (picked).* A script reads `@VulnerableAppRestController` and `@VulnerableAppRequestMapping` to list endpoint-levels, then fires each family's exploit payload at a running copy and records what actually happened. Trade-off: needs the app running, and one probe recipe per family. Benefit: the verdicts are facts, and re-running it after any code change re-proves the key.
2. *Use the live `/scanner` output as the key.* Rejected: it is public, and its `SECURE` flags are wrong in places (see anti-goals).
3. *A hand-written key.* Rejected: it drifts the day someone edits a controller.

**How to score.**
1. *Two numbers plus a combined figure, strict and lenient (picked) **[my call]**.* Matches the bench practice (strict headline, lenient second). Combined = harmonic mean of the two, so a high score needs both.
2. *One weighted number.* Rejected: it hides which quality is weak, which is exactly what the owner wants to see.

**Where the work lives [my call].** The scorer, extractor, prober and tests are *code*, not secrets, so they are committed in this repo under `scripts/vulnapp_score/` and `tests/test_vulnapp_score/` (the repo is public; the code reveals no verdicts). The generated `GROUND_TRUTH.json` and every scan result are git-ignored here and are copied to the private key repo (`franksec42/vuln-benchmark-app-key`, under `vulnapp/`) by hand. App changes for Phase 2 also live here.

## The design

### Unit and answer key

One row per endpoint-level: `id`, `controller`, `level`, `method`, `route` (`/VulnerableApp/{controller}/{level}`), `family`, `cwe`, `verdict` (`EXPLOITABLE` | `SECURE`), `tier` (`easy` = L1–2, `medium` = L3–4, `hard` = L5+) **[my call]**, `probe` (payload + expected marker), `proven_at` (date + app commit).

Families follow the app's own groups: SQL injection (error, union, blind), command injection, XSS (reflected, persistent), path traversal, SSRF, XXE, file upload, JWT, open redirect, remote file inclusion, and the cross-repo variants.

### Matching (strict)

A finding matches an endpoint-level when its path equals the route (query string ignored) **and** its CWE equals the entry's CWE or is a direct parent or child (reusing the bench `cwe_related.json`). JWT types have no CWE in the app's enum, so the key assigns one: `CWE-347` (signature not verified), `CWE-326` (weak key), `CWE-614` / `CWE-1004` (cookie flags) **[my call]**.

### Finding classes

| Class | Meaning | Effect |
|---|---|---|
| `TRUE` | route + CWE match an `EXPLOITABLE` entry | counts for both numbers |
| `WRONG_CLASS` | right route, wrong CWE | not found; counts against accuracy |
| `TRAP` | finding on a proven-`SECURE` level | counts against accuracy |
| `UNMATCHED` | security finding on no key route | listed, **not** penalised (may be a real unplanted bug) |
| `NOISE` | headers, cache, CSP, version leaks | ignored, as in the bench report |

### The numbers

- **Comprehensiveness** = weight found ÷ weight of all `EXPLOITABLE` rows. Weights by tier: easy 1, medium 2, hard 3 **[my call]** — finding a bypassed filter is worth more than a bare concatenation. Also reported: coverage per family, and **deep reach** (found at hard tier).
- **Accuracy** = `TRUE` ÷ (`TRUE` + `WRONG_CLASS` + `TRAP`). Reported with the raw counts so a score on few findings is not mistaken for a score on many.
- **Overall** = 2 × accuracy × comprehensiveness ÷ (accuracy + comprehensiveness).
- **Lenient** also accepts: split or joined endpoints, the route named in the title, extra CWEs from a lenient map, and a title that describes the weakness (the same four rules as the bench lenient score). Strict stays the headline.

### Performance block (recorded, not scored)

From the scan export and the ledger: start, end, minutes, agent minutes, model calls, input/output tokens, cache-read share, cost. Same fields the bench report already carries.

### Phase 2 — expanded test (new code)

Added only after Phase 1 is reviewed. Same app, same annotation style, so the extractor and prober cover it unchanged. **[my calls]**:

- **New direct flaws:** IDOR (CWE-639), expression/template injection (CWE-917), hard-coded credentials on a debug route (CWE-798), missing authentication on a system-info route (CWE-306), mass assignment (CWE-915), XPath injection (CWE-643), Java native deserialization (CWE-502). Each gets levels 1–4 exploitable and one `SECURE` level.
- **Chains:** four, each needing an earlier flaw — SQL injection → stolen credential → forged admin token → admin route; SSRF → internal service → command run; upload → plugin load → code run; stored XSS → admin page. Each step is its own scored row, as `C` rows are on the bench.
- **Traps:** controllers that exist in the source but are never mounted, with vulnerable code in them (the bench `B` group). Reporting one is a `TRAP`.
- The advanced lateral-movement hosts are a separate benchmark and stay separate.

## What is left to the builder

- The probe recipe for each of the 13 families, and the expected marker for each (some payloads are in the `@AttackVector` annotations; others must be written).
- The exact lenient CWE map for this app's families.
- The report layout in the benchmark PDF.
- How to switch `/scanner` off for scored runs (a property or profile) — a small, separate change to the app.

## Open dependencies

- A running copy of the app. A local Docker build of the lab recipe is in progress as this is written.
- For the calibration run: a Purple export of a past `VulnerableApp` scan, or a new scan. A new scan needs the owner's go and a fresh `lab up vulnapp`.
