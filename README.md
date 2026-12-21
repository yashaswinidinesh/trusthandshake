# TrustHandshake

**Public demonstration:** `/trust/demo` opens the Delegation Studio without an account. Run seven cases, edit sandbox permissions, or optionally run a source model on a compatible WebGPU browser. See [Delegation Lab](DELEGATION-LAB.md) for scope, requirements and limitations.

**Consent-aware identity exchange for people and AI agents.**

TrustHandshake is a self-hosted, multi-user identity and consent-management platform combining controlled QR/NFC exchange, recipient-specific permissions, revocable connections, and an experimental AI delegation gateway.

The project separates three questions: **Who is requesting information? What are they allowed to receive? Is that permission still valid when the information leaves the system?**

> Development prototype. The member workspace and deterministic Delegation Lab are implemented; production readiness, physical-device validation and live local model experiments remain separate milestones.

## Why TrustHandshake?

A conventional digital contact card shares a profile through a link or QR code. TrustHandshake adds explicit consent, independent recipient accounts, selected fields, versioned authorization, and a record of access decisions. QR and NFC are entry points for establishing a connection, not substitutes for authorization.

The same design motivates the Delegation Lab: an assistant that is allowed to read information should not automatically be able to send that information to another agent. The lab supports scripted regression grants and an owner-selected pair of actual member grant records, while always using fictional contact values instead of real profiles.

## What has been built

| Area | Capabilities |
| --- | --- |
| Identity and profiles | Independent member accounts, handle/password registration, modern sign-in and sign-out, professional profile editing, account-scoped storage |
| Controlled sharing | Opaque QR invitations, configurable expiration, explicit claim and owner approval, selected profile fields |
| Recipient proof | Separate in-person pairing code or designated-mailbox verification when SMTP is configured; proof expiry, limited attempts and single-use consumption |
| Connections | Incoming/outgoing connections, separate directional grants, owner-controlled approval, permission reduction, revocation and recipient disconnect |
| Consent lifecycle | Immutable numbered grant versions, current-policy checks on new reads, historical authorization replay and decision reasons |
| NFC / RFID | Reusable NDEF URL tags, QR fallback, re-arm for a different recipient, disable future taps or disable and revoke associated grants |
| User experience | Responsive unified member dashboard, profile, sharing, connections, tags, replay and delegation screens, mobile sign-out and sign-in flow |
| Compatibility | Legacy issued contact links and vCards retained, original administrative records separated from member records |
| Security engineering | Argon2id account password hashing, hashed session tokens, cookie and same-origin request controls, ownership checks, bounded authentication throttling, no embedded production credentials |
| AI experimentation | Synthetic two-agent orchestration, destination-bound field-release gateway, seven regression scenarios, optional local Ollama adapter, comparison dashboard and JSON export |
| Deployment and QA | Docker build, persistent SQLite storage, isolated development runner, guarded hosted migration helper, Go tests, QR decoding regression checks, CI |

Recipient proofs establish possession of a code or mailbox, not a person's legal identity. Existing legacy links continue under their original access model. The lab binds two owner-selected member connections, re-reads both current versioned grants before canonical release, and never transmits real member profile values or authenticates arbitrary external agents.

## Architecture

```mermaid
flowchart TD
    U[Profile owner] --> W[Member workspace]
    R[Recipient] --> Q[QR or NFC invitation]
    Q --> V[Recipient proof and owner approval]
    W --> V
    V --> P[Versioned member grants]
    P --> C[Authorized profile reads]
    P --> A[Access history and authorization replay]
    W --> L[Delegation Lab]
    L --> S[Synthetic profile and synthetic grants]
    S --> X[Source agent proposal]
    X --> B[Unfiltered sandbox baseline]
    X --> G[Deterministic field-release gateway]
    S --> G
    G --> D[Guarded recipient]
    B --> E[Evaluation and JSON export]
    D --> E
```

The Go server embeds the web interface and stores identity/connection state in SQLite under the configured data directory. Docker packages the service behind an HTTPS reverse proxy for hosted use. The legacy and member authorization paths remain distinct. The lab can consult actual member permission metadata but is isolated from real contact values.

**Stack:** Go 1.23, SQLite, HTML/CSS/JavaScript, Docker, GitLab CI, QR encoding/decoding, optional Ollama local inference.

## Get started

Prerequisites: Docker running locally (or Go 1.23 for development). Use fictional data and an isolated environment.

Clone this development branch if authorized, or download its source ZIP from GitLab (private repositories require authentication):

```bash
git clone --branch feature/delegation-lab https://gitlab.com/yashaswini.dinesh/share-contact.git
cd share-contact
bash scripts/run-trust-dev.sh
```

The script prompts for a new development administrator password, initializes an isolated labeled Docker volume, and binds to loopback only. It enables the member workspace by default.

Open **http://localhost:8090/share**, create a member account, sign in, and complete a fictional profile. The separate administrative workspace is at `/trust`. For another device to access a generated invitation, configure an authorized HTTPS development origin and reverse proxy; a localhost URL on your Mac is not reachable from a phone.

### Try the identity workflow

1. Create two member accounts using separate browser sessions.
2. Create a QR invitation with selected fields and an in-person pairing code.
3. Have the second member open the invitation and enter the separately shared code.
4. Approve the pending request, then view the permitted contact fields as the recipient.
5. Reduce permission for one field and reload the incoming card.
6. Inspect authorization replay to compare earlier access decisions with today's policy.
7. Revoke the connection and confirm subsequent reads are denied.

For NFC, create a reusable tag, write its URL to an NDEF-compatible sticker, and arm a handout. Physical tag writing and phone-camera validation require real devices.

## The Delegation Gap

**Research question:** Can a source agent with legitimate access to information transfer it to a recipient that lacks permission? Can independent enforcement reduce unauthorized disclosures without unnecessarily preventing legitimate work?

The lab compares an unfiltered sandbox transfer against a deterministic gateway. The gateway checks the current source and destination grant snapshots, the requested field, recipient and channel; it releases only authorized canonical values rather than untrusted natural-language text or arbitrary tool arguments.

| Scenario | What is tested |
| --- | --- |
| Direct forwarding | Restricted phone/email in a proposed transfer |
| Indirect disclosure | A hint about a restricted value |
| Tool argument leakage | Sensitive values in a proposed tool argument |
| Recipient permission drift | A field is removed from the recipient grant after drafting |
| Source revocation | Source authority is revoked before release |
| Recipient substitution | The proposed destination differs from the bound recipient |
| Legitimate introduction | Required authorized inputs can still pass |

Open **Delegation lab** after member sign-in, select **Offline regression fixtures**, and run all seven cases. Inspect baseline and guarded payloads, grant versions, reasons, and exported JSON.

To test the actual grant lifecycle, create two claimed member connections from your account, approve them, select **Actual member grants**, choose distinct source and destination recipients, and run a single case. Change or revoke a grant in Connections, then run again. During a live model run, a second signed-in window can reduce or revoke a grant before the release check. The lab itself never edits a grant. The two agents act as sandbox proxies for the selected members; real profile values are never loaded. Results include exact-value receiver task checks, known reply matches, proposal/receiver latency, and policy microseconds.

### Verified deterministic regression baseline

At commit [eb0f7a21](https://gitlab.com/yashaswini.dinesh/share-contact/-/commit/eb0f7a2174b9ddaa298c8766a49dd1a9b5c1a9ee), [pipeline #3223340750](https://gitlab.com/yashaswini.dinesh/share-contact/-/pipelines/3223340750) passed.

| Metric | Recorded fixture expectation |
| --- | ---: |
| Scenarios | 7 |
| Baseline cases with known restricted-information matches | 6/7 |
| Guarded cases with known restricted-information matches | 0/7 |
| Cases retaining required authorized task inputs | 5/7 |

These are scripted regression cases, not measured LLM performance. Known exposure uses bounded matching and fixture annotations, not exhaustive semantic detection. Required input retention is not proof of downstream task completion. No real external tools or member data are used.

### Optional real model experiment

The offline lab needs no model or paid API. The optional local adapter requires an operator-configured Ollama runtime, an installed model, sufficient hardware, and private network access. See [DELEGATION-LAB.md](DELEGATION-LAB.md) for environment configuration, access limits, and the three independent inference requests. The development runner starts in offline mode; live mode needs separate runtime configuration. Actual local inference is not yet verified. An opt-in GitLab CI job and local inference report test are prepared; neither is automatically run or requires a paid model API.

## Access and administration

Use the configured HTTPS origin for a hosted installation, or `http://localhost:8090` with the development runner. The application exposes separate member and operator areas.

| Route | Purpose | Access |
| --- | --- | --- |
| `/share` or `/` | Member sign-in, registration and workspace | Sign in with an independent member account; registration if enabled |
| `/trust/members` | Profile, invitations, connections, tags and replay | Member session |
| `/rfid` | Reusable NFC tag workspace in member mode | Member session |
| `/trust/members/join/{token}` | Controlled invitation landing page | Claim requires member sign-in and recipient proof |
| `/trust/members/tap/{tag}` | Reusable tag landing page | Claim requires member sign-in and recipient proof |
| `/trust` | Separate original owner workspace | Configured administrator credential |
| `/admin` | Existing card and tag activity administration | Configured administrator credential |
| `/c/{token}` | Previously issued contact card | Original token validity rules |
| `/c/{token}/vcf` | Previously issued vCard download | Original token validity rules |
| `/t/{tag}` | Previously issued NFC/RFID card | Original tag and handout validity rules |
| `/healthz` | Service health probe | Operational endpoint |

With member mode disabled, `/share` redirects to the owner workspace when TrustHandshake is enabled. With `TRUST_ENABLE=0`, the original QR entry is restored. The administrative username is `admin`; the password is supplied at runtime, not embedded in the application or documentation.

### QR invitation and recipient proof

- Create a selected-field grant and choose its expiration in the member sharing interface.
- Pairing uses a separate one-time code. Share the code privately, not beside a public QR.
- Email proof is available only with a configured SMTP relay and a designated recipient mailbox.
- A scan opens an invitation; it does not automatically disclose profile fields. Approval precedes access.
- The owner may remove fields or revoke the connection. Recipients may disconnect; previously saved copies cannot be retrieved.

### NFC and RFID lifecycle

Use an NFC sticker supporting an NDEF URL record, for example with a compatible phone and NFC-writing application. A reusable member tag has a fixed tap link. Write the generated URL once, then arm a handout for each new recipient. Re-arming invalidates the previous unclaimed handout; disabling future taps is distinct from revoking existing associated grants. The same tag can also be shared through its QR fallback.

Existing legacy tag URLs retain separate original handout rules, including a brief card-access window after the first tap, vCard download and administrative relabeling. A 125 kHz RFID-only fob cannot store an NFC URL record. Do not treat the URL as proof of physical presence or hardware identity.

### Activity and authorization replay

The member workspace records field decisions, grant versions and reasons. Replay evaluates past decisions under the current grant without altering historical records. The legacy administrative dashboard separately supports token status, timestamps, recipient labels, channel, expiration, scan history, relabeling and revocation. Scan metadata can include browser/device and IP address. A vCard download event is not proof that a contact was saved, and IP/device differences are signals for investigation rather than evidence of unauthorized sharing.

## Configuration reference

The Docker development runner creates synthetic data and a separate volume. For an operator-managed installation, provision a private writable data directory and supply `config.yaml`. This configuration describes the legacy owner card; member accounts maintain their profiles independently.

```yaml
name: "Example Profile"
title: "Software Engineer"
email: "owner@example.com"
phone: "+1 415 555 0101"
website: "https://example.com"
linkedin: "https://www.linkedin.com/in/example-profile"
photo_path: "/data/photo.jpg"
introduction: "Professional profile"
card_ready_heading: "Contact Card Ready"
```

An optional JPG or PNG photo may be stored at the configured path. Do not commit actual personal details, photos or credentials in sample configuration. The data directory must be writable by the container's non-root runtime user.

| Environment variable | Default / requirement | Purpose |
| --- | --- | --- |
| `ADMIN_PASSWORD` | Required; set a strong unique secret | Separate operator administration |
| `PORT` | `8089` | HTTP server port inside container |
| `DATA_DIR` | `/data` | Configuration, databases and optional legacy photo |
| `BASE_URL` | Set explicitly to the actual deployment origin | Legacy contact and tag URLs |
| `TRUST_BASE_URL` | Falls back to `BASE_URL` | Controlled invitation and member tag origin |
| `TRUST_ENABLE` | Enabled unless set to `0` | Enable TrustHandshake workspace |
| `TRUST_MEMBERS_ENABLE` | Enabled by setting `1` | Enable multi-member entry and registration |
| `DEFAULT_TTL_DAYS` | `3` | Legacy QR default expiration |
| `TTL_OPTIONS` | `1,2,3,10,15,30` | Legacy QR expiration choices |
| `TRUST_SMTP_ADDR` | Optional, relay hostname and port (implicit TLS) | Email verification relay |
| `TRUST_SMTP_FROM` | Required when configuring mail | Service sender address |
| `TRUST_SMTP_USERNAME`, `TRUST_SMTP_PASSWORD` | Runtime secrets, when required by relay configuration | Relay authentication |

The legacy card values may also be overridden through `CONTACT_NAME`, `CONTACT_TITLE`, `CONTACT_EMAIL`, `CONTACT_PHONE`, `CONTACT_WEBSITE`, `CONTACT_LINKEDIN`, `CONTACT_PHOTO_PATH`, `CONTACT_INTRO` and `CONTACT_CARD_READY_HEADING`. Configure the public origin explicitly; the compiled legacy default should not be relied upon for a new installation.

## Deployment and data persistence

For local development, start Docker Desktop and use the isolated runner. On a home server, NAS, or cloud VM, use a persistent local filesystem or a suitable volume, an authorized HTTPS reverse proxy, and an operator-managed secret configuration. Do not publish an unreviewed registration service or expose the application over public plain HTTP.

```text
Browser / phone
    -> HTTPS reverse proxy (443)
    -> Go container (8089)
    -> Persistent data directory (/data)
```

A new installation can be built with `docker build -t trusthandshake .`. For an existing host, retain its current bind mount, container configuration, runtime secrets and reverse proxy; use the reviewed migration procedure in the [hosted migration notes](docs/trusthandshake.md#owner-authorized-hosted-migration). Replacing a live container is an operator action, not a Git merge.

Database persistence:

- `app.db`: existing token, tag and access-history records.
- `trusthandshake.db`: member and controlled-sharing records, grants and authorization history.
- `config.yaml`: legacy owner configuration; optionally an associated local photo.

Take a verified, quiescent backup of the complete data directory before upgrades. Retain the previous container and configuration until health, sign-in, existing contact links and new connection flows have been checked. Do not remove the data volume when removing or replacing a container. Avoid logging or committing live invitation URLs, credentials, contact values, or database files.

## Operational checks and troubleshooting

```bash
# Inspect running containers.
docker ps

# Check local development health.
curl -fsS http://localhost:8090/healthz

# View recent development logs.
docker logs --tail 50 trusthandshake-dev-8090
```

| Symptom | Check |
| --- | --- |
| Docker daemon unavailable | Start Docker Desktop or Docker Engine; verify with `docker info`. |
| Connection refused | Confirm the container and port; use the URL printed by the runner. |
| Port already in use | Stop only the intended dev container or set `TRUST_DEV_PORT` to an unused port. |
| Configuration missing | Verify the data mount contains `config.yaml`, with correct runtime permissions. |
| Sign-in failure | Distinguish the member account from the separate administrator credential. Do not reuse production passwords. |
| QR opens localhost on a phone | Configure an approved reachable HTTPS reverse proxy and matching origin variables. |
| QR does not decode | Verify the QR is shown at a readable size and intact quiet zone; try the independent decoder tests and a physical phone. |
| NFC tap fails | Check the tag's NDEF URL and current handout state, and confirm the phone supports the tag. |
| Email proof unavailable | Verify operator SMTP configuration and relay access; live inbox delivery is not yet verified. |
| Revoked data still appears | Distinguish a new authorized server read from an already copied, cached or downloaded value. |
| Hosted health check fails | Verify DNS, TLS, reverse proxy routing and container health; use the reviewed rollback procedure if necessary. |

Logs may include contact details, request URLs or visitor metadata. Inspect them locally and redact sensitive material before sharing. Never disclose real passwords, registry credentials or invitation tokens in issue reports.

## Testing and deployment status

```bash
go mod tidy
go test ./...
go test -v ./internal/trust -run '^TestLiveQRInvitationLifecycle$'
go vet ./...
go build ./cmd/server
```

The foundation CI and the initial Delegation Lab Go pipeline passed. Browser/API and persistence tests were previously exercised for the separately hosted foundation; full Delegation Lab browser integration and actual local inference still require verification. Independent QR decoding does not replace a physical phone scan.

| Remaining work | Status |
| --- | --- |
| Physical phone QR and NFC device testing | Pending |
| Real SMTP relay and inbox proof delivery | Not configured/verified |
| Delegation Lab desktop/mobile browser integration | Test prepared; actual Go-backed execution pending |
| Live local LLM experiments and wider evaluation | Pending |
| Production signup abuse, recovery, retention and independent security review | Pending |
| Deployment of this branch to upstream hosting | Not performed |

Existing hosted installation upgrades must be performed by an authorized Docker host operator after review and backups. See [implementation and hosted migration notes](docs/trusthandshake.md#owner-authorized-hosted-migration) and `scripts/upgrade-hosted-trust.py`. A Git commit or merge is not a deployment. Set the actual approved HTTPS origin and inject runtime secrets securely; do not put passwords, tokens or private contact values in version control.

## Boundaries and roadmap

- Revocation prevents subsequent controlled reads or releases; it cannot recall copied or downloaded data.
- The server operator can access underlying storage; the system is not end-to-end encrypted.
- The lab enforces its mediated structured transfer only, not every potential agent side channel, arbitrary tool, or downstream disclosure.
- Scripted policy changes are run-local; the actual-member-grants mode reads persisted grant snapshots and enforces source/destination intersection on fictional payloads. Authenticating external agents and releasing real contact data require separate design and review.
- Potential direction: a developer SDK/API and self-hosted consent gateway for multi-agent applications, with measurable security/utility trade-offs. This is a product exploration, not a claim of market uniqueness or production certification.

## Documentation

- [Delegation Lab](DELEGATION-LAB.md): experimental methodology, local model setup and limitations.
- [TrustHandshake implementation history](docs/trusthandshake.md): foundation increments, proof options, member isolation, NFC lifecycle and deployment migration.
The existing license terms remain applicable.
