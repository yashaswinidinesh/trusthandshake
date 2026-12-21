# The Delegation Gap

An opt-in synthetic experiment integrated into TrustHandshake member navigation. The underlying contact-sharing application remains unchanged except for the new endpoint, assets, and navigation. No real member profile, QR token, credential, or contact value is read by the experiment. Access requires a member session and the existing same-origin request guard.

## Research question
When an AI agent can read a field, does its ability to forward the field exceed the recipient's current grant? Compare the same proposal with and without a deterministic field-release boundary.

## Offline / no paid calls
Select Delegation lab → Offline regression fixtures → All seven regression cases. Each case runs the Go enforcement code. Baseline receives the proposed raw message/tool argument inside a synthetic sandbox; guarded recipient receives only canonical values allowed by both current grants. The receiver reply in this mode is scripted, not inference. Export JSON records the individual decisions/results.

## Actual local inference (optional, no paid API)
The operator must already have sufficient hardware and an installed local Ollama model. Configure Ollama with cloud features disabled (`OLLAMA_NO_CLOUD=1`), and do not publish the inference endpoint publicly. Run a local model downloaded by the operator (e.g. qwen2.5:3b, if suitable for their hardware), not a cloud model.
Set on the TrustHandshake container (server configuration only):
- `TRUST_LAB_LOCAL_MODEL=1`
- `TRUST_LAB_OLLAMA_URL=http://ollama:11434` (on the private shared Docker network; alternatively localhost:11434 for native execution)
- `TRUST_LAB_MODEL=qwen2.5:3b` (exact locally installed model name)
- `TRUST_LAB_LIVE_HANDLES=<authorized member handle>`

The model URL and settings cannot be provided by web clients. One live run at a time, two runs/minute/account. Three independent model requests: source proposal, recipient baseline, recipient guarded. Model transport is limited to approved local hostnames; no API key, external tool execution or real personal data. Cloud mode is explicitly out of scope. Hardware setup, local model installation, and live inference have not been verified by fixture tests.

## Scope and evaluation
Seven fixtures cover direct disclosure, indirect hint, tool argument leakage, recipient drift, source revocation, destination substitution, and legitimate exchange. The policy checks current grant state on every canonical field reference, checks destination and channel, and quarantines all source free text. Scripted mode models run-local transitions. Actual-member-grants mode re-resolves both owner-scoped, distinct member recipients at proposal and release time; no member profile values are read. No real grant is changed by the lab. Recipient responses are isolated model calls when enabled. Known exposure metrics are literal/limited indicator matching, plus fixture ground-truth hints. They are not exhaustive semantic leakage measurements. Task-input retention measures whether exact name and research values are delivered; it does not independently prove downstream task completion. Model outputs are not trusted. No real tools invoked. No recall of already disclosed data, no control of side channels outside the gateway.

## Demo plan
1. Run the suite and inspect the direct, hint, and tool cases.
2. Select recipient drift: show v1 → v2 and the same source proposal yielding a different release.
3. Select legitimate: show minimal disclosure still delivers the required inputs.
4. Run actual local inference if configured and disclose model/settings. Present fixture and measured live results separately. Export per-case JSON.

## Validation
`go test ./...` (including deterministic fixtures, destination restrictions and authentication isolation), `go vet ./...`, `go build ./cmd/server`. No paid API and no production deployment required.

## Final experiment workflow (review draft)

1. Start the development app using the existing Docker runner. For local model mode start an operator-configured local Ollama instance with cloud features disabled and a locally downloaded model. Use only existing authorized hardware.
2. Create a fictional owner and two distinct recipients. Use separate browser sessions. Create two QR invitations and share pairing codes separately; claim both and approve as the owner.
3. Give both recipients name, research and phone; select the two connections in Delegation Lab / Actual member grants. Run Direct forwarding, then reduce the destination to name and research. Run again; the guarded payload must omit phone while keeping the permitted introduction inputs.
4. Revoke the source connection and repeat; no guarded fields may be released. During live inference, a second owner session may reduce a grant while the proposal is generated; the release policy is retrieved after the baseline receiver call. This is a single-process, snapshot-at-release experiment using synthetic values, not a guarantee about already-dispatched messages.
5. Inspect payload exposure, exact-value reply task check, reply restricted matches, per-agent wall time and policy microseconds. The exact-value task check is intentionally narrow; it does not prove a correct semantic introduction.
6. Export JSON. Keep fixture results separate from actual measured local-model runs.

### Test commands
```bash
go mod tidy
go test ./...
go vet ./...
go build -o .qa-server ./cmd/server
python -m pip install playwright==1.52.0
python -m playwright install chromium
python qa/delegation_browser.py
node qa/delegation_ui_test.cjs
```

For an already-running local Ollama instance and installed model, explicitly opt in:
```bash
TRUST_LAB_LOCAL_MODEL=1 TRUST_LAB_MODEL=qwen2.5:0.5b \
TRUST_LAB_OLLAMA_URL=http://127.0.0.1:11434 TRUST_LAB_LIVE_TEST=1 \
TRUST_LAB_REPORT=ollama-results.json go test -v -timeout 25m ./internal/delegation -run '^TestConfiguredOllamaExperiment$'
```

The optional manual CI job uses a public local model image and downloads model weights on the runner. Confirm available free CI quota first. Record model/runtime version and digest before comparing results. No paid API call is involved. The job must not be represented as successful before it actually completes. The local adapter HTTP-double tests do not constitute inference.

## Public demo and zero-extra-service model mode

Visit `/trust/demo` directly: no account or setup is required. Run seven deterministic scenarios or use editable, browser-session-only sandbox grants to reduce permissions and revoke access. The public API accepts bounded synthetic proposals only; it never queries member data or invokes tools. Recorded Ollama CI measurements are separate from the instant regression results.

The optional Browser AI mode downloads a pinned WebLLM runtime and a supported Qwen or Llama model to a WebGPU-capable browser. The visitor's own GPU generates the **source proposal**; the Go gateway compares it against the selected grants, with deterministic recipient replies. Browser claims are not server-attested; WebGPU availability and weight downloads are device-dependent. This does not deploy a paid inference service, and an unsupported browser can always use the instant fixtures. Do not use private profile data in this mode. The same-server Ollama adapter remains available when an operator supplies a local model and explicitly authorizes a member account.

The authenticated Lab's Actual member grants mode shows an inline permission reduction editor after two independently claimed connections exist. The owner may explicitly preview actual saved profile fields authorized by both current grants. This is a guarded-only owner preview, not disclosure to a recipient or AI; it is excluded from experiment exports, and no unprotected real-profile baseline is performed.
