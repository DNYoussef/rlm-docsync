# rlm-docsync

**Verify documentation claims against code, with tamper-evident evidence packs.**

rlm-docsync keeps your documentation in sync with your codebase by
extracting claims from docs, inspecting source code for evidence, and
producing SHA-256 hash-chained evidence packs that record whether each claim
is (or is not) satisfied and make later tampering with that record detectable.
This is tamper-EVIDENT hash chaining, not signing: anyone can re-chain a pack,
so it detects edits, it does not prove authorship.

## How It Works

Every document is a list of **claims** about your system. rlm-docsync
reads a manifest (`guardspine.docs.yaml`), walks each document, extracts
claims, then inspects the codebase for evidence. The output is an
**evidence pack** -- a JSON file with SHA-256 hash chains that anyone
can independently verify.

### Two Modes

| Mode | Doc is... | Code is... | Output |
|------|-----------|------------|--------|
| **spec-first** | truth | inspected | Violations where code diverges from docs |
| **reality-first** | reserved | truth | Not implemented; the runner fails closed instead of generating PRs |

`reality-first` is accepted by the manifest schema only as a reserved future
mode. Current releases do not rewrite documentation or open PRs from live code.
If a manifest requests `reality-first`, the runner raises before producing an
evidence pack so stale docs cannot be reported as reconciled.

## Quick Start

```bash
pip install -e .

# Create a manifest (see examples/guardspine.docs.yaml)
docsync run --manifest guardspine.docs.yaml

# Verify an evidence pack
docsync verify --pack evidence-pack.json

# Optional: sanitize claims before bundle sealing
docsync run --manifest guardspine.docs.yaml \
  --pii-shield-enabled \
  --pii-shield-endpoint https://pii-shield.example/sanitize \
  --pii-shield-salt-fingerprint sha256:deadbeef
```

## Manifest Format

```yaml
version: "1.0"
docs:
  - path: docs/architecture.md
    mode: spec-first
    claims:
      - id: ARCH-001
        text: "All API endpoints require authentication"
        evidence:
          - type: code
            pattern: "@requires_auth"
            scope: "src/api/"
```

## Evidence Packs

Each run produces a JSON evidence pack containing:

- Manifest snapshot (hash of the manifest at run time)
- Per-claim results (pass, fail, skip) with evidence references
- SHA-256 hash chain linking every entry to its predecessor
- Timestamp and runner metadata
- Optional `sanitization` attestation block (GuardSpine v0.2.1 format)

Use `docsync verify --pack <file>` to validate the hash chain
independently.

## PII-Shield Integration

rlm-docsync integrates [PII-Shield](https://github.com/aragossa/pii-shield) to sanitize claim text and evidence content before sealing evidence packs.

### Why

Documentation claims may reference real system credentials, internal hostnames, API keys, or PII from examples. When these claims are packaged into evidence packs and shared with auditors or stored long-term, unsanitized secrets become a data exposure risk. PII-Shield uses Shannon entropy analysis to detect high-entropy secrets and replaces them with deterministic HMAC tokens.

### Where

Sanitization runs in `src/rlm_docsync/sanitization.py` and is applied to claim text and evidence messages in `src/rlm_docsync/runner.py` before the evidence pack hash chain is computed.

### How

```bash
docsync run --manifest guardspine.docs.yaml \
  --pii-shield-enabled \
  --pii-shield-endpoint https://pii-shield.example/sanitize \
  --pii-shield-salt-fingerprint sha256:your-org-fingerprint
```

| Flag | Default | Description |
|------|---------|-------------|
| `--pii-shield-enabled` | `false` | Enable PII-Shield sanitization |
| `--pii-shield-endpoint` | (empty) | Remote API URL |
| `--pii-shield-api-key` | `$PII_SHIELD_API_KEY` env var | Optional API key for the endpoint |
| `--pii-shield-salt-fingerprint` | `sha256:00000000` | HMAC salt fingerprint |
| `--pii-shield-fail-closed` | `true` | Exit on sanitization error |

When enabled, evidence packs include a `sanitization` attestation block (v0.2.1 format) documenting the engine, method, and redaction count.

## Scope

rlm-docsync does NOT include compression, decision queues,
organizational policy, or approval workflows. For enterprise features,
see GuardSpine.

## License

Apache 2.0. See [LICENSE](LICENSE).
