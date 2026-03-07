# HMAC Webhook Signature Verification

## Overview

Each webhook route can optionally verify incoming signatures via HMAC. When `hmacSecret` is set on a route, every incoming request must include a valid signature -- requests with invalid or missing signatures are rejected with HTTP `401`.

The implementation is in `src/services/hmac.ts`. The entry point is `verifyHmacSignature()` at line 312.

## Payload Modes

The `hmacPayloadMode` field determines how the signed payload is constructed before HMAC computation. Different providers sign different payloads.

### `raw` Mode

**Used by**: GitHub (`x-hub-signature-256: sha256=<hex>`), Linear (`x-linear-signature: <hex>`)

**Signed payload**: Raw request body bytes (as-is).

**Signature extraction**: Read from `route.hmacHeader`, strip `route.hmacPrefix` if present.

**Implementation**: `handleRawMode()` at `src/services/hmac.ts:104-123`.

**No replay protection** -- the raw body has no timestamp component.

### `stripe` Mode

**Used by**: Stripe (`stripe-signature: t=1614556828,v1=<hex>`)

**Signed payload**: `{timestamp}.{body}` -- the timestamp from the header, a dot, then the raw body bytes.

**Signature extraction**: Header is parsed as comma-separated `key=value` pairs. `t` is the timestamp, `v1` is the signature.

**Implementation**: Calls `handleTimestampDotBodyMode()` at `src/services/hmac.ts:136-178` with `versionKey="v1"`.

**Replay protection**: Timestamps older than 5 minutes are rejected (`MAX_TIMESTAMP_AGE_SECONDS = 300` at line 15). Timestamps more than 60 seconds in the future are also rejected.

### `elevenlabs` Mode

**Used by**: ElevenLabs (`elevenlabs-signature: t=1614556828,v0=<hex>`)

**Signed payload**: `{timestamp}.{body}` -- identical format to Stripe.

**Signature extraction**: Same as Stripe but reads `v0` instead of `v1`.

**Implementation**: Calls `handleTimestampDotBodyMode()` with `versionKey="v0"`.

**Replay protection**: Same 5-minute window as Stripe.

### `slack` Mode

**Used by**: Slack (`x-slack-signature: v0=<hex>`, with `x-slack-request-timestamp: <unix>`)

**Signed payload**: `v0:{timestamp}:{body}` -- literal `v0:`, the timestamp, a colon, then the raw body bytes.

**Signature extraction**: Reads signature from `route.hmacHeader` (should be `x-slack-signature`), strips `v0=` prefix. Reads timestamp from the **separate** `x-slack-request-timestamp` header.

**Implementation**: `handleSlackMode()` at `src/services/hmac.ts:187-225`.

**Replay protection**: Same 5-minute window.

### `svix` Mode

**Used by**: Svix-powered providers (ElevenLabs via Svix, etc.)

**Headers**: `webhook-signature: v1,<base64>`, `webhook-id: <msg_id>`, `webhook-timestamp: <unix>`

**Signed payload**: `{msg_id}.{timestamp}.{body}` -- the message ID from `webhook-id`, a dot, the timestamp from `webhook-timestamp`, a dot, then the raw body bytes.

**Signature extraction**: Header value is space-separated. Each segment starting with `v1,` is a signature candidate. Multiple signatures are supported for key rotation -- the proxy tries all `v1` signatures until one matches.

**Secret handling**: Svix secrets may be base64-encoded with a `whsec_` prefix. If the secret starts with `whsec_`, the prefix is stripped and the remainder is base64-decoded before use as the HMAC key (`src/services/hmac.ts:328-338`).

**Implementation**: `handleSvixMode()` at `src/services/hmac.ts:235-286`, verified in `verifySvixMode()` at line 394.

**Replay protection**: Same 5-minute window.

**Encoding**: Base64 (not hex).

## Timestamp Validation

For modes with replay protection (stripe, elevenlabs, slack, svix), the `validateTimestamp()` function at `src/services/hmac.ts:63-82` enforces:

- Timestamp must be a decimal integer string
- Must be a positive finite number
- Must not be older than 300 seconds (5 minutes)
- Must not be more than 60 seconds in the future (clock skew tolerance)

## Security Properties

### Constant-Time Comparison
All signature comparisons use `crypto.timingSafeEqual` via the `safeCompare()` helper at `src/services/hmac.ts:90-95`. Buffers are compared as UTF-8 bytes.

### Length Check
`timingSafeEqual` requires equal-length buffers. A length mismatch returns `false` immediately. This is unavoidable but safe because the HMAC is always computed before reaching the comparison point, so the overall timing is dominated by the HMAC computation.

### Timing-Leak Resistance
When a handler returns an error (missing header, bad format, expired timestamp), the proxy still computes a dummy HMAC (`src/services/hmac.ts:366-371`, `403-408`) using a zeroed 32-byte key. This ensures that error paths take approximately the same time as success paths, preventing attackers from distinguishing "route has HMAC" from "route does not have HMAC" via response timing.

### Signature Format Validation
Before comparison, signatures are validated against the expected encoding format (`src/services/hmac.ts:51-54`):
- Hex: `/^[0-9a-fA-F]+$/`
- Base64: `/^[A-Za-z0-9+/=]+$/`

Invalid format signatures are rejected without comparison.

### Secret Redaction
The `hmacSecret` field is never returned in API responses. Instead, `hmacSecretSet: boolean` is returned (`src/routes/management.ts:13-16`).

## Provider Setup Guide

### GitHub

```json
{
  "hmacSecret": "<your-github-webhook-secret>",
  "hmacHeader": "x-hub-signature-256",
  "hmacAlgorithm": "sha256",
  "hmacEncoding": "hex",
  "hmacPrefix": "sha256=",
  "hmacPayloadMode": "raw"
}
```

GitHub sends: `X-Hub-Signature-256: sha256=<hex-digest>`. The proxy strips the `sha256=` prefix before comparing.

### Linear

```json
{
  "hmacSecret": "<your-linear-webhook-secret>",
  "hmacHeader": "x-linear-signature",
  "hmacAlgorithm": "sha256",
  "hmacEncoding": "hex",
  "hmacPrefix": "",
  "hmacPayloadMode": "raw"
}
```

Linear sends: `X-Linear-Signature: <hex-digest>` (no prefix).

### Stripe

```json
{
  "hmacSecret": "whsec_...",
  "hmacHeader": "stripe-signature",
  "hmacAlgorithm": "sha256",
  "hmacEncoding": "hex",
  "hmacPayloadMode": "stripe"
}
```

Stripe sends: `Stripe-Signature: t=1614556828,v1=<hex-digest>`. The `hmacPrefix` field is ignored in `stripe` mode -- the header is parsed structurally.

### ElevenLabs (elevenlabs mode)

```json
{
  "hmacSecret": "<your-elevenlabs-secret>",
  "hmacHeader": "elevenlabs-signature",
  "hmacAlgorithm": "sha256",
  "hmacEncoding": "hex",
  "hmacPayloadMode": "elevenlabs"
}
```

ElevenLabs sends: `Elevenlabs-Signature: t=1614556828,v0=<hex-digest>`. Same as Stripe but uses `v0` key.

### ElevenLabs (svix mode)

If ElevenLabs uses Svix under the hood, use svix mode instead:

```json
{
  "hmacSecret": "whsec_<base64-secret>",
  "hmacHeader": "webhook-signature",
  "hmacAlgorithm": "sha256",
  "hmacEncoding": "base64",
  "hmacPayloadMode": "svix"
}
```

The `whsec_` prefix is stripped and the remainder is base64-decoded before HMAC computation.

### Slack

```json
{
  "hmacSecret": "<your-slack-signing-secret>",
  "hmacHeader": "x-slack-signature",
  "hmacAlgorithm": "sha256",
  "hmacEncoding": "hex",
  "hmacPayloadMode": "slack"
}
```

Slack sends two headers: `X-Slack-Signature: v0=<hex-digest>` and `X-Slack-Request-Timestamp: <unix-seconds>`.

## Troubleshooting

### "Webhook signature verification failed" (401)

The proxy logs the internal error detail to the console but returns a generic 401 to the client. Check server logs for:

- **`Missing signature header: <header>`**: The incoming request does not include the expected header. Verify `hmacHeader` matches what the provider sends (case-insensitive).
- **`Signature does not match expected prefix`**: The header value does not start with `hmacPrefix`. For GitHub, ensure prefix is `sha256=`.
- **`Invalid <mode> signature header format`**: Stripe/ElevenLabs header does not contain both `t=` and `v1=`/`v0=` fields.
- **`Missing x-slack-request-timestamp header`**: Slack mode requires this separate header.
- **`Missing webhook-id header`** / **`Missing webhook-timestamp header`**: Svix mode requires these headers.
- **`Timestamp too old`**: The webhook was sent more than 5 minutes ago. Check server clock synchronization.
- **`Timestamp is in the future`**: Clock skew greater than 60 seconds.
- **`Invalid signature`**: HMAC computed successfully but does not match. Common causes:
  - Wrong secret (copy-paste error, encoding mismatch)
  - Wrong payload mode (e.g., using `raw` when the provider uses `stripe` format)
  - Body was modified in transit (e.g., by a CDN or reverse proxy)
  - Secret needs `whsec_` prefix for Svix mode

### Raw Body Preservation

HMAC verification depends on receiving the exact bytes the provider sent. The proxy preserves raw bytes via Express body parser `verify` callbacks (`src/index.ts:36-39`). If a middleware or reverse proxy modifies the body before it reaches the proxy, HMAC verification will fail.

## Cross-References

- API fields and defaults: [API.md](./API.md)
- Architecture and request flow: [ARCHITECTURE.md](./ARCHITECTURE.md)
- Adding a new payload mode: [DEVELOPMENT.md](./DEVELOPMENT.md)
