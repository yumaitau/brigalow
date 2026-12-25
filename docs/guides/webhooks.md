# Outbound lifecycle webhooks

Brigalow can send signed, minimal-disclosure HTTPS webhooks to external automation systems such as **ServiceNow**, **Microsoft Teams**, **Slack**, or a release deployment controller whenever signing requests move through their lifecycle.

## Security model

- **Informational only:** Delivery never confers approval or signing authority. A webhook secret cannot approve, deny, or sign a request.
- **Minimal disclosure:** Payloads contain only seven fields (`version`, `event`, `org`, `project`, `request`, `event_id`, `at`). No identity claims, artifact bytes, signatures, credentials, or denial notes ever cross the webhook boundary. Receivers that need details call the authenticated Brigalow API (`GET /v1/orgs/{org}/requests/{request}`) using their own read-scoped credential.
- **Operator-owned endpoints:** Webhook URLs are configured only in server TOML (`[[notifications]]`). API callers cannot supply or redirect outbound URLs.
- **Fail-safe delivery:** One bounded HTTPS POST (3-second timeout, no redirects, no proxy, verified TLS). Delivery failure is recorded in the tamper-evident audit log (`notification.failed`) and never blocks or rolls back signing.

## Configuration

Generate a random secret file readable only by the server user (`0600`, at least 32 bytes):

```bash
umask 077
openssl rand -hex 32 > /etc/brigalow/webhook.secret
chmod 0600 /etc/brigalow/webhook.secret
```

Add an entry to `brigalow.toml` (one endpoint per organisation):

```toml
[[notifications]]
org = "00000000-0000-0000-0000-000000000001"
url = "https://hooks.internal.example/brigalow"
secret_file = "/etc/brigalow/webhook.secret"
# Optional private CA bundle for internal TLS endpoints:
# tls_ca_file = "/etc/brigalow/internal-ca.pem"
# Optional event filter (defaults to ["approval.requested"] if omitted):
events = [
  "approval.requested",
  "approval.decided",
  "request.signed",
  "request.rejected",
  "request.failed",
]
# Shorthand for all five lifecycle events:
# events = ["all"]
```

### Supported events

| Event | When emitted |
| --- | --- |
| `approval.requested` | A request enters `awaiting_approval` and needs human review. |
| `approval.decided` | An eligible reviewer records an approval or denial decision. |
| `request.signed` | Signing (and any required timestamp + attestations) succeeded. |
| `request.rejected` | A request was denied by a reviewer, blocked by a pre-sign gate, or rejected by policy. |
| `request.failed` | The key backend, timestamp authority, or attestation signing failed. |

## Payload and signature verification

Every POST carries `Content-Type: application/json` and header `X-Brigalow-Signature` containing the standard Base64 HMAC-SHA256 digest over the exact bytes:

```text
brigalow.notification.v1\n<raw HTTP request body bytes>
```

Example payload:

```json
{
  "version": 1,
  "event": "request.signed",
  "org": "00000000-0000-0000-0000-000000000001",
  "project": "00000000-0000-0000-0000-000000000002",
  "request": "6f7f9e3e-0c5a-4f3b-b8a2-58c2f3b5f8f9",
  "event_id": "2c8a2a8d-7d5d-41b0-9f5c-02a74c0c60d1",
  "at": 1766620800
}
```

Receivers **must**:
1. Verify `X-Brigalow-Signature` in constant time **before** parsing JSON.
2. Reject events whose `at` timestamp is older than your replay window (for example, ±60 seconds).
3. Deduplicate `event_id` values for at least twice the replay window.

### Python verifier (Teams / Slack / internal bridge)

```python
import base64, hashlib, hmac, json, time

DOMAIN = b"brigalow.notification.v1\n"

def verify_webhook(raw_body: bytes, signature_header: str, secret: bytes, seen_ids: set[str]) -> dict:
    expected = hmac.new(secret, DOMAIN + raw_body, hashlib.sha256).digest()
    supplied = base64.b64decode(signature_header, validate=True)
    if not hmac.compare_digest(supplied, expected):
        raise ValueError("invalid signature")
    event = json.loads(raw_body)
    if abs(time.time() - int(event["at"])) > 60:
        raise ValueError("stale timestamp")
    if event["event_id"] in seen_ids:
        raise ValueError("replayed event")
    seen_ids.add(event["event_id"])
    return event
```

Once verified, your bridge can post a link to `https://<brigalow-host>/orgs/<org>/requests/<request>` into a **Microsoft Teams** Workflow or **Slack** channel — reviewers still authenticate to Brigalow directly via OIDC to review and approve.

### ServiceNow Scripted REST API receiver

In a ServiceNow Scripted REST Resource (`POST /api/x_brigalow/events`), verify the raw body with `GlideCertificateEncryption` / `GlideMac` against a stored Credential / System Property before opening or updating a Change Task:

```javascript
(function process(request, response) {
  var rawBody = request.body.dataString;
  var sig = request.getHeader('X-Brigalow-Signature') || '';
  var secret = gs.getProperty('x_brigalow.webhook_secret');
  var mac = new GlideMac();
  var expected = mac.generateMac(secret, 'brigalow.notification.v1\n' + rawBody, 'HmacSHA256');
  if (sig !== expected) {
    response.setStatus(403);
    return;
  }
  var ev = JSON.parse(rawBody);
  var now = Math.floor(new Date().getTime() / 1000);
  if (Math.abs(now - ev.at) > 60) {
    response.setStatus(409);
    return;
  }
  // Route ev.event ('approval.requested', 'approval.decided', 'request.signed', 'request.rejected')
  // to your change management table using ev.org, ev.project, and ev.request.
  response.setStatus(202);
})(request, response);
```
