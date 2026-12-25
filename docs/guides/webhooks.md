# Tell another system when something happens

Brigalow can send a short message to another system each time a request needs approval, is decided, or finishes. Use it to post in Teams or Slack, update a change ticket, or start the next step of a release.

You need to be the person who runs the Brigalow server, because this is set up in its settings.

> **People don't need this to approve things.** Brigalow already sends reviewers [email](email.md).

## What gets sent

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

That's everything. There are no names, file names, reasons or signatures in it, so nothing sensitive leaves Brigalow. People follow the link to see more, and sign in as usual.

| Event | When it's sent |
| --- | --- |
| `approval.requested` | A request needs someone to approve it |
| `approval.decided` | Someone approved or rejected it |
| `request.signed` | It was signed |
| `request.rejected` | A reviewer, a policy or an outside check stopped it |
| `request.failed` | Something went wrong while signing |
| `request.expired` | Nobody decided in time |

## Set it up

1. Make a secret that both systems will know. Only the Brigalow server should be able to read the file:

   ```bash
   umask 077
   openssl rand -hex 32 > /etc/brigalow/webhook.secret
   ```

2. Add this to `brigalow.toml`, with your own values. Each organisation can have one:

   ```toml
   [[notifications]]
   org = "<organisation ID>"
   url = "https://hooks.internal.example/brigalow"
   secret_file = "/etc/brigalow/webhook.secret"
   events = ["all"]
   # Only if the other system's certificate comes from your own organisation:
   # tls_ca_file = "/etc/brigalow/internal-ca.pem"
   ```

   Without `events`, only `approval.requested` is sent. You can also list the ones you want.

3. Restart Brigalow, then send in a test file that needs approval.

`deploy.py` can't set this up on Azure yet.

## Check each message before you trust it

Anyone who finds the address could send a fake message, so the system receiving them must do these four things:

1. **Check the signature** before reading anything else. The header `X-Brigalow-Signature` is a Base64 HMAC-SHA256 of `brigalow.notification.v1`, a line break, then the message exactly as it arrived.
2. **Refuse old ones.** `at` is when it was sent. More than 60 seconds ago is too old.
3. **Refuse repeats.** Remember each `event_id` for a few minutes.
4. **Never treat it as approval.** For anything important, look the request up in Brigalow.

In Python:

```python
import base64, hashlib, hmac, json, time

LABEL = b"brigalow.notification.v1\n"

def check(body: bytes, header: str, key: bytes, seen: set[str]) -> dict:
    expected = hmac.new(key, LABEL + body, hashlib.sha256).digest()
    if not hmac.compare_digest(base64.b64decode(header, validate=True), expected):
        raise ValueError("wrong signature")
    event = json.loads(body)
    if abs(time.time() - event["at"]) > 60:
        raise ValueError("too old")
    if event["event_id"] in seen:
        raise ValueError("already handled")
    seen.add(event["event_id"])
    return event
```

`key` is the contents of the secret file, without the line break at the end. A program much like this one checks every kind of event in our tests.

The link to put in Teams or Slack is `https://<your Brigalow address>/orgs/<org>/requests/<request>`.

### ServiceNow

**We haven't tested this,** and couldn't check it against ServiceNow's reference. It's based on other people's examples. ServiceNow has a [guide to checking webhooks](https://www.servicenow.com/community/developer-advocate-blog/hmac-validation-in-servicenow-securing-webhook-integrations-with/ba-p/3382297). Try it on a development instance first.

In a scripted REST resource, this compares the signature:

```javascript
var body = request.body.dataString;
var key = gs.base64Encode(gs.getProperty('x_brigalow.webhook_key'));
var expected = new CertificateEncryption().generateMac(
  key, 'HmacSHA256', 'brigalow.notification.v1\n' + body);
if (request.getHeader('X-Brigalow-Signature') !== expected) {
  response.setStatus(403);
  return;
}
```

You still need to add the checks for old and repeated messages. Store the secret in a property of type `password2`.

## If messages don't arrive

Open **Audit log** and look for `notification.delivered` and `notification.failed`.

- **Each message is tried once.** If the other system is down or takes longer than 3 seconds, that message is lost. Signing carries on either way.
- **Messages can arrive out of order.** Look the request up if the order matters.
- **They go one at a time.** If 500 are waiting for a slow system, newer ones are dropped and recorded as failed.
- **Redirects aren't followed.** Use the final address.
