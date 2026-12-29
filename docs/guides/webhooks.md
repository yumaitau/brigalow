# Tell another system when something happens

Brigalow can send a short message to another system each time a request needs approval, is decided, or finishes. Use it to update a change ticket or start the next step of a release.

**Most systems need something small in between.** Teams, Slack and service desks each expect their own kind of message. So you need a program or flow of yours that [checks Brigalow's message](#check-each-message-before-you-trust-it) and passes it on. We haven't made ready-made ones yet.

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
| `request.rejected` | A reviewer, a policy or an outside check stopped it, or its author withdrew it |
| `request.failed` | Something went wrong while signing |
| `request.expired` | Nobody decided in time |

## Set it up on Azure

1. Make a key that both systems will know, and give it to the other system:

   ```bash
   openssl rand -hex 32
   ```

2. In a [working session](azure-setup.md), store the same key in Key Vault. Paste it when you're asked. It isn't shown or saved anywhere else:

   ```bash
   deploy --stage webhook-key
   ```

3. Add the address to the end of the command in `$W/app-command`, then run it. **Leave it there.** A later run without it stops and changes nothing:

   ```bash
   --webhook https://hooks.internal.example/brigalow
   ```

   It gets every event. For only some, add `--webhook-events request.signed,request.rejected`.

4. Send in a test file that needs approval. In **Audit log**, choose **Keys and settings** (or search for `notification`). Each entry names the event and, if delivery failed, says why.

Brigalow has to be able to reach the address. To change the key, run step 2 again. The next event uses the new one, so change it in the other system at the same time.

## Set it up anywhere else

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

Open **Audit log** and choose **Keys and settings** (or search for `notification`) to see `notification.delivered` and `notification.failed` entries. Each entry names the event and, on failure, records a short fixed reason code — never response bodies, addresses or secrets.

| Reason | What happened | What to check |
| --- | --- | --- |
| `timeout` | The receiver didn't answer within 3 seconds | Return `200` or `204` quickly, and do slow work afterwards |
| `connect_failed` | Brigalow couldn't connect, or didn't trust the receiver's TLS certificate | Check network reachability, DNS, and `tls_ca_file` if you use an internal CA |
| `redirect_refused` | The receiver answered with a `3xx` redirect | Configure the final HTTPS address |
| `http_401` | The receiver answered `401` | Check whether the endpoint requires credentials Brigalow doesn't send |
| `http_403` | The receiver answered `403` | Check that both sides have the exact same webhook key and verify `brigalow.notification.v1\n` + raw body |
| `http_404` | The receiver answered `404` | Check the path in the webhook address |
| `http_429` | The receiver answered `429` | Raise the receiver's rate limit |
| `http_5xx` | The receiver answered with a `5xx` server error | Check the receiver's own logs |
| `http_error` | The receiver answered with another non-`2xx` status | Check the receiver's logs (for example `400`, `405` or `409`) |
| `queue_full` | 500 events were already waiting for this receiver | Speed up or restore the receiver |
| `secret_unavailable` | Brigalow couldn't read the webhook key from Key Vault | Check the Key Vault address, managed identity and secret permissions |
| `secret_too_short` | The webhook key is shorter than 32 bytes | Generate a new key with `openssl rand -hex 32` |

- **Each message is tried once.** If the other system is down or takes longer than 3 seconds, that message is lost. Signing carries on either way.
- **Messages can arrive out of order.** Look the request up if the order matters.
- **They go one at a time.** If 500 are waiting for a slow system, newer ones are dropped and recorded as failed.
- **Redirects aren't followed.** Use the final address.
