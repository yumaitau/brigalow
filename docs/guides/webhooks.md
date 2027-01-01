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

`event_id` is the message's own number, and it stays the same if the message is sent again. `at` is when this try was sent, in seconds since 1970. **It isn't when the thing happened,** because a message can arrive hours late.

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

Brigalow has to be able to reach the address. To change the key, run step 2 again. The next message uses the new one, even if it's been waiting. **Messages that the other system refuses in between aren't sent again.** To lose none, let the other system accept both keys for a few minutes.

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

## If the other system is away

Brigalow keeps a message until it arrives, for about a day. You don't have to turn this on. It started with version 1.121. Before that, each message was tried once.

| What happened | What Brigalow does |
| --- | --- |
| No answer within 3 seconds, no connection, or the answer `408`, `429` or `5xx` | Sends it again after 1 minute, then 2, 4, 8, 16 and 32 minutes, then every hour. That's up to 29 tries, and fewer if many messages wait: while the other system is away, Brigalow sends about one a minute, and the newest first |
| It couldn't read the webhook's key, or the key is too short | The same |
| Any other answer that isn't `2xx`, such as `400`, `401`, `403`, `404` or a redirect | **Gives up straight away.** The other system got the message and said no, or the address is wrong. The same message would get the same answer an hour later |
| A day has passed | Gives up. Nothing is sent once it's 24 hours old |

- **Signing never waits for this.** Files are still signed while the other system is away.
- **A restart or an upgrade doesn't lose messages.** They wait in the database, with exactly what's in the message above and how often it's been tried.
- **When nothing gets through, Brigalow slows down.** After a few tries in a row, it tries one message a minute. Once the other system answers again, the rest follow, and the last of them within about an hour.
- **Up to 5,000 messages can wait.** After that, new ones are given up, and the audit log has each of them. The ones that wait are still sent.
- **If you change the address,** messages that wait go to the new one. If you turn the webhook off, they're given up after a day.

**To see it,** open **Overview** as an administrator or auditor. It says how many messages haven't arrived, and why. The audit log has one entry for each message, once it has arrived or been given up, with the number of tries. There's no entry for each try.

**A message can still be lost** if the server stops dead in the moment between signing a file and saving the message. So if a release waits for `request.signed`, also let it ask Brigalow for the file's status after a while.

## Check each message before you trust it

Anyone who finds the address could send a fake message, so the system receiving them must do these five things:

1. **Check the signature** before reading anything else. The header `X-Brigalow-Signature` is a Base64 HMAC-SHA256 of `brigalow.notification.v1`, a line break, then the message exactly as it arrived.
2. **Refuse old ones.** More than 60 seconds since `at` is too old. Each try has a new time and a new signature, so this is right for a message that comes hours late too. It stops somebody from sending a copy of an old message.
3. **Ignore repeats, and answer `200` or `204` to them.** If your answer gets lost, Brigalow sends the message again. Remember each `event_id` for two days, somewhere that outlasts a restart. If you answer a repeat with an error, Brigalow records it as failed.
4. **Don't count on the order.** A message that failed comes after newer ones, so `request.signed` can arrive before `approval.decided`. Use the message as a hint, and look the request up in Brigalow to see how it stands now.
5. **Never treat it as approval.** For anything important, look the request up in Brigalow.

In Python:

```python
import base64, hashlib, hmac, json, time

LABEL = b"brigalow.notification.v1\n"
TWO_DAYS = 2 * 24 * 3600

def check(body: bytes, header: str, key: bytes) -> dict:
    expected = hmac.new(key, LABEL + body, hashlib.sha256).digest()
    if not hmac.compare_digest(base64.b64decode(header, validate=True), expected):
        raise ValueError("wrong signature")
    event = json.loads(body)
    if abs(time.time() - event["at"]) > 60:
        raise ValueError("too old")
    return event

def receive(body: bytes, header: str, key: bytes, done: dict[str, float], handle) -> int:
    """Gives back the status to answer with. `done` has to outlast a restart, so keep it in a file or a database."""
    try:
        event = check(body, header, key)
    except ValueError:
        return 403
    for old in [i for i, when in done.items() if time.time() - when > TWO_DAYS]:
        del done[old]
    if event["event_id"] not in done:
        try:
            handle(event)
        except Exception:
            return 500  # Brigalow sends it again later
        done[event["event_id"]] = time.time()
    return 204
```

`handle` is your own part. It has to finish within 3 seconds, so let it note what to do, and do slow work afterwards.

`key` is the contents of the secret file, without the line break at the end. A program that follows the same rules checks every kind of event in our tests.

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

You still need to add the checks for old and repeated messages, and answer `200` to a repeat. Store the secret in a property of type `password2`.

## If messages don't arrive

Open **Audit log** and choose **Keys and settings** (or search for `notification`) to see delivery entries. The page shows the event, the reason in plain words if delivery failed, and the number of tries when it took more than one. In **Download as evidence** and in your SIEM, each `notification.delivered` and `notification.failed` entry also has its `event_id`, `tries`, and one of the reason codes below. It never has what the other system sent, its address or the key. **A message that's still being tried isn't there yet.** **Overview** says so instead.

| Reason | What happened | What to check |
| --- | --- | --- |
| `timeout` | The receiver didn't answer within 3 seconds | Return `200` or `204` quickly, and do slow work afterwards |
| `connect_failed` | Brigalow couldn't connect, or didn't trust the receiver's TLS certificate | Check network reachability, DNS, and `tls_ca_file` if you use an internal CA |
| `redirect_refused` | The receiver answered with a `3xx` redirect | Configure the final HTTPS address |
| `http_401` | The receiver answered `401` | Check whether the endpoint requires credentials Brigalow doesn't send |
| `http_403` | The receiver answered `403` | Check that both sides have exactly the same key, that the signature is worked out from `brigalow.notification.v1\n` and the message as it arrived, and that the receiver's clock is right |
| `http_404` | The receiver answered `404` | Check the path in the webhook address |
| `http_408` | The receiver answered `408`, because the message took too long to reach it | Check the network between them |
| `http_429` | The receiver answered `429` | Raise the receiver's rate limit |
| `http_5xx` | The receiver answered with a `5xx` server error | Check the receiver's own logs |
| `http_error` | The receiver answered with another non-`2xx` status | Check the receiver's logs (for example `400`, `405` or `409`) |
| `queue_full` | 5,000 messages were already waiting, so this one wasn't tried | Bring the receiver back, or make it faster |
| `too_old` | A day had passed before it was tried, such as when Brigalow itself was off | Look the request up in Brigalow |
| `secret_unavailable` | Brigalow couldn't read the webhook key from Key Vault | Check the Key Vault address, managed identity and secret permissions |
| `secret_too_short` | The webhook key is shorter than 32 bytes | Generate a new key with `openssl rand -hex 32` |

**What was given up isn't sent later.** To catch up, search the audit log for `notification.failed`. Each entry links to its request.

- **They go one at a time.** A slow receiver holds up only its own organisation's messages.
- **Redirects aren't followed.** Use the final address.

## What changes when you upgrade to 1.121

Nothing to set. The message, its signature and its seven fields are the same as before. Two things are new for the other system:

- **The same message can come twice,** up to a day apart, with the same `event_id`. **If the other system doesn't look for repeats, it may do the same thing twice,** such as starting a release step again. That's only when it did get the message, and its answer was late or lost. If you look for repeats already, check that it remembers for two days and not a few minutes, and answers `200` to them.
- **Messages can come hours late.** Check that it looks up how the request stands now.

**If you go back to an earlier version,** you go back to a copy of the database from before the upgrade (SOP 14). Messages that were waiting then are lost, and the earlier version tries each new one once. **If you move to a restored copy on 1.121 or later** (SOP 15), messages that were waiting at that time and are less than a day old are sent again, with the same `event_id`.
