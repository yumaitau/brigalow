//! Client for the detonation sandbox. Azure scans get one new container group each, with no
//! managed identity and no route out; it is deleted whether or not the scan succeeds.
use brigalow_core::{
    again,
    intake::{Report, Rules, WindowsAnswer},
};
use brigalow_crypto::azure::{json_body, ManagedIdentity};
use serde::de::DeserializeOwned;
use serde_json::json;
use std::{
    io::Read,
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;
const ARM: &str = "https://management.azure.com";
const API: &str = "api-version=2023-05-01";
const PORT: u16 = 8088;

/// How long the sandbox has to answer. Its own limits add up to less.
const ANSWER: Duration = Duration::from_secs(300);
/// A hundred files can have a lot to say about them.
const MOST_ANSWER: u64 = 16 * 1_048_576;
/// How long a file can wait for Azure to allow another container.
const PATIENCE: Duration = Duration::from_secs(3600);

/// Fetching a Windows image takes minutes, and Azure doesn't always have room. Nobody should wait long for this, because
/// a person can decide without it.
const WINDOWS_START: Duration = Duration::from_secs(900);
const WINDOWS_PATIENCE: Duration = Duration::from_secs(300);

/// How asking Azure for a container went.
enum Answer<T> {
    Done(T),
    /// Azure allows only so many new containers an hour. It sometimes says how long to wait.
    Busy(Option<Duration>),
    Failed(&'static str),
}
/// Keeps asking while Azure is busy, a little less often each time.
fn patiently<T>(
    patience: Duration,
    mut ask: impl FnMut() -> Answer<T>,
    mut wait: impl FnMut(Duration),
) -> Result<T> {
    let (mut waited, mut next) = (Duration::ZERO, Duration::from_secs(20));
    loop {
        match ask() {
            Answer::Done(value) => return Ok(value),
            Answer::Failed(why) => return Err(why),
            Answer::Busy(_) if waited >= patience => return Err("sandbox_start"),
            Answer::Busy(told) => {
                let pause = told
                    .unwrap_or(next)
                    .clamp(Duration::from_secs(5), Duration::from_secs(300));
                wait(pause);
                waited += pause;
                next = (next * 3 / 2).min(Duration::from_secs(120));
            }
        }
    }
}
/// How long a container has to start. Nearly all take less than a minute, and one that hasn't by now never will.
const START: Duration = Duration::from_secs(180);

/// Checks a file, in another new container if the first one lets it down. Now and then Azure picks a computer that never
/// starts it, or is too slow to finish. A failed check decides nothing, so trying again can't turn it into a clean one.
fn try_again<T>(mut check: impl FnMut() -> Result<T>) -> Result<T> {
    // A file that breaks the sandbox on purpose doesn't get to keep trying.
    let (mut starts, mut checks) = (3, 2);
    loop {
        let why = match check() {
            Ok(report) => return Ok(report),
            Err(why) => why,
        };
        let left = match why {
            "sandbox_start" | "sandbox_start_timeout" => &mut starts,
            "sandbox_unreachable" | "sandbox_unavailable" | "sandbox_failed" => &mut checks,
            _ => return Err(why),
        };
        *left -= 1;
        if *left == 0 {
            return Err(why);
        }
        tracing::warn!(why, "a sandbox let a file down, so a new one will check it");
    }
}
/// Whether Azure refused only because of how much is in use just now.
fn busy(status: u16, body: &serde_json::Value) -> bool {
    let code = body["error"]["code"].as_str().unwrap_or_default();
    status == 429
        || (status == 409
            && (code.contains("Quota") || matches!(code, "ServiceUnavailable" | "TooManyRequests")))
}

/// Takes out what the sandbox says about its own rules. One from before 1.103 doesn't say. The rest is as strict as ever.
fn apart<T: DeserializeOwned>(mut said: serde_json::Value) -> Result<(T, Option<Rules>)> {
    let rules = said.as_object_mut().and_then(|said| said.remove("rules"));
    let rules: Option<Rules> = rules
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| "sandbox_report_invalid")?;
    if rules.as_ref().is_some_and(|r| !r.fits()) {
        return Err("sandbox_report_invalid");
    }
    let said = serde_json::from_value(said).map_err(|_| "sandbox_report_invalid")?;
    Ok((said, rules))
}
pub struct Azure {
    pub identity: ManagedIdentity,
    pub subscription: Uuid,
    pub resource_group: String,
    pub location: String,
    pub subnet_id: String,
    pub image: String,
    /// For trying scripts on Windows, if that's turned on.
    pub windows_image: Option<String>,
    pub registry_server: String,
    pub registry_username: String,
    pub registry_password: Zeroizing<String>,
}
pub enum Target {
    /// A sandbox the operator already isolates, for example a container on an internal network.
    Http {
        url: reqwest::Url,
        /// Another one, on Windows.
        windows: Option<reqwest::Url>,
        token: Zeroizing<String>,
    },
    Azure(Box<Azure>),
}
pub struct Scanner {
    target: Target,
    client: reqwest::blocking::Client,
}
/// Whether nothing can still be using this sandbox. One lasts a few minutes, and is deleted when its check ends, unless
/// the server stopped first.
fn left_behind(group: &serde_json::Value, now: i64) -> bool {
    let ours = group["name"]
        .as_str()
        .is_some_and(|n| n.starts_with("brigalow-scan-"))
        && group["tags"]["role"] == "script-sandbox";
    let started = group["tags"]["started"]
        .as_str()
        .and_then(|s| s.parse::<i64>().ok());
    ours && started.is_some_and(|s| s < now - 1800)
}
struct Cleanup<'a> {
    scanner: &'a Scanner,
    azure: &'a Azure,
    url: String,
}
impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        for _ in 0..3 {
            let done = self.azure.identity.token().is_ok_and(|token| {
                self.scanner
                    .client
                    .delete(&self.url)
                    .timeout(Duration::from_secs(15))
                    .bearer_auth(token.as_str())
                    .send()
                    .is_ok_and(|r| r.status().is_success())
            });
            if done {
                return;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        tracing::warn!("sandbox deletion failed; it stops itself but the resource remains");
    }
}
impl Scanner {
    pub fn new(target: Target) -> Result<Self> {
        Ok(Self {
            target,
            client: reqwest::blocking::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(240))
                .build()
                .map_err(|_| "cannot build scanner client")?,
        })
    }
    /// Blocking. Deletes sandboxes that a server left behind when it stopped, and says how many there were.
    pub fn sweep(&self) -> Result<usize> {
        let Target::Azure(azure) = &self.target else {
            return Ok(0);
        };
        let groups = format!(
            "{ARM}/subscriptions/{}/resourceGroups/{}/providers/Microsoft.ContainerInstance/containerGroups",
            azure.subscription, azure.resource_group
        );
        let token = azure.identity.token().map_err(|_| "sandbox_identity")?;
        let ask = |request: reqwest::blocking::RequestBuilder| {
            let request = request.timeout(Duration::from_secs(20));
            request
                .bearer_auth(token.as_str())
                .send()
                .map_err(|_| "sandbox_unavailable")
        };
        let list = ask(self.client.get(format!("{groups}?{API}")))?;
        let list = json_body(list).map_err(|_| "sandbox_unavailable")?;
        let now = crate::auth::now();
        let old = list["value"].as_array().into_iter().flatten();
        let old: Vec<_> = old.filter(|g| left_behind(g, now)).collect();
        for group in &old {
            let name = group["name"].as_str().unwrap_or_default();
            ask(self.client.delete(format!("{groups}/{name}?{API}")))?;
        }
        Ok(old.len())
    }
    /// Blocking. Any transport, timeout or format problem is an error, never a clean result.
    pub fn scan(&self, nonce: Uuid, name: &str, content: &[u8]) -> Result<(Report, Option<Rules>)> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let body = json!({"version":1,"nonce":nonce,"name":name,"rules":true,"content":STANDARD.encode(content)});
        apart(self.ask("scan", &body, true)?)
    }
    /// Whether there's a Windows sandbox too.
    pub fn has_windows(&self) -> bool {
        match &self.target {
            Target::Http { windows, .. } => windows.is_some(),
            Target::Azure(azure) => azure.windows_image.is_some(),
        }
    }
    /// Blocking. Tries a script on Windows. If this fails, nothing is known, and that never counts as clean.
    pub fn on_windows(&self, nonce: Uuid, name: &str, content: &[u8]) -> Result<WindowsAnswer> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let body =
            json!({"version":1,"nonce":nonce,"name":name,"content":STANDARD.encode(content)});
        match &self.target {
            Target::Http { windows, token, .. } => {
                let url = windows.as_ref().ok_or("sandbox_unavailable")?;
                self.submit(url, token, "windows", &body)
            }
            Target::Azure(azure) => {
                let image = azure
                    .windows_image
                    .as_deref()
                    .ok_or("sandbox_unavailable")?;
                self.ask_azure(azure, ("Windows", image), "windows", &body, true)
            }
        }
    }
    /// How many files to look at again in one sandbox. One that's shared is kept from people's uploads meanwhile.
    pub fn at_once(&self) -> i64 {
        match self.target {
            Target::Azure(_) => 100,
            Target::Http { .. } => 20,
        }
    }
    /// Blocking. Looks again at files that are already signed, all in one sandbox. It only reads them. Nobody is waiting
    /// for this, so if Azure is busy it gives up straight away.
    pub fn again(
        &self,
        nonce: Uuid,
        files: &[(Uuid, String, Vec<u8>)],
    ) -> Result<(again::Answer, Option<Rules>)> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let files: Vec<_> = files
            .iter()
            .map(|(id, name, content)| json!({"id":id,"name":name,"content":STANDARD.encode(content)}))
            .collect();
        let body = json!({"version":1,"nonce":nonce,"rules":true,"files":files});
        apart(self.ask("again", &body, false)?)
    }
    fn ask<T: DeserializeOwned>(
        &self,
        work: &str,
        body: &serde_json::Value,
        waiting: bool,
    ) -> Result<T> {
        match &self.target {
            Target::Http { url, token, .. } => self.submit(url, token, work, body),
            Target::Azure(azure) if waiting => {
                try_again(|| self.ask_azure(azure, ("Linux", &azure.image), work, body, true))
            }
            Target::Azure(azure) => {
                self.ask_azure(azure, ("Linux", &azure.image), work, body, false)
            }
        }
    }
    fn submit<T: DeserializeOwned>(
        &self,
        url: &reqwest::Url,
        token: &str,
        work: &str,
        body: &serde_json::Value,
    ) -> Result<T> {
        let response = self
            .client
            .post(url.join(work).map_err(|_| "sandbox_unavailable")?)
            .timeout(ANSWER)
            .bearer_auth(token)
            .json(body)
            .send()
            .map_err(|e| match e.is_connect() {
                true => "sandbox_unreachable",
                false => "sandbox_unavailable",
            })?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            // An older image, which doesn't know how to do this.
            return Err("sandbox_too_old");
        }
        if !response.status().is_success() {
            return Err("sandbox_failed");
        }
        let mut answer = vec![];
        let read = response.take(MOST_ANSWER + 1).read_to_end(&mut answer);
        if read.is_err() || answer.len() as u64 > MOST_ANSWER {
            return Err("sandbox_failed");
        }
        serde_json::from_slice(&answer).map_err(|_| "sandbox_report_invalid")
    }
    fn ask_azure<T: DeserializeOwned>(
        &self,
        azure: &Azure,
        (system, image): (&str, &str),
        work: &str,
        request: &serde_json::Value,
        waiting: bool,
    ) -> Result<T> {
        let (patience, most) = match system {
            "Windows" => (WINDOWS_PATIENCE, WINDOWS_START),
            _ => (PATIENCE, START),
        };
        let token = Zeroizing::new(crate::auth::random_secret());
        let url = format!(
            "{ARM}/subscriptions/{}/resourceGroups/{}/providers/Microsoft.ContainerInstance/containerGroups/brigalow-scan-{}?{API}",
            azure.subscription, azure.resource_group, Uuid::new_v4()
        );
        let bearer = || azure.identity.token().map_err(|_| "sandbox_identity");
        let body = json!({
            "location": azure.location,
            "tags": {"app":"brigalow","role":"script-sandbox","started":crate::auth::now().to_string()},
            "properties": {
                "osType": system,
                "restartPolicy": "Never",
                "subnetIds": [{"id": azure.subnet_id}],
                "ipAddress": {"type":"Private","ports":[{"protocol":"TCP","port":PORT}]},
                "imageRegistryCredentials": [{
                    "server": azure.registry_server,
                    "username": azure.registry_username,
                    "password": azure.registry_password.as_str()
                }],
                "containers": [{"name":"sandbox","properties":{
                    "image": image,
                    "ports": [{"protocol":"TCP","port":PORT}],
                    "resources": {"requests":{"cpu":2.0,"memoryInGB":4.0}},
                    "environmentVariables": [{"name":"SANDBOX_TOKEN","secureValue":token.as_str()}]
                }}]
            }
        });
        let _cleanup = Cleanup {
            scanner: self,
            azure,
            url: url.clone(),
        };
        let start = || {
            let Ok(bearer) = bearer() else {
                return Answer::Failed("sandbox_identity");
            };
            let put = self.client.put(&url).timeout(Duration::from_secs(120));
            let Ok(response) = put.bearer_auth(bearer.as_str()).json(&body).send() else {
                return Answer::Failed("sandbox_start");
            };
            let status = response.status();
            let after = response.headers().get("retry-after");
            let after = after.and_then(|v| v.to_str().ok()?.parse().ok());
            if status.is_success() {
                return Answer::Done(());
            }
            let answer = response.bytes().unwrap_or_default();
            if busy(
                status.as_u16(),
                &serde_json::from_slice(&answer).unwrap_or_default(),
            ) {
                if !waiting {
                    return Answer::Failed("sandbox_busy");
                }
                tracing::info!("Azure can't start another sandbox yet, so a file is waiting");
                return Answer::Busy(after.map(Duration::from_secs));
            }
            // Something needs fixing, so asking again won't help.
            tracing::warn!(status = status.as_u16(), "Azure refused to start a sandbox");
            Answer::Failed("sandbox_refused")
        };
        patiently(patience, start, std::thread::sleep)?;
        let deadline = Instant::now() + most;
        let address = loop {
            if Instant::now() > deadline {
                return Err("sandbox_start_timeout");
            }
            std::thread::sleep(Duration::from_secs(4));
            // A single failed poll is not a verdict; the deadline bounds retries.
            let Ok(group) = self
                .client
                .get(&url)
                .timeout(Duration::from_secs(20))
                .bearer_auth(bearer()?.as_str())
                .send()
                .map_err(|_| ())
                .and_then(|r| json_body(r).map_err(|_| ()))
            else {
                continue;
            };
            match group["properties"]["provisioningState"].as_str() {
                Some("Succeeded") => {
                    let address: std::net::Ipv4Addr = group["properties"]["ipAddress"]["ip"]
                        .as_str()
                        .and_then(|ip| ip.parse().ok())
                        .filter(std::net::Ipv4Addr::is_private)
                        .ok_or("sandbox_address")?;
                    break address;
                }
                Some("Failed" | "Canceled") => return Err("sandbox_start"),
                _ => {}
            }
        };
        let endpoint = reqwest::Url::parse(&format!("http://{address}:{PORT}/"))
            .map_err(|_| "sandbox_address")?;
        loop {
            let ready = self
                .client
                .get(endpoint.join("healthz").map_err(|_| "sandbox_address")?)
                .timeout(Duration::from_secs(5))
                .send()
                .is_ok_and(|r| r.status().is_success());
            if ready {
                break;
            }
            if Instant::now() > deadline {
                return Err("sandbox_start_timeout");
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        self.submit(&endpoint, &token, work, request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_own_old_sandboxes_are_deleted() {
        let group = |name: &str, role: &str, started: &str| json!({"name":name,"tags":{"role":role,"started":started}});
        let now = 1_800_000_000;
        let ours = "brigalow-scan-1";
        assert!(left_behind(
            &group(ours, "script-sandbox", "1799990000"),
            now
        ));
        for other in [
            group(ours, "script-sandbox", "1799999000"),
            group(ours, "something-else", "1799990000"),
            group("payroll", "script-sandbox", "1799990000"),
            group(ours, "script-sandbox", "yesterday"),
            json!({"name":ours,"tags":{"role":"script-sandbox"}}),
            json!({"name":ours}),
        ] {
            assert!(!left_behind(&other, now), "{other}");
        }
    }
    #[test]
    fn a_container_that_lets_a_file_down_is_replaced() {
        let run = |outcomes: &[Result<&'static str>]| {
            let mut left = outcomes.iter();
            let mut used = 0;
            let ended = try_again(|| {
                used += 1;
                *left.next().expect("too many containers")
            });
            (ended, used)
        };
        let (slow, broke) = (Err("sandbox_start_timeout"), Err("sandbox_failed"));
        assert_eq!(run(&[Ok("report")]), (Ok("report"), 1));
        assert_eq!(run(&[slow, slow, Ok("report")]), (Ok("report"), 3));
        assert_eq!(run(&[broke, Ok("report")]), (Ok("report"), 2));
        // It never becomes a clean result, and a file can't keep breaking one sandbox after another.
        assert_eq!(run(&[slow, slow, slow]), (slow, 3));
        assert_eq!(run(&[broke, broke]), (broke, 2));
        // An answer that can't be trusted, or a setting that needs fixing, is final.
        for why in [
            "sandbox_report_invalid",
            "sandbox_refused",
            "sandbox_identity",
        ] {
            assert_eq!(run(&[Err(why)]), (Err(why), 1));
        }
    }
    #[test]
    fn a_file_waits_when_azure_is_busy_and_only_then() {
        let quota = json!({"error":{"code":"ContainerGroupQuotaReached"}});
        assert!(busy(429, &json!(null)) && busy(409, &quota));
        assert!(busy(409, &json!({"error":{"code":"ServiceUnavailable"}})));
        for (status, code) in [
            (400, "InvalidParameter"),
            (403, "AuthorizationFailed"),
            (409, "RequestDisallowedByPolicy"),
            (500, "InternalServerError"),
        ] {
            assert!(!busy(status, &json!({"error":{"code":code}})), "{code}");
        }

        let mut left = 3;
        let mut waits = vec![];
        let ask = || {
            left -= 1;
            match left {
                2 => Answer::Busy(None),
                1 => Answer::Busy(Some(Duration::from_secs(60))),
                _ => Answer::Done("started"),
            }
        };
        assert_eq!(
            patiently(PATIENCE, ask, |w| waits.push(w.as_secs())),
            Ok("started")
        );
        assert_eq!(waits, [20, 60]);

        // It gives up in the end, and straight away for anything else.
        let mut waited = Duration::ZERO;
        let never = patiently(PATIENCE, || Answer::<()>::Busy(None), |w| waited += w);
        assert_eq!(never, Err("sandbox_start"));
        assert!(waited >= PATIENCE && waited < PATIENCE * 2);
        let refused = patiently(
            PATIENCE,
            || Answer::<()>::Failed("no"),
            |_| panic!("waited"),
        );
        assert_eq!(refused, Err("no"));
        // Azure can't make a file wait for days, or be asked again at once.
        let mut asked = 0;
        let mut waits = vec![];
        let odd = || {
            asked += 1;
            match asked {
                1 => Answer::Busy(Some(Duration::from_secs(900_000))),
                2 => Answer::Busy(Some(Duration::ZERO)),
                _ => Answer::Done(()),
            }
        };
        assert_eq!(
            patiently(PATIENCE, odd, |w| waits.push(w.as_secs())),
            Ok(())
        );
        assert_eq!(waits, [300, 5]);
    }
}
