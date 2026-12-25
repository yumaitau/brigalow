//! Client for the detonation sandbox. Azure scans get one new container group each, with no
//! managed identity and no route out; it is deleted whether or not the scan succeeds.
use brigalow_core::intake::Report;
use brigalow_crypto::azure::{json_body, ManagedIdentity};
use serde_json::json;
use std::time::{Duration, Instant};
use uuid::Uuid;
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, &'static str>;
const ARM: &str = "https://management.azure.com";
const API: &str = "api-version=2023-05-01";
const PORT: u16 = 8088;

pub struct Azure {
    pub identity: ManagedIdentity,
    pub subscription: Uuid,
    pub resource_group: String,
    pub location: String,
    pub subnet_id: String,
    pub image: String,
    pub registry_server: String,
    pub registry_username: String,
    pub registry_password: Zeroizing<String>,
}
pub enum Target {
    /// A sandbox the operator already isolates, for example a container on an internal network.
    Http {
        url: reqwest::Url,
        token: Zeroizing<String>,
    },
    Azure(Box<Azure>),
}
pub struct Scanner {
    target: Target,
    client: reqwest::blocking::Client,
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
    /// Blocking. Any transport, timeout or format problem is an error, never a clean result.
    pub fn scan(&self, nonce: Uuid, name: &str, content: &[u8]) -> Result<Report> {
        match &self.target {
            Target::Http { url, token } => self.submit(url, token, nonce, name, content),
            Target::Azure(azure) => self.scan_azure(azure, nonce, name, content),
        }
    }
    fn submit(
        &self,
        url: &reqwest::Url,
        token: &str,
        nonce: Uuid,
        name: &str,
        content: &[u8],
    ) -> Result<Report> {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let response = self
            .client
            .post(url.join("scan").map_err(|_| "sandbox_unavailable")?)
            .bearer_auth(token)
            .json(
                &json!({"version":1,"nonce":nonce,"name":name,"content":STANDARD.encode(content)}),
            )
            .send()
            .map_err(|_| "sandbox_unavailable")?;
        serde_json::from_value(json_body(response).map_err(|_| "sandbox_failed")?)
            .map_err(|_| "sandbox_report_invalid")
    }
    fn scan_azure(&self, azure: &Azure, nonce: Uuid, name: &str, content: &[u8]) -> Result<Report> {
        let token = Zeroizing::new(crate::auth::random_secret());
        let url = format!(
            "{ARM}/subscriptions/{}/resourceGroups/{}/providers/Microsoft.ContainerInstance/containerGroups/brigalow-scan-{}?{API}",
            azure.subscription, azure.resource_group, Uuid::new_v4()
        );
        let bearer = || azure.identity.token().map_err(|_| "sandbox_identity");
        let body = json!({
            "location": azure.location,
            "tags": {"app":"brigalow","role":"script-sandbox"},
            "properties": {
                "osType": "Linux",
                "restartPolicy": "Never",
                "subnetIds": [{"id": azure.subnet_id}],
                "ipAddress": {"type":"Private","ports":[{"protocol":"TCP","port":PORT}]},
                "imageRegistryCredentials": [{
                    "server": azure.registry_server,
                    "username": azure.registry_username,
                    "password": azure.registry_password.as_str()
                }],
                "containers": [{"name":"sandbox","properties":{
                    "image": azure.image,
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
        json_body(
            self.client
                .put(&url)
                .timeout(Duration::from_secs(120))
                .bearer_auth(bearer()?.as_str())
                .json(&body)
                .send()
                .map_err(|_| "sandbox_start")?,
        )
        .map_err(|_| "sandbox_start")?;
        let deadline = Instant::now() + Duration::from_secs(600);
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
        self.submit(&endpoint, &token, nonce, name, content)
    }
}
