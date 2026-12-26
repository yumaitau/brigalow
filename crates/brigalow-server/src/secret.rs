//! A password or key that something outside Brigalow gave it, such as a threat list or a webhook's receiver.
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;
use zeroize::Zeroizing;

pub enum Secret {
    File(Zeroizing<String>),
    Vault(VaultSecret),
}
/// Read from Key Vault each time it's needed, so changing it there is enough. Brigalow keeps no copy.
pub struct VaultSecret {
    url: url::Url,
    client: reqwest::Client,
    identity: Arc<brigalow_crypto::azure::ManagedIdentity>,
}
/// Where Azure and its national clouds keep secrets. The end of the name is the token's audience.
const VAULTS: [&str; 3] = [
    "vault.azure.net",
    "vault.usgovcloudapi.net",
    "vault.azure.cn",
];

/// A vault secret's address, and the audience its token needs. Nothing else may receive that token.
fn vault_address(text: &str) -> Option<(url::Url, String)> {
    let url = url::Url::parse(text).ok()?;
    let (vault, cloud) = url.host_str()?.split_once('.')?;
    let name = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let mut path = url.path().trim_matches('/').split('/');
    let secret = path.next() == Some("secrets") && path.next().is_some_and(name);
    // A version is allowed, but then a new password needs a new address.
    let version = path.next().is_none_or(name) && path.next().is_none();
    let plain = url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    (plain && secret && version && name(vault) && VAULTS.contains(&cloud))
        .then(|| (url.clone(), format!("https://{cloud}")))
}
/// Accepts only something that can safely go in a header.
fn usable(secret: String) -> Option<Zeroizing<String>> {
    let secret = Zeroizing::new(secret);
    (!secret.is_empty() && secret.len() <= 25_600 && !secret.chars().any(char::is_control))
        .then_some(secret)
}
impl VaultSecret {
    pub fn new(
        url: url::Url,
        identity: brigalow_crypto::azure::ManagedIdentity,
        tls_ca_file: Option<&PathBuf>,
    ) -> Result<Self, &'static str> {
        Ok(Self {
            url,
            client: client(tls_ca_file)?,
            identity: Arc::new(identity),
        })
    }
    async fn read(&self) -> Result<Zeroizing<String>, &'static str> {
        #[derive(Deserialize)]
        struct Answer {
            value: String,
        }
        let identity = self.identity.clone();
        let token = tokio::task::spawn_blocking(move || identity.token())
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or("Azure didn\u{2019}t give Brigalow a sign-in token.")?;
        let mut url = self.url.clone();
        url.set_query(Some("api-version=7.4"));
        let response = self
            .client
            .get(url)
            .bearer_auth(token.as_str())
            .send()
            .await
            .map_err(|_| "Brigalow couldn\u{2019}t reach Key Vault for the password.")?;
        match response.status().as_u16() {
            200 => {}
            401 | 403 => return Err("Key Vault doesn\u{2019}t let Brigalow read the password."),
            404 => return Err("The password isn\u{2019}t in Key Vault."),
            _ => return Err("Key Vault answered with an error."),
        }
        let odd = "The password in Key Vault can\u{2019}t be used.";
        let mut response = response;
        let mut body = vec![];
        while let Some(chunk) = response.chunk().await.map_err(|_| odd)? {
            if body.len().saturating_add(chunk.len()) > 64 * 1024 {
                return Err(odd);
            }
            body.extend_from_slice(&chunk);
        }
        let answer: Answer = serde_json::from_slice(&body).map_err(|_| odd)?;
        usable(answer.value).ok_or(odd)
    }
}
impl Secret {
    /// Where the settings say it is: one secret in Key Vault, read as a managed identity, or a file only Brigalow can
    /// read. `None` if they don't say.
    pub(crate) fn new(
        url: Option<&str>,
        file: Option<&Path>,
        client_id: Option<Uuid>,
    ) -> Result<Option<Self>, &'static str> {
        match (url, file) {
            (Some(_), Some(_)) => Err("choose one place for each secret"),
            (Some(url), None) => {
                let (url, audience) = vault_address(url)
                    .ok_or("a secret URL must be one secret in Azure Key Vault")?;
                let id = client_id
                    .filter(|id| !id.is_nil())
                    .ok_or("reading Key Vault needs a client_id")?;
                let identity = crate::config::managed_identity(id, &audience)
                    .map_err(|_| "reading Key Vault needs a managed identity")?;
                Ok(Some(Self::Vault(VaultSecret::new(url, identity, None)?)))
            }
            (None, Some(path)) => {
                let text =
                    crate::config::secret_file(path).map_err(|_| "cannot read a secret file")?;
                Ok(Some(Self::File(usable(text).ok_or("invalid secret")?)))
            }
            (None, None) => Ok(None),
        }
    }
    pub(crate) async fn read(&self) -> Result<Zeroizing<String>, &'static str> {
        match self {
            Self::File(secret) => Ok(secret.clone()),
            Self::Vault(vault) => vault.read().await,
        }
    }
}
fn client(tls_ca_file: Option<&PathBuf>) -> Result<reqwest::Client, &'static str> {
    let mut client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20));
    if let Some(path) = tls_ca_file {
        client = crate::config::add_ca_bundle(client, path).map_err(|_| "invalid Key Vault CA")?;
    }
    client.build().map_err(|_| "cannot build Key Vault client")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_key_vault_secret_can_receive_the_vault_token() {
        let (url, audience) =
            vault_address("https://brigalow-kv.vault.azure.net/secrets/threat-feed-example")
                .unwrap();
        assert_eq!(url.path(), "/secrets/threat-feed-example");
        assert_eq!(audience, "https://vault.azure.net");
        assert!(vault_address("https://kv.vault.azure.net/secrets/a/0123abcd").is_some());
        for bad in [
            "http://kv.vault.azure.net/secrets/a",
            "https://kv.vault.azure.net.evil.example/secrets/a",
            "https://evil.example/secrets/a",
            "https://vault.azure.net/secrets/a",
            "https://a.kv.vault.azure.net/secrets/a",
            "https://kv.vault.azure.net:8443/secrets/a",
            "https://user@kv.vault.azure.net/secrets/a",
            "https://kv.vault.azure.net/keys/script-signing",
            "https://kv.vault.azure.net/secrets/",
            "https://kv.vault.azure.net/secrets/a/b/c",
            "https://kv.vault.azure.net/secrets/a?api-version=1",
        ] {
            assert!(vault_address(bad).is_none(), "{bad}");
        }
        // A vault secret needs to know which identity reads it.
        let url = Some("https://kv.vault.azure.net/secrets/a");
        assert!(Secret::new(url, None, None).is_err());
        assert!(Secret::new(url, Some(Path::new("/secret")), Some(Uuid::from_u128(1))).is_err());
        assert!(matches!(Secret::new(None, None, None), Ok(None)));
        assert!(usable("fine".into()).is_some());
        assert!(usable("two\nlines".into()).is_none() && usable(String::new()).is_none());
    }
}
