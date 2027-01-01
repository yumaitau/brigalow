//! Only non-secret fields and secret file paths may appear in TOML.
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::{
    fmt,
    io::Read,
    net::SocketAddr,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Lab,
    #[default]
    Production,
}

pub struct Secret(Zeroizing<String>);
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Backend {
    #[default]
    Disabled,
    Software,
    Pkcs11,
    CscMock,
    AzureKeyVault,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorConfig {
    pub name: String,
    pub tier: brigalow_core::TrustTier,
    pub file: PathBuf,
}

/// Secret and config stores often carry text only, so PEM is accepted as well as DER.
pub fn certificate_der(bytes: Vec<u8>) -> Result<Vec<u8>, ConfigError> {
    use der::{DecodePem, Encode};
    let der = if bytes.starts_with(b"-----BEGIN") {
        x509_cert::Certificate::from_pem(&bytes)
            .and_then(|c| c.to_der())
            .map_err(|_| ConfigError("invalid PEM certificate"))?
    } else {
        bytes
    };
    if der.len() > 65536 {
        return Err(ConfigError("certificate too large"));
    }
    Ok(der)
}

pub fn pem_file(path: &Path) -> Result<Vec<u8>, ConfigError> {
    let file =
        std::fs::File::open(path).map_err(|_| ConfigError("cannot read certificate file"))?;
    let mut bytes = Vec::new();
    // A computer's whole list of trusted certificates is about 300 KB.
    file.take(4_194_305)
        .read_to_end(&mut bytes)
        .map_err(|_| ConfigError("cannot read certificate file"))?;
    if bytes.len() > 4_194_304 {
        return Err(ConfigError("certificate too large"));
    }
    Ok(bytes)
}

pub fn add_ca_bundle(
    mut builder: reqwest::ClientBuilder,
    path: &Path,
) -> Result<reqwest::ClientBuilder, ConfigError> {
    let bytes = pem_file(path)?;
    let certs = reqwest::Certificate::from_pem_bundle(&bytes)
        .map_err(|_| ConfigError("invalid PEM certificate"))?;
    if certs.is_empty() {
        return Err(ConfigError("invalid PEM certificate"));
    }
    for cert in certs {
        builder = builder.add_root_certificate(cert);
    }
    Ok(builder)
}

/// `[tsa]` names one timestamp service, as it always has. `[[tsa]]` names several, in the order they're asked.
#[derive(Deserialize)]
#[serde(untagged)]
enum TsaSetting {
    One(TsaConfig),
    Several(Vec<TsaConfig>),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TsaConfig {
    pub url: String,
    pub tls_ca_file: Option<PathBuf>,
    pub signer_file: PathBuf,
    pub anchors: Vec<PathBuf>,
}
impl TsaConfig {
    pub fn client(&self) -> Result<brigalow_crypto::timestamp::Client, ConfigError> {
        let signer = certificate_der(pem_file(&self.signer_file)?)?;
        let anchors = self
            .anchors
            .iter()
            .map(|path| certificate_der(pem_file(path)?))
            .collect::<Result<Vec<_>, _>>()?;
        let ca = self.tls_ca_file.as_deref().map(pem_file).transpose()?;
        brigalow_crypto::timestamp::Client::new(&self.url, ca.as_deref(), signer, anchors)
            .map_err(|_| ConfigError("invalid TSA configuration"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CscMockConfig {
    pub url: String,
    pub tls_ca_file: PathBuf,
    pub access_token_file: PathBuf,
    pub bindings: Vec<CscBindingConfig>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CscBindingConfig {
    pub id: uuid::Uuid,
    pub org: uuid::Uuid,
    pub project: uuid::Uuid,
    pub credential_id: String,
    pub certificate_file: PathBuf,
}
impl CscMockConfig {
    pub fn backend(&self) -> Result<brigalow_crypto::csc_mock::CscMock, ConfigError> {
        let read = |path: &Path| -> Result<Vec<u8>, ConfigError> {
            let file = std::fs::File::open(path)
                .map_err(|_| ConfigError("cannot read CSC certificate"))?;
            let mut bytes = Vec::new();
            file.take(65537)
                .read_to_end(&mut bytes)
                .map_err(|_| ConfigError("cannot read CSC certificate"))?;
            if bytes.len() > 65536 {
                return Err(ConfigError("CSC certificate too large"));
            }
            Ok(bytes)
        };
        let bindings = self
            .bindings
            .iter()
            .map(|b| {
                Ok(brigalow_crypto::csc_mock::Binding {
                    id: b.id,
                    org: b.org,
                    project: b.project,
                    credential_id: b.credential_id.clone(),
                    certificate: read(&b.certificate_file)?,
                })
            })
            .collect::<Result<Vec<_>, ConfigError>>()?;
        brigalow_crypto::csc_mock::CscMock::new(
            &self.url,
            &read(&self.tls_ca_file)?,
            secret_file(&self.access_token_file)?,
            bindings,
        )
        .map_err(|_| ConfigError("CSC mock startup failed; no fallback allowed"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyVaultConfig {
    pub url: String,
    /// Client ID of the user-assigned managed identity. There is no client-secret option.
    pub client_id: uuid::Uuid,
    pub bindings: Vec<KeyVaultBinding>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyVaultBinding {
    pub id: uuid::Uuid,
    pub org: uuid::Uuid,
    pub project: uuid::Uuid,
    pub purpose: brigalow_core::Purpose,
    pub key_name: String,
    pub key_version: String,
}
pub(crate) fn managed_identity(
    client_id: uuid::Uuid,
    resource: &str,
) -> Result<brigalow_crypto::azure::ManagedIdentity, ConfigError> {
    let var = |name| std::env::var(name).map_err(|_| ConfigError("managed identity unavailable"));
    brigalow_crypto::azure::ManagedIdentity::new(
        &var("IDENTITY_ENDPOINT")?,
        var("IDENTITY_HEADER")?,
        client_id,
        resource,
    )
    .map_err(|_| ConfigError("managed identity unavailable"))
}
impl KeyVaultConfig {
    fn backend(&self) -> Result<brigalow_crypto::azure::KeyVault, ConfigError> {
        let bindings = self
            .bindings
            .iter()
            .map(|b| brigalow_crypto::azure::Binding {
                id: b.id,
                org: b.org,
                project: b.project,
                purpose: b.purpose,
                key_name: b.key_name.clone(),
                key_version: b.key_version.clone(),
            })
            .collect();
        brigalow_crypto::azure::KeyVault::new(
            &self.url,
            managed_identity(self.client_id, "https://vault.azure.net")?,
            bindings,
        )
        .map_err(|_| ConfigError("Key Vault startup failed; no fallback allowed"))
    }
}

/// Optional certificate profiles next to the Key Vault keys, never instead of them.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSigningConfig {
    pub url: String,
    pub client_id: uuid::Uuid,
    pub bindings: Vec<ArtifactSigningBinding>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactSigningBinding {
    pub id: uuid::Uuid,
    pub org: uuid::Uuid,
    pub project: uuid::Uuid,
    pub purpose: brigalow_core::Purpose,
    pub account: String,
    pub profile: String,
}
impl ArtifactSigningConfig {
    fn backend(&self) -> Result<brigalow_crypto::artifact_signing::ArtifactSigning, ConfigError> {
        use brigalow_crypto::artifact_signing::{ArtifactSigning, Binding, RESOURCE};
        let bindings = self
            .bindings
            .iter()
            .map(|b| Binding {
                id: b.id,
                org: b.org,
                project: b.project,
                purpose: b.purpose,
                account: b.account.clone(),
                profile: b.profile.clone(),
            })
            .collect();
        ArtifactSigning::new(
            &self.url,
            managed_identity(self.client_id, RESOURCE)?,
            bindings,
        )
        .map_err(|_| ConfigError("invalid Artifact Signing configuration"))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntakeConfig {
    /// How many files are checked at once, from 1 to 20.
    pub checks_at_once: Option<u32>,
    /// How many GB one person or build can send in 24 hours, from 1 to 1,000. It's 5 if this is left out.
    pub gb_a_day: Option<u32>,
    pub scanner: ScannerConfig,
    pub bindings: Vec<crate::intake::Binding>,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScannerConfig {
    Http {
        url: String,
        /// Another sandbox, on Windows. It has the same token.
        #[serde(default)]
        windows_url: Option<String>,
        token_file: PathBuf,
    },
    AzureContainerInstances {
        client_id: uuid::Uuid,
        subscription: uuid::Uuid,
        resource_group: String,
        location: String,
        subnet_id: String,
        image: String,
        /// Tries scripts on Windows as well. It comes from the same registry, with the same login.
        #[serde(default)]
        windows_image: Option<String>,
        registry_server: String,
        registry_username: String,
    },
}

pub struct Config {
    pub key_vault: Option<KeyVaultConfig>,
    pub artifact_signing: Option<ArtifactSigningConfig>,
    pub intake: Option<IntakeConfig>,
    sandbox_registry_password: Option<Secret>,
    pub rate_limit: crate::rate_limit::RateLimit,
    pub mode: Mode,
    pub bind: SocketAddr,
    db_host: String,
    db_port: u16,
    db_name: String,
    db_user: String,
    db_ca_file: Option<PathBuf>,
    db_password: Secret,
    pub backend: Backend,
    pub backend_id: String,
    pub hsm_module: Option<PathBuf>,
    pub hsm_token: Option<String>,
    pub trust_anchors: Vec<AnchorConfig>,
    /// In the order they're asked.
    pub tsa: Vec<TsaConfig>,
    pub csc_mock: Option<CscMockConfig>,
    pub notifications: Vec<crate::notifications::Config>,
    pub gates: Vec<crate::gates::Config>,
    pub support: Option<crate::portal::Support>,
    pub logo_file: Option<PathBuf>,
    pub siem: Vec<crate::feeds::Config>,
    pub threat_feeds: Vec<crate::threats::Config>,
    pub email: Vec<crate::mail::Config>,
    pub session: crate::sessions::Config,
    pub client_address: Option<crate::sessions::ClientAddress>,
    pub changes: crate::second::Config,
    pub information: crate::marking::Config,
    pub revocation: crate::revocation::Config,
    hsm_pin: Option<Secret>,
}
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("mode", &self.mode)
            .field("bind", &self.bind)
            .field("database", &"[REDACTED]")
            .field("db_password", &self.db_password)
            .field("hsm_pin", &self.hsm_pin)
            .finish()
    }
}
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct ConfigError(&'static str);

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    rate_limit: Option<crate::rate_limit::RateLimit>,
    mode: Option<Mode>,
    bind: Option<SocketAddr>,
    db_host: Option<String>,
    db_port: Option<u16>,
    db_name: Option<String>,
    db_user: Option<String>,
    db_ca_file: Option<PathBuf>,
    db_password_file: Option<PathBuf>,
    hsm_pin_file: Option<PathBuf>,
    backend: Option<Backend>,
    backend_id: Option<String>,
    hsm_module: Option<PathBuf>,
    hsm_token: Option<String>,
    trust_anchors: Option<Vec<AnchorConfig>>,
    tsa: Option<TsaSetting>,
    csc_mock: Option<CscMockConfig>,
    key_vault: Option<KeyVaultConfig>,
    artifact_signing: Option<ArtifactSigningConfig>,
    intake: Option<IntakeConfig>,
    notifications: Option<Vec<crate::notifications::Config>>,
    gates: Option<Vec<crate::gates::Config>>,
    support: Option<crate::portal::Support>,
    logo_file: Option<PathBuf>,
    siem: Option<Vec<crate::feeds::Config>>,
    threat_feeds: Option<Vec<crate::threats::Config>>,
    email: Option<Vec<crate::mail::Config>>,
    session: Option<crate::sessions::Config>,
    client_address: Option<crate::sessions::ClientAddress>,
    changes: Option<crate::second::Config>,
    information: Option<crate::marking::Config>,
    revocation: Option<crate::revocation::Config>,
}

pub(crate) fn secret_file(path: &Path) -> Result<String, ConfigError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| ConfigError("cannot open secret file"))?;
        let metadata = file
            .metadata()
            .map_err(|_| ConfigError("cannot inspect secret file"))?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o7777 != 0o600 {
            return Err(ConfigError(
                "secret file must be a regular file with mode 0600",
            ));
        }
        let mut value = String::new();
        file.take(4097)
            .read_to_string(&mut value)
            .map_err(|_| ConfigError("cannot read secret file"))?;
        if value.len() > 4096 {
            return Err(ConfigError("secret file exceeds 4096 bytes"));
        }
        if value.ends_with('\n') {
            value.pop();
            if value.ends_with('\r') {
                value.pop();
            }
        }
        Ok(value)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(ConfigError(
            "secret files require Unix permission checks; use environment variables",
        ))
    }
}

impl Config {
    /// Server startup only: owner tools intentionally do not load a signing backend.
    pub fn require_server(&self, identity_present: bool) -> Result<(), ConfigError> {
        if self.mode == Mode::Production {
            if !matches!(self.backend, Backend::Pkcs11 | Backend::AzureKeyVault) {
                return Err(ConfigError(
                    "production server requires a PKCS#11 or Azure Key Vault HSM backend",
                ));
            }
            if !identity_present {
                return Err(ConfigError(
                    "production server requires identity configuration",
                ));
            }
        }
        Ok(())
    }
    pub fn load() -> Result<Self, ConfigError> {
        let lookup = |key: &str| match std::env::var(key) {
            Ok(value) => Ok(Some(value)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(_) => Err(ConfigError("configuration environment must be UTF-8")),
        };
        let text = lookup("BRIGALOW_CONFIG")?
            .map(|path| {
                let file = std::fs::File::open(path)
                    .map_err(|_| ConfigError("cannot read configuration file"))?;
                let mut text = String::new();
                file.take(1_048_577)
                    .read_to_string(&mut text)
                    .map_err(|_| ConfigError("cannot read configuration file"))?;
                if text.len() > 1_048_576 {
                    return Err(ConfigError("configuration file too large"));
                }
                Ok(text)
            })
            .transpose()?;
        Self::from_sources(text.as_deref().unwrap_or(""), lookup)
    }

    pub fn from_sources(
        text: &str,
        env: impl Fn(&str) -> Result<Option<String>, ConfigError>,
    ) -> Result<Self, ConfigError> {
        // Never include parser diagnostics: they contain input snippets, including rejected secrets. The line is safe.
        let file: FileConfig = toml::from_str(text).map_err(|error| {
            let before = error.span().and_then(|at| text.get(..at.start));
            let Some(before) = before else {
                return ConfigError("invalid configuration file (only non-secret settings and secret file paths allowed)");
            };
            let line = before.matches('\n').count() + 1;
            let why = format!("invalid configuration file at line {line}, or in the section that starts there: check the spelling, quotes and kind of value (only non-secret settings and secret file paths allowed)");
            // Made once, just before whatever read the file stops.
            ConfigError(Box::leak(why.into_boxed_str()))
        })?;
        let mode = match env("BRIGALOW_MODE")? {
            Some(value) => match value.as_str() {
                "lab" => Mode::Lab,
                "production" => Mode::Production,
                _ => return Err(ConfigError("mode must be lab or production")),
            },
            None => file.mode.unwrap_or_default(),
        };
        let bind = match env("BRIGALOW_BIND")? {
            Some(value) => value
                .parse()
                .map_err(|_| ConfigError("invalid bind address"))?,
            None => file
                .bind
                .unwrap_or_else(|| "127.0.0.1:8080".parse().unwrap()),
        };
        let read_secret = |value_name: &str,
                           path_name: &str,
                           configured: Option<PathBuf>|
         -> Result<Option<Secret>, ConfigError> {
            let value = env(value_name)?;
            let path = env(path_name)?.map(PathBuf::from).or(configured);
            if value.is_some() && path.is_some() {
                return Err(ConfigError("choose one secret source: environment or file"));
            }
            let value = match (value, path) {
                (Some(v), None) => Some(v),
                (None, Some(p)) => Some(secret_file(&p)?),
                _ => None,
            };
            value
                .map(|v| {
                    if v.is_empty() || v.len() > 4096 || v.contains('\0') {
                        return Err(ConfigError(
                            "secret must be non-empty and at most 4096 bytes without NUL",
                        ));
                    }
                    Ok(Secret(Zeroizing::new(v)))
                })
                .transpose()
        };
        let backend = match env("BRIGALOW_BACKEND")?.as_deref() {
            Some("software") => Backend::Software,
            Some("pkcs11") => Backend::Pkcs11,
            Some("csc_mock") => Backend::CscMock,
            Some("azure_key_vault") => Backend::AzureKeyVault,
            Some("disabled") => Backend::Disabled,
            None => file.backend.unwrap_or_default(),
            _ => return Err(ConfigError("invalid key backend")),
        };
        if backend == Backend::Software && mode != Mode::Lab {
            return Err(ConfigError("software backend requires lab mode"));
        }
        if (backend == Backend::CscMock || file.csc_mock.is_some()) && mode != Mode::Lab {
            return Err(ConfigError("CSC mock backend requires lab mode"));
        }
        if file.artifact_signing.is_some() && backend != Backend::AzureKeyVault {
            return Err(ConfigError(
                "Artifact Signing requires the Azure Key Vault backend",
            ));
        }
        let tsa = match file.tsa {
            None => vec![],
            Some(TsaSetting::One(one)) => vec![one],
            Some(TsaSetting::Several(all)) => {
                if all.is_empty() || all.len() > crate::timestamps::MOST {
                    return Err(ConfigError("tsa needs from one to four timestamp services"));
                }
                all
            }
        };
        let rate_limit = file.rate_limit.unwrap_or_default();
        if !rate_limit.valid() {
            return Err(ConfigError("invalid rate limit"));
        }
        let db_host = env("BRIGALOW_DB_HOST")?
            .or(file.db_host)
            .unwrap_or_else(|| "127.0.0.1".into());
        let db_port = match env("BRIGALOW_DB_PORT")? {
            Some(p) => p
                .parse()
                .map_err(|_| ConfigError("invalid database port"))?,
            None => file.db_port.unwrap_or(5432),
        };
        let db_name = env("BRIGALOW_DB_NAME")?
            .or(file.db_name)
            .unwrap_or_else(|| "brigalow".into());
        let db_user = env("BRIGALOW_DB_USER")?
            .or(file.db_user)
            .unwrap_or_else(|| "brigalow_runtime".into());
        if db_port == 0
            || db_host.trim().is_empty()
            || db_name.trim().is_empty()
            || db_user.trim().is_empty()
        {
            return Err(ConfigError("invalid database connection settings"));
        }
        Ok(Self {
            rate_limit,
            backend,
            backend_id: env("BRIGALOW_BACKEND_ID")?
                .or(file.backend_id)
                .unwrap_or_else(|| "default".into()),
            hsm_module: env("BRIGALOW_HSM_MODULE")?
                .map(PathBuf::from)
                .or(file.hsm_module),
            hsm_token: env("BRIGALOW_HSM_TOKEN")?.or(file.hsm_token),
            trust_anchors: file.trust_anchors.unwrap_or_default(),
            tsa,
            csc_mock: file.csc_mock,
            key_vault: file.key_vault,
            artifact_signing: file.artifact_signing,
            intake: file.intake,
            sandbox_registry_password: read_secret(
                "BRIGALOW_SANDBOX_REGISTRY_PASSWORD",
                "BRIGALOW_SANDBOX_REGISTRY_PASSWORD_FILE",
                None,
            )?,
            notifications: file.notifications.unwrap_or_default(),
            gates: file.gates.unwrap_or_default(),
            support: file.support,
            logo_file: file.logo_file,
            siem: file.siem.unwrap_or_default(),
            threat_feeds: file.threat_feeds.unwrap_or_default(),
            email: file.email.unwrap_or_default(),
            session: file.session.unwrap_or_default(),
            client_address: file.client_address,
            changes: file.changes.unwrap_or_default(),
            information: file.information.unwrap_or_default(),
            revocation: file.revocation.unwrap_or_default(),
            mode,
            bind,
            db_host,
            db_port,
            db_name,
            db_user,
            db_ca_file: env("BRIGALOW_DB_CA_FILE")?
                .map(PathBuf::from)
                .or(file.db_ca_file),
            db_password: read_secret(
                "BRIGALOW_DB_PASSWORD",
                "BRIGALOW_DB_PASSWORD_FILE",
                file.db_password_file,
            )?
            .ok_or(ConfigError(
                "database password required from environment or file",
            ))?,
            hsm_pin: read_secret(
                "BRIGALOW_HSM_PIN",
                "BRIGALOW_HSM_PIN_FILE",
                file.hsm_pin_file,
            )?,
        })
    }

    pub fn key_backend(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn brigalow_crypto::KeyBackend>>, ConfigError> {
        use brigalow_crypto::{pkcs11::Hsm, software::Software};
        let backend: std::sync::Arc<dyn brigalow_crypto::KeyBackend> = match self.backend {
            Backend::Disabled => return Ok(None),
            Backend::AzureKeyVault => {
                let vault = self
                    .key_vault
                    .as_ref()
                    .ok_or(ConfigError("Key Vault configuration required"))?
                    .backend()?;
                match &self.artifact_signing {
                    Some(signing) => std::sync::Arc::new(
                        brigalow_crypto::artifact_signing::Azure::new(vault, signing.backend()?)
                            .map_err(|_| ConfigError("duplicate Azure key binding"))?,
                    ),
                    None => std::sync::Arc::new(vault),
                }
            }
            Backend::CscMock => {
                if self.mode != Mode::Lab {
                    return Err(ConfigError("CSC mock backend requires lab mode"));
                }
                std::sync::Arc::new(
                    self.csc_mock
                        .as_ref()
                        .ok_or(ConfigError("CSC mock configuration required"))?
                        .backend()?,
                )
            }
            Backend::Software => std::sync::Arc::new(
                Software::new(self.mode == Mode::Lab)
                    .map_err(|_| ConfigError("software backend requires lab mode"))?,
            ),
            Backend::Pkcs11 => std::sync::Arc::new(
                Hsm::open(
                    self.hsm_module
                        .as_deref()
                        .ok_or(ConfigError("HSM module required"))?,
                    self.hsm_token
                        .as_deref()
                        .ok_or(ConfigError("HSM token label required"))?,
                    self.hsm_pin
                        .as_ref()
                        .ok_or(ConfigError("HSM PIN required"))?
                        .0
                        .to_string(),
                )
                .map_err(|_| ConfigError("HSM startup failed; no fallback allowed"))?,
            ),
        };
        Ok(Some(backend))
    }

    /// Uploads stay off unless the operator configures both a sandbox and policies.
    pub fn script_intake(&self) -> Result<Option<crate::intake::Service>, ConfigError> {
        use crate::scanner::{Azure, Scanner, Target};
        let Some(intake) = &self.intake else {
            return Ok(None);
        };
        let target = match &intake.scanner {
            ScannerConfig::Http {
                url,
                windows_url,
                token_file,
            } => {
                let address = |url: &String| {
                    reqwest::Url::parse(url)
                        .ok()
                        .filter(|u| {
                            matches!(u.scheme(), "http" | "https")
                                && u.host_str().is_some()
                                && u.path() == "/"
                                && u.query().is_none()
                                && u.fragment().is_none()
                                && u.username().is_empty()
                                && u.password().is_none()
                        })
                        .ok_or(ConfigError("invalid sandbox URL"))
                };
                Target::Http {
                    url: address(url)?,
                    windows: windows_url.as_ref().map(address).transpose()?,
                    token: Zeroizing::new(secret_file(token_file)?),
                }
            }
            ScannerConfig::AzureContainerInstances {
                client_id,
                subscription,
                resource_group,
                location,
                subnet_id,
                image,
                windows_image,
                registry_server,
                registry_username,
            } => {
                // A mutable tag would let the sandbox change without review.
                let pinned = [Some(image), windows_image.as_ref()]
                    .into_iter()
                    .flatten()
                    .all(|image| {
                        image.split_once("@sha256:").is_some_and(|(name, digest)| {
                            !name.is_empty()
                                && digest.len() == 64
                                && digest
                                    .bytes()
                                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                        })
                    });
                if !pinned
                    || client_id.is_nil()
                    || subscription.is_nil()
                    || resource_group.is_empty()
                    || resource_group.len() > 90
                    || !resource_group
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    || location.trim().is_empty()
                    || subnet_id.trim().is_empty()
                    || registry_server.trim().is_empty()
                    || registry_username.trim().is_empty()
                {
                    return Err(ConfigError(
                        "sandbox requires a digest-pinned image and a valid resource group",
                    ));
                }
                Target::Azure(Box::new(Azure {
                    identity: managed_identity(*client_id, "https://management.azure.com/")?,
                    subscription: *subscription,
                    resource_group: resource_group.clone(),
                    location: location.clone(),
                    subnet_id: subnet_id.clone(),
                    image: image.clone(),
                    windows_image: windows_image.clone(),
                    registry_server: registry_server.clone(),
                    registry_username: registry_username.clone(),
                    registry_password: self
                        .sandbox_registry_password
                        .as_ref()
                        .ok_or(ConfigError("sandbox registry password required"))?
                        .0
                        .clone(),
                }))
            }
        };
        crate::intake::Service::new(
            intake.bindings.clone(),
            Scanner::new(target).map_err(ConfigError)?,
            intake
                .checks_at_once
                .unwrap_or(crate::intake::CHECKS_AT_ONCE),
            intake.gb_a_day.unwrap_or(brigalow_core::intake::GB_A_DAY),
        )
        .map(Some)
        .map_err(ConfigError)
    }

    /// The timestamp services, or which of them has something wrong with its settings.
    pub fn timestamps(&self) -> Result<Option<crate::timestamps::Services>, (usize, ConfigError)> {
        let mut clients = vec![];
        let mut addresses = std::collections::BTreeSet::new();
        for (n, one) in self.tsa.iter().enumerate() {
            clients.push(one.client().map_err(|e| (n + 1, e))?);
            // Parsed first, because the same address can be written in more than one way.
            if !addresses.insert(reqwest::Url::parse(&one.url).ok()) {
                let why = "another timestamp service has the same address, so they would be away together";
                return Err((n + 1, ConfigError(why)));
            }
        }
        Ok((!clients.is_empty()).then(|| crate::timestamps::Services::new(clients)))
    }

    /// Says so if the database's CA file can't be read, which otherwise looks like a network fault.
    pub fn check_database_ca(&self) -> Result<(), ConfigError> {
        match &self.db_ca_file {
            Some(path) => std::fs::read(path)
                .map(|_| ())
                .map_err(|_| ConfigError("cannot read the database CA file")),
            None => Ok(()),
        }
    }
    pub fn database_options(&self) -> PgConnectOptions {
        let options = PgConnectOptions::new()
            .host(&self.db_host)
            .port(self.db_port)
            .database(&self.db_name)
            .username(&self.db_user)
            .password(&self.db_password.0)
            .ssl_mode(PgSslMode::VerifyFull);
        match &self.db_ca_file {
            Some(path) => options.ssl_root_cert(path),
            None => options,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    #[test]
    fn a_database_ca_file_has_to_be_readable() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ca.crt");
        let secret = uuid::Uuid::new_v4().to_string();
        std::fs::write(&file, "a certificate").unwrap();
        // Docker makes a folder where a file it was told to mount is missing.
        for (path, readable) in [
            (&file, true),
            (&dir.path().join("none"), false),
            (&dir.path().into(), false),
        ] {
            let config = load(
                "",
                &[
                    ("BRIGALOW_DB_PASSWORD", &secret),
                    ("BRIGALOW_DB_CA_FILE", path.to_str().unwrap()),
                ],
            )
            .unwrap();
            assert_eq!(config.check_database_ca().is_ok(), readable, "{path:?}");
        }
    }
    fn load(text: &str, values: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let values: BTreeMap<_, _> = values.iter().copied().collect();
        Config::from_sources(text, |key| Ok(values.get(key).map(|s| (*s).to_string())))
    }
    #[test]
    fn defaults_production_and_environment_overrides_file() {
        let secret = uuid::Uuid::new_v4().to_string();
        assert_eq!(
            load("", &[("BRIGALOW_DB_PASSWORD", &secret)]).unwrap().mode,
            Mode::Production
        );
        let config = load(
            "mode='production'\nbind='127.0.0.1:1111'",
            &[
                ("BRIGALOW_DB_PASSWORD", &secret),
                ("BRIGALOW_MODE", "lab"),
                ("BRIGALOW_BIND", "127.0.0.1:2222"),
            ],
        )
        .unwrap();
        assert_eq!(config.mode, Mode::Lab);
        assert_eq!(config.bind.port(), 2222);
        assert!(!format!("{config:?}").contains(&secret));
        assert!(load("mode='unknown'", &[]).is_err());
        assert!(load("", &[("BRIGALOW_MODE", "unknown")]).is_err());
        assert!(load("", &[]).is_err());
        assert!(load("", &[("BRIGALOW_DB_PASSWORD", "")]).is_err());
        // Says where a mistake is, but never what's there.
        for (text, line) in [
            (format!("mode='lab'\n\ndb_password='{secret}'\n"), 3),
            (format!("mode='lab'\ndb_port='{secret}'\n"), 2),
            (format!("db_host='{secret}\n"), 1),
        ] {
            let error = load(&text, &[]).unwrap_err().to_string();
            assert!(error.contains(&format!("at line {line},")), "{error}");
            assert!(!error.contains(&secret));
        }
        let error = load(&format!("db_password='{secret}'"), &[]).unwrap_err();
        assert!(!format!("{error:?} {error}").contains(&secret));
    }
    #[test]
    fn at_key_01_startup_guard_and_no_fallback() {
        let secret = uuid::Uuid::new_v4().to_string();
        let error = load("backend='software'", &[("BRIGALOW_DB_PASSWORD", &secret)]).unwrap_err();
        assert!(error
            .to_string()
            .contains("software backend requires lab mode"));
        let config = load(
            "mode='lab'\nbackend='software'",
            &[("BRIGALOW_DB_PASSWORD", &secret)],
        )
        .unwrap();
        assert!(config.key_backend().unwrap().unwrap().is_lab());
        let config = load(
            "mode='lab'\nbackend='pkcs11'\nhsm_module='/nonexistent/module'\nhsm_token='absent'",
            &[
                ("BRIGALOW_DB_PASSWORD", &secret),
                ("BRIGALOW_HSM_PIN", &secret),
            ],
        )
        .unwrap();
        assert!(config.key_backend().is_err());
        assert!(
            load("backend='csc_mock'", &[("BRIGALOW_DB_PASSWORD", &secret)])
                .unwrap_err()
                .to_string()
                .contains("requires lab mode")
        );
        let config = load(
            "mode='lab'\nbackend='csc_mock'",
            &[("BRIGALOW_DB_PASSWORD", &secret)],
        )
        .unwrap();
        assert!(config.key_backend().is_err());
    }
    #[test]
    #[cfg(unix)]
    fn files_require_0600_and_reject_links_and_ambiguous_sources() {
        use std::{
            io::Write,
            os::unix::fs::{symlink, PermissionsExt},
        };
        let mut file = tempfile::NamedTempFile::new().unwrap();
        let secret = uuid::Uuid::new_v4().to_string();
        writeln!(file, "{secret}").unwrap();
        let path = file.path().to_str().unwrap();
        assert!(load("", &[("BRIGALOW_DB_PASSWORD_FILE", path)]).is_ok());
        assert!(load(
            "",
            &[
                ("BRIGALOW_DB_PASSWORD_FILE", path),
                ("BRIGALOW_DB_PASSWORD", &secret)
            ]
        )
        .is_err());
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        symlink(file.path(), &link).unwrap();
        assert!(load("", &[("BRIGALOW_DB_PASSWORD_FILE", link.to_str().unwrap())]).is_err());
        let oversized = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(oversized.path(), "x".repeat(4097)).unwrap();
        assert!(load(
            "",
            &[(
                "BRIGALOW_DB_PASSWORD_FILE",
                oversized.path().to_str().unwrap()
            )]
        )
        .is_err());
        let text = format!("db_password_file='{}'", file.path().display());
        assert!(load(&text, &[]).is_ok());
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert!(load("", &[("BRIGALOW_DB_PASSWORD_FILE", path)]).is_err());
    }
    #[test]
    fn at_sign_06_one_timestamp_service_or_several() {
        let secret = uuid::Uuid::new_v4().to_string();
        let load = |text: &str| load(text, &[("BRIGALOW_DB_PASSWORD", &secret)]);
        let place = tempfile::tempdir().unwrap();
        let file = |name: &str| place.path().join(name).display().to_string();
        let (key, made) = (file("key"), file("root.pem"));
        let openssl = "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=Example -keyout";
        let done = std::process::Command::new("openssl")
            .args(openssl.split(' '))
            .args([&key, "-out", &made])
            .output()
            .unwrap();
        assert!(done.status.success());
        let named = |brackets: &str, host: &str, root: &str| {
            format!(
                "{brackets}\nurl='https://{host}/ts'\nsigner_file='{made}'\nanchors=['{root}']\n"
            )
        };
        let several = |hosts: &[&str]| -> String {
            hosts.iter().map(|h| named("[[tsa]]", h, &made)).collect()
        };
        let names = |text: &str| load(text).unwrap().timestamps().unwrap().map(|t| t.names());
        assert_eq!(names(""), None);
        // As every version has read it.
        assert_eq!(
            names(&named("[tsa]", "one.example", &made)).unwrap(),
            "one.example"
        );
        assert_eq!(names(&several(&["one.example"])).unwrap(), "one.example");
        let four = ["d.example", "c.example", "b.example", "a.example"];
        assert_eq!(names(&several(&four)).unwrap(), serde_json::json!(four));
        let mut five = four.to_vec();
        five.push("e.example");
        for text in [several(&five), "tsa=[]".into()] {
            let error = load(&text).unwrap_err().to_string();
            assert!(error.contains("from one to four"), "{error}");
        }
        // The same address twice would only look like a second service.
        let why = |text: &str| load(text).unwrap().timestamps().map(|_| ()).unwrap_err();
        let (service, error) = why(&several(&["one.example", "ONE.example:443"]));
        assert!(service == 2 && error.to_string().contains("same address"));
        // Each has certificates of its own, and is checked as strictly as the only one was.
        let missing = file("missing.pem");
        let text = several(&["one.example"]) + &named("[[tsa]]", "two.example", &missing);
        assert_eq!(why(&text).0, 2);
        let plain = several(&["one.example"]).replace("https", "http");
        assert_eq!(why(&plain).0, 1);
        let text = format!("mode='lab'\n{}fallback=true\n", several(&["one.example"]));
        let error = load(&text).unwrap_err().to_string();
        assert!(error.contains("at line 2,"), "{error}");
    }
    #[test]
    fn rejects_invalid_db_and_sandbox_settings() {
        let secret = uuid::Uuid::new_v4().to_string();
        assert!(load("db_port = 0", &[("BRIGALOW_DB_PASSWORD", &secret)]).is_err());
        assert!(load("db_host = '  '", &[("BRIGALOW_DB_PASSWORD", &secret)]).is_err());
        assert!(load("db_name = ''", &[("BRIGALOW_DB_PASSWORD", &secret)]).is_err());
        assert!(load("db_user = ''", &[("BRIGALOW_DB_PASSWORD", &secret)]).is_err());

        let http_bad = load(
            r#"
[intake]
bindings = []
[intake.scanner]
kind = "http"
url = "http://127.0.0.1:8088/?extra=1"
token_file = "/nonexistent"
"#,
            &[("BRIGALOW_DB_PASSWORD", &secret)],
        )
        .unwrap();
        assert!(http_bad.script_intake().is_err());

        let aci_bad_digest = load(
            r#"
[intake]
bindings = []
[intake.scanner]
kind = "azure_container_instances"
client_id = "00000000-0000-0000-0000-000000000001"
subscription = "00000000-0000-0000-0000-000000000002"
resource_group = "rg-brigalow"
location = "australiaeast"
subnet_id = "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/s"
image = "reg.azurecr.io/sandbox@sha256:not-64-hex"
registry_server = "reg.azurecr.io"
registry_username = "user"
"#,
            &[("BRIGALOW_DB_PASSWORD", &secret)],
        )
        .unwrap();
        assert!(aci_bad_digest.script_intake().is_err());
    }
}
