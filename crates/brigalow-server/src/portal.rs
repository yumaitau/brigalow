//! How the operator makes the site their own: who to ask for help, their logo and their SIEM.
use serde::Deserialize;
use std::{path::Path, sync::Arc};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Support {
    /// Who to ask, such as "IT Service Desk".
    pub name: String,
    pub email: Option<String>,
    pub phone: Option<String>,
    /// Where to raise a ticket. HTTPS only.
    pub url: Option<String>,
}
impl Support {
    /// The phone number as a link wants it.
    pub fn dial(&self) -> String {
        let phone = self.phone.as_deref().unwrap_or_default();
        phone
            .chars()
            .filter(|c| c.is_ascii_digit() || *c == '+')
            .collect()
    }
    fn valid(&self) -> bool {
        let plain = |v: &str, max| {
            !v.trim().is_empty() && v.chars().count() <= max && !v.chars().any(char::is_control)
        };
        plain(&self.name, 80)
            && self.email.as_deref().is_none_or(|v| {
                plain(v, 200)
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"@.+-_".contains(&b))
                    && v.split_once('@').is_some_and(|(local, domain)| {
                        !local.is_empty()
                            && !domain.is_empty()
                            && !domain.contains('@')
                            && domain.contains('.')
                            && !domain.starts_with('.')
                            && !domain.ends_with('.')
                    })
            })
            && self.phone.as_deref().is_none_or(|v| {
                plain(v, 30)
                    && v.bytes().any(|b| b.is_ascii_digit())
                    && v.bytes()
                        .all(|b| b.is_ascii_digit() || b" +()-".contains(&b))
            })
            && self.url.as_deref().is_none_or(|v| {
                plain(v, 500)
                    && url::Url::parse(v).is_ok_and(|u| {
                        u.scheme() == "https"
                            && u.host_str().is_some()
                            && u.username().is_empty()
                            && u.password().is_none()
                    })
            })
    }
}
pub struct Logo {
    pub kind: &'static str,
    pub bytes: Vec<u8>,
}
#[derive(Clone, Default)]
pub struct Portal {
    pub support: Option<Arc<Support>>,
    pub logo: Option<Arc<Logo>>,
    pub feeds: Vec<Arc<crate::feeds::Feed>>,
    pub threats: Vec<Arc<crate::threats::Feed>>,
    pub mail: Vec<Arc<crate::mail::Mailer>>,
}
impl Portal {
    pub fn new(
        support: Option<Support>,
        logo: Option<&Path>,
        feeds: &[crate::feeds::Config],
    ) -> Result<Self, &'static str> {
        if support.as_ref().is_some_and(|s| !s.valid()) {
            return Err("invalid support details");
        }
        let logo = logo
            .map(|path| {
                use std::io::Read as _;
                let file = std::fs::File::open(path).map_err(|_| "cannot read logo file")?;
                let mut bytes = Vec::new();
                file.take(262_145)
                    .read_to_end(&mut bytes)
                    .map_err(|_| "cannot read logo file")?;
                if bytes.len() > 262_144 {
                    return Err("logo must be 256 KB or smaller");
                }
                let text = String::from_utf8_lossy(&bytes[..bytes.len().min(256)]);
                let kind = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                    "image/png"
                } else if text.trim_start().starts_with("<svg")
                    || text.trim_start().starts_with("<?xml")
                {
                    "image/svg+xml"
                } else {
                    return Err("logo must be a PNG or SVG file");
                };
                Ok(Arc::new(Logo { kind, bytes }))
            })
            .transpose()?;
        Ok(Self {
            support: support.map(Arc::new),
            logo,
            feeds: crate::feeds::build(feeds)?,
            threats: vec![],
            mail: vec![],
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_details_cannot_smuggle_links() {
        let support = |email: &str, phone: &str, url: &str| Support {
            name: "IT Service Desk".into(),
            email: Some(email.into()),
            phone: Some(phone.into()),
            url: Some(url.into()),
        };
        let good = (
            "help@example.gov.au",
            "+61 2 5550 1234",
            "https://help.example",
        );
        assert!(support(good.0, good.1, good.2).valid());
        for (email, phone, url) in [
            ("help", good.1, good.2),
            ("@example.gov.au", good.1, good.2),
            ("a@@example.gov.au", good.1, good.2),
            ("a@b?cc=x@y", good.1, good.2),
            (good.0, "call me", good.2),
            (good.0, "---", good.2),
            (good.0, good.1, "javascript:alert(1)"),
            (good.0, good.1, "http://help.example"),
            (good.0, good.1, "https://user:pass@help.example"),
        ] {
            assert!(!support(email, phone, url).valid(), "{email} {phone} {url}");
        }
    }
}
