//! How the operator makes the site their own: who to ask for help, their logo and their SIEM.
use base64::{engine::general_purpose::STANDARD, Engine as _};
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
    pub bytes: axum::body::Bytes,
}
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const LARGEST: usize = 256 * 1024;
/// The same picture in Base64, with room for line breaks.
const LARGEST_AS_TEXT: u64 = 360 * 1024;
fn safe_svg(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if !(trimmed.starts_with("<svg") || trimmed.starts_with("<?xml")) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    if !lower.contains("<svg") || lower.contains("<script") || lower.contains("javascript:") {
        return false;
    }
    let raw = lower.as_bytes();
    for i in 0..raw.len().saturating_sub(3) {
        if raw[i..].starts_with(b"on")
            && (i == 0 || raw[i - 1].is_ascii_whitespace() || raw[i - 1] == b'/')
        {
            let rest = &raw[i + 2..];
            let name_len = rest.iter().take_while(|b| b.is_ascii_alphabetic()).count();
            if name_len >= 2
                && rest[name_len..].iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'=')
            {
                return false;
            }
        }
    }
    true
}
#[derive(Clone, Default)]
pub struct Portal {
    pub support: Option<Arc<Support>>,
    pub logo: Option<Arc<Logo>>,
    pub feeds: Vec<Arc<crate::feeds::Feed>>,
    pub threats: Vec<Arc<crate::threats::Feed>>,
    pub mail: Vec<Arc<crate::mail::Mailer>>,
    /// How many seconds a session can go unused before it locks.
    pub lock: Option<i64>,
    pub address: Option<crate::sessions::ClientAddress>,
    /// Whether a new policy and a key that can sign need a second person.
    pub second_person: bool,
    pub marking: Option<crate::marking::Marking>,
    /// The authority's lists of revoked certificates, if an operator says where they are.
    pub revocation: Option<Arc<crate::revocation::Lists>>,
    /// What the audit log says about keys, so that pages don't read all of it each time.
    pub known: Arc<crate::revocation::Known>,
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
                file.take(LARGEST_AS_TEXT + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| "cannot read logo file")?;
                if bytes.is_empty() || bytes.len() as u64 > LARGEST_AS_TEXT {
                    return Err("logo must be 256 KB or smaller");
                }
                // Azure can only store a setting as text, so a picture arrives there as Base64.
                if !bytes.starts_with(PNG) && !safe_svg(&bytes) {
                    let text: Vec<u8> = bytes
                        .iter()
                        .copied()
                        .filter(|b| !b.is_ascii_whitespace())
                        .collect();
                    if let Ok(picture) = STANDARD.decode(&text) {
                        bytes = picture;
                    }
                }
                let kind = if bytes.starts_with(PNG) {
                    "image/png"
                } else if safe_svg(&bytes) {
                    "image/svg+xml"
                } else {
                    return Err("logo must be a PNG or SVG file");
                };
                if bytes.len() > LARGEST {
                    return Err("logo must be 256 KB or smaller");
                }
                Ok(Arc::new(Logo {
                    kind,
                    bytes: axum::body::Bytes::from(bytes),
                }))
            })
            .transpose()?;
        Ok(Self {
            support: support.map(Arc::new),
            logo,
            feeds: crate::feeds::build(feeds)?,
            threats: vec![],
            mail: vec![],
            lock: None,
            address: None,
            second_person: false,
            marking: None,
            revocation: None,
            known: Default::default(),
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

    #[test]
    fn a_logo_can_arrive_as_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("logo");
        let load = |bytes: &[u8]| {
            std::fs::write(&path, bytes).unwrap();
            Portal::new(None, Some(&path), &[]).map(|p| p.logo.unwrap())
        };
        let picture = [PNG, &[7; 90]].concat();
        let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>";
        for (bytes, kind) in [(&picture[..], "image/png"), (svg, "image/svg+xml")] {
            let text = STANDARD.encode(bytes);
            let lines = format!("{}\n{}\n", &text[..12], &text[12..]);
            for sent in [bytes, text.as_bytes(), lines.as_bytes()] {
                let logo = load(sent).unwrap();
                assert_eq!((logo.kind, &logo.bytes[..]), (kind, bytes));
            }
        }
        let bad = STANDARD.encode("<svg><script>alert(1)</script></svg>");
        let big = STANDARD.encode([PNG, &vec![7; LARGEST]].concat());
        for sent in [
            bad.as_bytes(),
            big.as_bytes(),
            b"R0lGODlh",
            b"",
            b"not a picture",
        ] {
            assert!(load(sent).is_err());
        }
    }

    #[test]
    fn svg_logos_reject_non_svg_xml_and_active_content() {
        assert!(safe_svg(
            br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>"#
        ));
        assert!(safe_svg(
            br#"<?xml version="1.0" encoding="UTF-8"?><svg><g id="icon-only" font-size="12"/></svg>"#
        ));
        for bad in [
            &b"<?xml version=\"1.0\"?><config><secret/></config>"[..],
            b"<svg onload=\"alert(1)\"/>",
            b"<svg><script>alert(1)</script></svg>",
            b"<svg><a href=\"javascript:alert(1)\"/></svg>",
        ] {
            assert!(!safe_svg(bad), "{}", String::from_utf8_lossy(bad));
        }
    }
}
