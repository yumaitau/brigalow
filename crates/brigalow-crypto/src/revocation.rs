//! What an authority's own lists of revoked certificates (RFC 5280 CRLs) say about a signing certificate. `rustls-webpki`
//! reads the lists and checks who signed them. Nothing here goes over the network.
use crate::{certificates::path, Error, Result};
use der::Decode;
use webpki::{
    CertRevocationList, ExpirationPolicy, OwnedCertRevocationList, RevocationCheckDepth,
    RevocationOptions, RevocationOptionsBuilder, UnknownStatusPolicy,
};
use x509_cert::{
    crl::CertificateList,
    ext::pkix::{crl::IssuingDistributionPoint, CrlDistributionPoints},
    Certificate,
};

/// The largest list Brigalow reads. One with 100,000 certificates is about 4 MB.
pub const LARGEST: usize = 10 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// A current list from its own authority covers it, and it isn't on any list.
    Good,
    /// It's on a list, or an authority above it is. An old list is enough to say so.
    Revoked,
    /// No current list from its authority covers it, so nobody can say.
    Unknown,
}
/// One list. `until` is when its authority promised the next one, in Unix seconds.
#[derive(Debug)]
pub struct List {
    parsed: CertRevocationList<'static>,
    /// It has the name of a place, so it may only be for the certificates that point there.
    placed: bool,
    pub issuer: String,
    /// When it was made.
    from: u64,
    pub until: u64,
}
impl List {
    /// Reads the file that an authority publishes, which is usually `.crl`. Lists that only have the latest changes, and lists
    /// for other authorities' certificates, aren't supported, and are an error.
    pub fn read(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > LARGEST {
            return Err(Error::Certificate);
        }
        let der = match bytes.starts_with(b"-----BEGIN") {
            true => match der::pem::decode_vec(bytes) {
                Ok(("X509 CRL", der)) => der,
                _ => return Err(Error::Certificate),
            },
            false => bytes.to_vec(),
        };
        let list = CertificateList::from_der(&der).map_err(|_| Error::Certificate)?;
        let next = list.tbs_cert_list.next_update.ok_or(Error::Certificate)?;
        let mut extensions = list.tbs_cert_list.crl_extensions.iter().flatten();
        let placed = match extensions.find(|e| e.extn_id == crate::cms::oid("2.5.29.28")) {
            None => false,
            Some(e) => IssuingDistributionPoint::from_der(e.extn_value.as_bytes())
                .map_err(|_| Error::Certificate)?
                .distribution_point
                .is_some(),
        };
        let parsed = OwnedCertRevocationList::from_der(&der).map_err(|_| Error::Certificate)?;
        Ok(Self {
            parsed: parsed.into(),
            placed,
            issuer: list.tbs_cert_list.issuer.to_string(),
            from: list.tbs_cert_list.this_update.to_unix_duration().as_secs(),
            until: next.to_unix_duration().as_secs(),
        })
    }
}
/// `at` is when the chain has to be valid, which can be a timestamp in the past. The lists have to be current `now`.
pub fn standing(
    chain: &[Vec<u8>],
    anchors: &[Vec<u8>],
    lists: &[&List],
    at: u64,
    now: u64,
) -> Result<Standing> {
    path(chain, anchors, at, None).map_err(|_| Error::Certificate)?;
    // One at a time, because the library only looks at the first list from each authority. A newer one could be behind it.
    let ask = |list: &List, depth, unknown| {
        let one = [&list.parsed];
        let options: RevocationOptions<'_> = RevocationOptionsBuilder::new(&one)
            .expect("there's one list")
            .with_depth(depth)
            .with_status_policy(unknown)
            // Each list's own date is looked at below.
            .with_expiration_policy(ExpirationPolicy::Ignore)
            .build();
        path(chain, anchors, at, Some(options))
    };
    let named = |list: &&List| {
        let (depth, unknown) = (RevocationCheckDepth::Chain, UnknownStatusPolicy::Allow);
        ask(list, depth, unknown) == Err(webpki::Error::CertRevoked)
    };
    // The library takes a list with a place as good enough for a certificate that doesn't point anywhere. We don't, because the
    // authority could have put that certificate on another list.
    let leaf = chain.first().and_then(|c| Certificate::from_der(c).ok());
    let leaf = leaf.ok_or(Error::Certificate)?.tbs_certificate;
    // An authority can take a certificate off its list once it has ended, so a later list can't clear it.
    let ends = leaf.validity.not_after.to_unix_duration().as_secs();
    let points = leaf.get::<CrlDistributionPoints>();
    let points = points.map_err(|_| Error::Certificate)?.is_some();
    // This only passes if the list is from the authority that issued the certificate, and it signed the list.
    let clears = |list: &&List| {
        let (depth, unknown) = (RevocationCheckDepth::EndEntity, UnknownStatusPolicy::Deny);
        list.until > now
            && list.from <= ends
            && (points || !list.placed)
            && ask(list, depth, unknown).is_ok()
    };
    Ok(if lists.iter().any(named) {
        Standing::Revoked
    } else if lists.iter().any(clears) {
        Standing::Good
    } else {
        Standing::Unknown
    })
}
