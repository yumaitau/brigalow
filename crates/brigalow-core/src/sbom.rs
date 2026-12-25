//! Pure, I/O-free validation and in-toto Statement v1 framing for CycloneDX and SPDX JSON SBOMs.
use serde_json::{json, Value};

/// Maximum serialized SBOM payload size accepted in a signing request (512 KiB).
pub const MAX_SBOM_BYTES: usize = 512 * 1024;
const MAX_COMPONENTS: usize = 5_000;

pub const CYCLONEDX_PREDICATE_TYPE: &str = "https://cyclonedx.org/bom";
pub const SPDX_PREDICATE_TYPE: &str = "https://spdx.dev/Document";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomFormat {
    CycloneDx,
    Spdx,
}

impl SbomFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::CycloneDx => "CycloneDX",
            Self::Spdx => "SPDX",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub format: SbomFormat,
    pub spec_version: String,
    pub components: usize,
    pub predicate_type: &'static str,
}

fn valid_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn valid_label(s: &str) -> bool {
    !s.trim().is_empty() && s.chars().count() <= 256 && !s.chars().any(char::is_control)
}

/// Validates a CycloneDX or SPDX JSON SBOM document.
/// Rejects ambiguous documents, malformed fields, and payloads exceeding `MAX_SBOM_BYTES`.
pub fn validate(value: &Value) -> Result<Summary, &'static str> {
    let Some(obj) = value.as_object() else {
        return Err("SBOM must be a JSON object");
    };
    let encoded = serde_json::to_vec(value).map_err(|_| "SBOM cannot be serialized")?;
    if encoded.len() > MAX_SBOM_BYTES {
        return Err("SBOM exceeds 512 KiB limit");
    }

    let is_cdx = obj.contains_key("bomFormat");
    let is_spdx = obj.contains_key("spdxVersion");
    if is_cdx && is_spdx {
        return Err("SBOM cannot declare both CycloneDX and SPDX fields");
    }

    if is_cdx {
        if obj.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
            return Err("CycloneDX bomFormat must be \"CycloneDX\"");
        }
        let spec_version = obj
            .get("specVersion")
            .and_then(Value::as_str)
            .filter(|v| valid_version(v))
            .ok_or("CycloneDX SBOM requires a valid specVersion")?;
        let components = match obj.get("components") {
            None => 0,
            Some(Value::Array(items)) if items.len() <= MAX_COMPONENTS => items.len(),
            _ => return Err("CycloneDX components must be an array of at most 5000 items"),
        };
        return Ok(Summary {
            format: SbomFormat::CycloneDx,
            spec_version: spec_version.to_string(),
            components,
            predicate_type: CYCLONEDX_PREDICATE_TYPE,
        });
    }

    if is_spdx {
        let spdx_version = obj
            .get("spdxVersion")
            .and_then(Value::as_str)
            .filter(|v| v.starts_with("SPDX-") && valid_version(v))
            .ok_or("SPDX SBOM requires a valid spdxVersion starting with SPDX-")?;
        if obj.get("SPDXID").and_then(Value::as_str) != Some("SPDXRef-DOCUMENT") {
            return Err("SPDX SBOM requires SPDXID \"SPDXRef-DOCUMENT\"");
        }
        if !obj
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(valid_label)
        {
            return Err("SPDX SBOM requires a non-empty document name");
        }
        let components = match obj.get("packages") {
            None => 0,
            Some(Value::Array(items)) if items.len() <= MAX_COMPONENTS => items.len(),
            _ => return Err("SPDX packages must be an array of at most 5000 items"),
        };
        return Ok(Summary {
            format: SbomFormat::Spdx,
            spec_version: spdx_version.to_string(),
            components,
            predicate_type: SPDX_PREDICATE_TYPE,
        });
    }

    Err("SBOM must be a valid CycloneDX or SPDX JSON document")
}

/// Builds a canonical in-toto v1 Statement binding an SBOM to the signed artifact digest.
pub fn statement(
    artifact_name: &str,
    sha256_hex: &str,
    sbom: &Value,
) -> Result<Value, &'static str> {
    if !valid_label(artifact_name) {
        return Err("invalid artifact name");
    }
    if sha256_hex.len() != 64
        || !sha256_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("invalid sha256 digest");
    }
    let summary = validate(sbom)?;
    Ok(json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": artifact_name,
            "digest": { "sha256": sha256_hex }
        }],
        "predicateType": summary.predicate_type,
        "predicate": sbom,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cyclonedx_and_spdx_and_rejects_ambiguous_or_invalid() {
        let cdx = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "name": "sha2", "version": "0.10.9"},
                {"type": "library", "name": "rsa", "version": "0.10.0"}
            ]
        });
        let s = validate(&cdx).unwrap();
        assert_eq!(s.format, SbomFormat::CycloneDx);
        assert_eq!(s.spec_version, "1.5");
        assert_eq!(s.components, 2);
        assert_eq!(s.predicate_type, CYCLONEDX_PREDICATE_TYPE);

        let spdx = json!({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "brigalow-release",
            "packages": [{"name": "brigalow", "SPDXID": "SPDXRef-Package"}]
        });
        let s = validate(&spdx).unwrap();
        assert_eq!(s.format, SbomFormat::Spdx);
        assert_eq!(s.spec_version, "SPDX-2.3");
        assert_eq!(s.components, 1);
        assert_eq!(s.predicate_type, SPDX_PREDICATE_TYPE);

        let stmt = statement("brigalow.bin", &"a".repeat(64), &cdx).unwrap();
        assert_eq!(stmt["_type"], "https://in-toto.io/Statement/v1");
        assert_eq!(stmt["predicateType"], CYCLONEDX_PREDICATE_TYPE);
        assert_eq!(stmt["subject"][0]["digest"]["sha256"], "a".repeat(64));

        // Ambiguous document rejected.
        let both = json!({"bomFormat": "CycloneDX", "specVersion": "1.5", "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "x"});
        assert!(validate(&both).is_err());

        // Missing or invalid markers rejected.
        assert!(validate(&json!({})).is_err());
        assert!(validate(&json!({"bomFormat": "Other", "specVersion": "1.5"})).is_err());
        assert!(validate(
            &json!({"spdxVersion": "2.3", "SPDXID": "SPDXRef-DOCUMENT", "name": "x"})
        )
        .is_err());
        assert!(validate(
            &json!({"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-WRONG", "name": "x"})
        )
        .is_err());
        assert!(statement("brigalow.bin", "not-a-hash", &cdx).is_err());
    }
}
