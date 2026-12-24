use serde::{Deserialize, Serialize};
use uuid::Uuid;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseWindow {
    pub id: Uuid,
    pub key: Uuid,
    pub project: Uuid,
    pub name: String,
    pub starts_at: i64,
    pub ends_at: i64,
    pub cap: Option<u32>,
    pub used: u32,
    pub closed: bool,
}
impl ReleaseWindow {
    pub fn valid(&self) -> bool {
        !self.name.trim().is_empty()
            && self.name.chars().count() <= 200
            && !self.name.chars().any(char::is_control)
            && self.starts_at >= 0
            && self.ends_at > self.starts_at
            && self.ends_at - self.starts_at <= 86400 * 7
            && self.cap.is_none_or(|n| n > 0)
    }
    pub fn available(&self, now: i64) -> bool {
        !self.closed
            && self.valid()
            && now >= self.starts_at
            && now < self.ends_at
            && self.cap.is_none_or(|n| self.used < n)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn at_rel_01_window_boundaries() {
        let w = ReleaseWindow {
            id: Uuid::nil(),
            key: Uuid::nil(),
            project: Uuid::nil(),
            name: "release".into(),
            starts_at: 36000,
            ends_at: 37800,
            cap: Some(5),
            used: 0,
            closed: false,
        };
        assert!(w.available(36000));
        assert!(w.available(37799));
        assert!(!w.available(37800));
        assert!(!w.available(37860));
        assert!(!w.available(35999));

        for bad_name in ["", "   ", "rel\nease", "rel\0"] {
            let bad = ReleaseWindow {
                name: bad_name.into(),
                ..w.clone()
            };
            assert!(!bad.valid(), "{bad_name:?}");
            assert!(!bad.available(36000));
        }
        for (starts_at, ends_at, cap, used, closed, expected_valid, expected_avail) in [
            (-1, 100, Some(1), 0, false, false, false),
            (100, 100, Some(1), 0, false, false, false),
            (100, 100 + 86400 * 7 + 1, Some(1), 0, false, false, false),
            (100, 100 + 86400 * 7, Some(0), 0, false, false, false),
            (100, 100 + 86400 * 7, Some(5), 5, false, true, false),
            (100, 100 + 86400 * 7, Some(5), 4, true, true, false),
            (100, 100 + 86400 * 7, None, u32::MAX, false, true, true),
        ] {
            let candidate = ReleaseWindow {
                starts_at,
                ends_at,
                cap,
                used,
                closed,
                ..w.clone()
            };
            assert_eq!(candidate.valid(), expected_valid);
            assert_eq!(candidate.available(starts_at), expected_avail);
        }
    }
}
