//! Core domain types, policy evaluation, approval state machine and audit chain.
//! No I/O lives in this crate.

pub mod again;
pub mod approvals;
pub mod attack;
pub mod audit;
pub mod block_list;
pub mod build;
pub mod gates;
pub mod intake;
pub mod intel;
pub mod keys;
pub mod macros;
pub mod policy;
pub mod programs;
pub mod rbac;
pub mod similar;
pub mod text;
pub mod windows;

/// What a signing policy or key is for. Release keys must never be used by
/// test policies (see threat T7 in `docs/threat-model.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    Test,
    Release,
    Attestation,
    /// Signs only scripts that passed intake scanning. Direct digest requests are refused.
    Intake,
}

/// Returns true when a key with `key` purpose may be bound to a policy with
/// `policy` purpose.
pub fn purpose_compatible(key: Purpose, policy: Purpose) -> bool {
    key == policy && policy != Purpose::Attestation
}

/// How far a certificate chain is trusted, as configured by the operator.
/// Brigalow never decides on its own that something is publicly trusted
/// (see `docs/decisions/0003-trust-tiers.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    Lab,
    Private,
    Untrusted,
    #[serde(rename = "external-ca")]
    ExternalCa,
}

/// The processor time this thread has used. Unlike a clock, it stands still while other programs have their turn.
#[cfg(all(test, unix))]
fn used() -> std::time::Duration {
    let time = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    std::time::Duration::try_from(time).expect("processor time")
}
/// Windows has nothing like it that's safe to call from here, so this is the time by the clock.
#[cfg(all(test, not(unix)))]
fn used() -> std::time::Duration {
    static BEGAN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    BEGAN.get_or_init(std::time::Instant::now).elapsed()
}
/// Runs something that has to be quick, and gives back what it returned. It goes by processor time, but a crowded processor
/// is slower too, so it gets three goes. Code that's really too slow misses all of them.
#[cfg(test)]
pub(crate) fn quick<T>(seconds: u64, run: impl Fn() -> T) -> T {
    let mut took = vec![];
    for _ in 0..3 {
        let started = used();
        let result = run();
        took.push(used().saturating_sub(started));
        if took[took.len() - 1].as_secs() < seconds {
            return result;
        }
    }
    panic!("over {seconds} seconds every time: {took:?}");
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_key_cannot_bind_to_test_policy() {
        assert!(!purpose_compatible(Purpose::Release, Purpose::Test));
        assert!(!purpose_compatible(Purpose::Test, Purpose::Release));
        assert!(purpose_compatible(Purpose::Release, Purpose::Release));
        for other in [Purpose::Test, Purpose::Release, Purpose::Attestation] {
            assert!(!purpose_compatible(Purpose::Intake, other));
            assert!(!purpose_compatible(other, Purpose::Intake));
        }
    }
}
