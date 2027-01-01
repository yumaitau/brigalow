use sqlx::{
    migrate::{Migration, MigrationType, Migrator},
    SqlSafeStr,
};
use std::sync::LazyLock;

// Embedded SQL retains SQLx's checksum, transaction, locking and applied-version checks.
pub static MIGRATOR: LazyLock<Migrator> = LazyLock::new(|| {
    Migrator::with_migrations(vec![
        Migration::new(
            1,
            "foundations".into(),
            MigrationType::Simple,
            include_str!("../migrations/0001_foundations.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            2,
            "identity".into(),
            MigrationType::Simple,
            include_str!("../migrations/0002_identity.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            3,
            "keys".into(),
            MigrationType::Simple,
            include_str!("../migrations/0003_keys.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            4,
            "signing".into(),
            MigrationType::Simple,
            include_str!("../migrations/0004_signing.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            5,
            "approvals windows".into(),
            MigrationType::Simple,
            include_str!("../migrations/0005_approvals_windows.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            6,
            "private ca".into(),
            MigrationType::Simple,
            include_str!("../migrations/0006_private_ca.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            7,
            "rate limits".into(),
            MigrationType::Simple,
            include_str!("../migrations/0007_rate_limits.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            8,
            "audit checkpoints".into(),
            MigrationType::Simple,
            include_str!("../migrations/0008_audit_checkpoints.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            9,
            "schema readiness".into(),
            MigrationType::Simple,
            include_str!("../migrations/0009_schema_readiness.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            10,
            "signing dispatch".into(),
            MigrationType::Simple,
            include_str!("../migrations/0010_signing_dispatch.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            11,
            "script intake".into(),
            MigrationType::Simple,
            include_str!("../migrations/0011_script_intake.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            12,
            "people".into(),
            MigrationType::Simple,
            include_str!("../migrations/0012_people.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            13,
            "decisions".into(),
            MigrationType::Simple,
            include_str!("../migrations/0013_decisions.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            14,
            "operations".into(),
            MigrationType::Simple,
            include_str!("../migrations/0014_operations.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            15,
            "known roles".into(),
            MigrationType::Simple,
            include_str!("../migrations/0015_known_roles.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            16,
            "email and threat intel".into(),
            MigrationType::Simple,
            include_str!("../migrations/0016_email_and_threat_intel.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            17,
            "attack techniques".into(),
            MigrationType::Simple,
            include_str!("../migrations/0017_attack_techniques.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            18,
            "office macros".into(),
            MigrationType::Simple,
            include_str!("../migrations/0018_office_macros.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            19,
            "programs".into(),
            MigrationType::Simple,
            include_str!("../migrations/0019_programs.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            20,
            "retention".into(),
            MigrationType::Simple,
            include_str!("../migrations/0020_retention.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            21,
            "folders".into(),
            MigrationType::Simple,
            include_str!("../migrations/0021_folders.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            22,
            "holds".into(),
            MigrationType::Simple,
            include_str!("../migrations/0022_holds.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            23,
            "resume".into(),
            MigrationType::Simple,
            include_str!("../migrations/0023_resume.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            24,
            "names".into(),
            MigrationType::Simple,
            include_str!("../migrations/0024_names.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            25,
            "again".into(),
            MigrationType::Simple,
            include_str!("../migrations/0025_again.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            26,
            "fingerprints".into(),
            MigrationType::Simple,
            include_str!("../migrations/0026_fingerprints.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            27,
            "formatting".into(),
            MigrationType::Simple,
            include_str!("../migrations/0027_formatting.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            28,
            "collected".into(),
            MigrationType::Simple,
            include_str!("../migrations/0028_collected.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            29,
            "too many groups".into(),
            MigrationType::Simple,
            include_str!("../migrations/0029_too_many_groups.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            30,
            "on windows".into(),
            MigrationType::Simple,
            include_str!("../migrations/0030_on_windows.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            31,
            "token made".into(),
            MigrationType::Simple,
            include_str!("../migrations/0031_token_made.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            32,
            "every late match".into(),
            MigrationType::Simple,
            include_str!("../migrations/0032_every_late_match.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            33,
            "token used".into(),
            MigrationType::Simple,
            include_str!("../migrations/0033_token_used.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            34,
            "old sessions".into(),
            MigrationType::Simple,
            include_str!("../migrations/0034_old_sessions.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            35,
            "whose claim".into(),
            MigrationType::Simple,
            include_str!("../migrations/0035_whose_claim.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            36,
            "changed minds".into(),
            MigrationType::Simple,
            include_str!("../migrations/0036_changed_minds.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            37,
            "active".into(),
            MigrationType::Simple,
            include_str!("../migrations/0037_active.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            38,
            "proposals".into(),
            MigrationType::Simple,
            include_str!("../migrations/0038_proposals.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            39,
            "key events".into(),
            MigrationType::Simple,
            include_str!("../migrations/0039_key_events.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            40,
            "owners".into(),
            MigrationType::Simple,
            include_str!("../migrations/0040_owners.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            42,
            "webhooks again".into(),
            MigrationType::Simple,
            include_str!("../migrations/0042_webhooks_again.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            43,
            "teams".into(),
            MigrationType::Simple,
            include_str!("../migrations/0043_teams.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            44,
            "person groups".into(),
            MigrationType::Simple,
            include_str!("../migrations/0044_person_groups.sql").into_sql_str(),
            false,
        ),
    ])
});

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn embedded_migrations_match_sqlx_directory_resolution() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let from_disk = Migrator::new(path.as_path()).await.unwrap();
        let embedded: Vec<_> = MIGRATOR.iter().collect();
        let disk: Vec<_> = from_disk.iter().collect();
        assert_eq!(
            embedded.len(),
            disk.len(),
            "new migrations must be embedded"
        );
        for (a, b) in embedded.into_iter().zip(disk) {
            assert_eq!(a.version, b.version);
            assert_eq!(a.description, b.description);
            assert_eq!(a.migration_type, b.migration_type);
            assert_eq!(a.sql.as_str(), b.sql.as_str());
            assert_eq!(a.checksum, b.checksum);
            assert_eq!(a.no_tx, b.no_tx);
        }
    }
}
