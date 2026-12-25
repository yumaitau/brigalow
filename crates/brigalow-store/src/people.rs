//! Names people signed in with. Authorisation always uses the actor, never anything here.
use crate::{Error, Tenant};
use brigalow_core::rbac::Role;
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub name: String,
    pub login: Option<String>,
    /// Someone else in this organisation has the same name.
    pub shared: bool,
}
impl Tenant {
    pub async fn remember_person(
        &self,
        actor: &str,
        name: &str,
        login: Option<&str>,
        group_roles: &[Role],
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "INSERT INTO brigalow.people (org_id,actor,name,login,group_roles) VALUES ($1,$2,$3,$4,$5)
             ON CONFLICT (org_id,actor) DO UPDATE SET name=excluded.name, login=excluded.login,
                 group_roles=excluded.group_roles, seen_at=clock_timestamp()",
        )
        .bind(self.org_id)
        .bind(actor)
        .bind(name)
        .bind(login)
        .bind(
            group_roles
                .iter()
                .map(|r| r.as_str().to_string())
                .collect::<Vec<_>>(),
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn people(&self, actors: &[String]) -> Result<HashMap<String, Person>, Error> {
        if actors.is_empty() {
            return Ok(HashMap::new());
        }
        let mut tx = self.begin().await?;
        let rows: Vec<(String, String, Option<String>, bool)> = sqlx::query_as(
            "SELECT p.actor, p.name, p.login, EXISTS (
                 SELECT 1 FROM brigalow.people o
                 WHERE o.org_id=p.org_id AND o.actor<>p.actor AND lower(o.name)=lower(p.name))
             FROM brigalow.people p WHERE p.org_id=$1 AND p.actor=ANY($2)",
        )
        .bind(self.org_id)
        .bind(actors)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(|(actor, name, login, shared)| {
                (
                    actor,
                    Person {
                        name,
                        login,
                        shared,
                    },
                )
            })
            .collect())
    }
}
