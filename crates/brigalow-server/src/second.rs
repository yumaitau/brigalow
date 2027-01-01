//! A second person for what decides how everything is signed: a new policy, and a key that can start signing. It's off unless
//! whoever runs the server chooses it, because a team with one administrator or one key custodian couldn't do either.
use crate::{
    manage,
    web::{self, Result, WebError},
    AppState,
};
use axum::{
    extract::{Form, Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use brigalow_core::{
    policy::Policy,
    rbac::{Action, Principal},
};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub second_person: bool,
}
#[derive(Deserialize)]
pub struct Input {
    csrf: String,
}
pub(crate) const SAME_CUSTODIAN: &str = "Nothing was activated. You got this key ready, and here a second key custodian has to check it and activate it.";

/// Whoever loaded the certificate that a key has now, or made the key if it doesn't need one. Without an answer nobody can
/// activate it, because then we can't tell who the second person is.
pub(crate) async fn prepared_by(
    tenant: &brigalow_store::Whole,
    key: Uuid,
) -> Result<Option<String>> {
    let events = tenant.key_events(key).await?;
    let last = |actions: &[&str]| {
        let found = events
            .iter()
            .rev()
            .find(|e| actions.contains(&e.action.as_str()));
        found.map(|e| e.actor.clone())
    };
    Ok(last(&["key.certificate_imported"])
        .or_else(|| last(&["key.generated", "key.remote_registered"])))
}
/// Whether this person may activate the key.
pub(crate) async fn may_activate(
    state: &AppState,
    tenant: &brigalow_store::Whole,
    key: Uuid,
    actor: &str,
) -> Result<bool> {
    if !state.portal.second_person {
        return Ok(true);
    }
    Ok(prepared_by(tenant, key)
        .await?
        .is_some_and(|by| by != actor))
}
/// What the Users page says when there aren't enough people for this.
pub(crate) fn too_few(
    org: Uuid,
    users: &[brigalow_store::access::User],
    teams: Option<&crate::teams::Names>,
) -> Vec<String> {
    use brigalow_core::rbac::Role;
    let few = |roles: &[Role]| {
        let able = users.iter().filter(|u| {
            // Somebody else signs in with that address now, so whoever had it can't be the second person.
            let here = !u.access.blocked && !u.address_moved;
            here && u.roles().iter().any(|r| roles.contains(r))
        });
        able.count() < 2
    };
    let mut said = vec![];
    // Project administrators can make policies too, so they can confirm them.
    if let Some(names) = teams {
        // Somebody can be one in a single project, and that's enough for its policies.
        said.extend(crate::teams::too_few(org, users, names));
    } else if few(&[Role::OrgAdmin, Role::ProjectAdmin]) {
        said.push(
            "A new policy needs a second administrator to confirm it, and there aren\u{2019}t two."
                .into(),
        );
    }
    if few(&[Role::KeyCustodian]) {
        said.push(
            "Activating a key needs a second key custodian, and there aren\u{2019}t two.".into(),
        );
    }
    said
}
/// Whether a policy asks somebody who can't approve in its project, because their roles are in others. Its files would wait for them
/// until they expire. Someone who has never signed in can be named, as always: nobody knows yet what they'll be.
async fn asks_another_team(
    tenant: &brigalow_store::Tenant,
    policy: &Policy,
) -> std::result::Result<bool, brigalow_store::Error> {
    let Some(rule) = policy.approval.as_ref().filter(|r| !r.any_reviewer()) else {
        return Ok(false);
    };
    let users = tenant.users().await?;
    Ok(users.iter().any(|u| {
        rule.named_people().any(|a| a == u.actor)
            && !u.in_projects().is_empty()
            && !u.roles().contains(&brigalow_core::rbac::Role::Approver)
            && !u.approves_in().any(|project| project == policy.project)
    }))
}
/// Makes the policy, or proposes it if a second administrator has to confirm it. Says whether it waits. Both the form and the API
/// come through here.
pub(crate) async fn save(
    state: &AppState,
    tenant: &brigalow_store::Tenant,
    actor: &str,
    policy: &Policy,
    lab: bool,
) -> std::result::Result<bool, brigalow_store::Error> {
    if asks_another_team(tenant, policy).await? {
        return Err(brigalow_store::Error::Invalid);
    }
    let waits = state.portal.second_person;
    if waits {
        tenant.propose_policy(actor, policy, lab).await?;
        crate::mail::tell_of_proposal(state, tenant.org(), actor, policy).await;
    } else {
        tenant.create_policy(actor, policy, lab).await?;
        crate::mail::tell_of_policy(state, tenant.org(), actor, None, policy).await;
    }
    Ok(waits)
}
/// Somebody who only manages some projects hears that another project's policy isn't there.
async fn theirs(tenant: &brigalow_store::Tenant, p: &Principal, id: Uuid) -> Result<()> {
    if p.allows(Action::ManageProject) {
        return Ok(());
    }
    let waiting = tenant.proposals().await?.into_iter().map(|w| w.policy);
    let project = match waiting.into_iter().find(|w| w.id == id) {
        Some(policy) => Some(policy.project),
        None => tenant.policy(id).await?.map(|policy| policy.project),
    };
    match project.is_some_and(|project| p.allows_in(Action::ManageProject, project)) {
        true => Ok(()),
        false => Err(WebError(StatusCode::NOT_FOUND)),
    }
}
/// Policies that were proposed before the setting was turned off still wait, so these work either way.
pub async fn confirm_policy(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(input): Form<Input>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let credential = web::session(&state, &headers, org).await?;
    web::csrf(&credential, Some(&input.csrf))?;
    let p = &credential.principal;
    if !p.allows_somewhere(Action::ManageProject) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    crate::confirm::needed(&credential)?;
    let tenant = state.store.acting_for(p);
    theirs(&tenant, p, id).await?;
    let Some(keys) = state.keys.as_ref() else {
        return Err(WebError(StatusCode::SERVICE_UNAVAILABLE));
    };
    let lab = state.mode == crate::config::Mode::Lab || keys.backend.is_lab();
    let actor = &credential.principal.actor;
    let why = match tenant.confirm_policy(actor, id, lab).await {
        Ok((policy, by)) => {
            crate::mail::tell_of_policy(&state, org, &by, Some(actor), &policy).await;
            let to = format!("/orgs/{org}/policies?policy={id}&done=confirmed");
            return Ok(Redirect::to(&to).into_response());
        }
        Err(brigalow_store::Error::Forbidden) => "You proposed this policy, so another administrator has to confirm it.",
        Err(brigalow_store::Error::NotFound) => "Somebody has confirmed or removed that policy already.",
        Err(brigalow_store::Error::Conflict) => "This project has a policy with that name now, or another policy already uses its build-record key. Remove this one, and propose it again with a new name or build-record key.",
        Err(brigalow_store::Error::Invalid) => "The key can\u{2019}t be used in a policy any more. Remove this one, and propose it again with a key that works.",
        Err(other) => return Err(other.into()),
    };
    manage::policies_page(
        &state,
        org,
        &credential,
        Default::default(),
        None,
        Some(why.into()),
    )
    .await
}
pub async fn remove_proposal(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(input): Form<Input>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let credential = web::session(&state, &headers, org).await?;
    web::csrf(&credential, Some(&input.csrf))?;
    let p = &credential.principal;
    if !p.allows_somewhere(Action::ManageProject) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.acting_for(p);
    theirs(&tenant, p, id).await?;
    match tenant
        .remove_proposal(&credential.principal.actor, id)
        .await
    {
        Ok(()) => {}
        // Somebody else was quicker. If they removed it, that's what was asked for. If they confirmed it, files can be signed
        // with it now.
        Err(brigalow_store::Error::NotFound) => {
            if tenant.policy(id).await?.is_some() {
                let why = "Nothing was removed. Another administrator has confirmed that policy since you opened this page, so files can be signed with it now. Nobody can remove a policy. If it\u{2019}s wrong, have its key turned off.";
                let page = manage::policies_page(
                    &state,
                    org,
                    &credential,
                    Default::default(),
                    None,
                    Some(why.into()),
                );
                return page.await;
            }
        }
        Err(other) => return Err(other.into()),
    }
    Ok(Redirect::to(&format!("/orgs/{org}/policies?done=removed")).into_response())
}
