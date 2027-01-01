//! The timestamp services, in the order that whoever runs the server named them. If one doesn't answer, the next is asked.
//! Each has its own address, pinned certificate and roots, and nothing here makes any timestamp acceptable:
//! `brigalow_crypto::timestamp` decides that, for each service in the same way.
use brigalow_crypto::{timestamp::Client, Error};
use brigalow_store::signing::Stamped;
use std::{
    future::Future,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;
use uuid::Uuid;

pub const MOST: usize = 4;
/// How long a service that failed is asked last. Then the next signature tries it in its usual place again.
const REST: Duration = Duration::from_secs(300);
/// The longest that one signature waits for a timestamp. A single service that never answers takes 43 seconds, so this
/// only stops several of them from taking that long each.
const LONGEST: Duration = Duration::from_secs(45);

#[derive(Clone)]
pub struct Services {
    clients: Arc<[Client]>,
    services: Arc<[Service]>,
    /// How long to wait before every service is asked again. Public ones turn people away for a few seconds when they're busy.
    pub waits: Vec<Duration>,
    pub rest: Duration,
}
struct Service {
    name: String,
    /// Set when it fails, until it gives a good answer. It's asked last until this moment.
    last_until: Mutex<Option<Instant>>,
}
impl From<Client> for Services {
    fn from(client: Client) -> Self {
        Self::new(vec![client])
    }
}
impl Services {
    pub fn new(clients: Vec<Client>) -> Self {
        let hosts: Vec<_> = clients.iter().map(|c| c.host().to_string()).collect();
        Self {
            clients: clients.into(),
            ..Self::named(&hosts)
        }
    }
    fn named(hosts: &[String]) -> Self {
        // Two behind one gateway have the same host, so the log says which.
        let name = |(n, host): (usize, &String)| match hosts.iter().filter(|h| *h == host).count() {
            1 => host.clone(),
            _ => format!("{host} (service {})", n + 1),
        };
        let service = |name| Service {
            name,
            last_until: Mutex::new(None),
        };
        Self {
            clients: Arc::new([]),
            services: hosts.iter().enumerate().map(name).map(service).collect(),
            waits: [2, 6, 15].map(Duration::from_secs).to_vec(),
            rest: REST,
        }
    }
    /// For the audit log's note of the server's rules. One service looks the same as it did before there could be several.
    pub fn names(&self) -> serde_json::Value {
        match &*self.services {
            [one] => one.name.as_str().into(),
            all => all.iter().map(|s| s.name.as_str()).collect(),
        }
    }
    /// Gets a timestamp for a signature that's already made, so asking again is safe: the signing key isn't used again.
    /// Also says what the audit log should.
    pub async fn stamp(&self, signature: &[u8], id: Uuid) -> (Result<Vec<u8>, Error>, Stamped) {
        self.each(id, &self.waits, |n| self.ask(n, signature)).await
    }
    /// Whether none of them answers, and what the audit log should say. It asks each one once, about a made-up signature.
    pub async fn all_away(&self, id: Uuid) -> (bool, Stamped) {
        let made_up = Uuid::new_v4();
        let asked = self.each(id, &[], |n| self.ask(n, made_up.as_bytes()));
        let (result, told) = asked.await;
        (matches!(result, Err(Error::Backend)), told)
    }
    async fn ask(&self, n: usize, signature: &[u8]) -> Result<Vec<u8>, Error> {
        let now = u64::try_from(crate::auth::now()).map_err(|_| Error::Backend)?;
        self.clients[n].stamp(signature, now).await
    }
    /// Asks each service in turn, and all of them again after each wait. One that sends a wrong answer isn't asked again
    /// for this signature, but the next one is: whoever can change an answer can block it as well, and that leads to the
    /// next one anyway. If nobody gives a good answer after a wrong one, it fails for good and nothing waits for it.
    async fn each<F>(
        &self,
        id: Uuid,
        waits: &[Duration],
        ask: impl Fn(usize) -> F,
    ) -> (Result<Vec<u8>, Error>, Stamped)
    where
        F: Future<Output = Result<Vec<u8>, Error>>,
    {
        let end = Instant::now() + LONGEST;
        let mut waits = waits.iter();
        let mut told = Stamped::default();
        let mut wrong = vec![];
        let mut moved = false;
        loop {
            for n in self.order() {
                if wrong.contains(&n) || Instant::now() >= end {
                    continue;
                }
                let name = &self.services[n].name;
                match tokio::time::timeout_at(end, ask(n)).await {
                    Ok(Ok(token)) => {
                        self.answered(n, moved);
                        told.by = Some(name.clone());
                        return (Ok(token), told);
                    }
                    Ok(Err(Error::Backend)) | Err(_) => moved |= self.failed(n, true),
                    Ok(Err(_)) => {
                        tracing::warn!(%id, host = name, "a timestamp service sent an answer that can't be trusted, so it wasn't used. It may sign with a new certificate, this server's clock may be wrong, or somebody may be changing its answers. Check with the service before you change anything");
                        moved |= self.failed(n, false);
                        wrong.push(n);
                        told.untrusted.push(name.clone());
                    }
                }
            }
            if wrong.len() == self.services.len() {
                break;
            }
            match waits.next() {
                Some(wait) if Instant::now() + *wait < end => {
                    tracing::info!(%id, "the timestamp service didn't answer; trying again");
                    tokio::time::sleep(*wait).await;
                }
                _ => break,
            }
        }
        if wrong.is_empty() {
            let all: Vec<_> = self.services.iter().map(|s| s.name.as_str()).collect();
            tracing::warn!(%id, host = all.join(", "), "the timestamp service didn't answer; check its address, and that this server can reach it");
            return (Err(Error::Backend), told);
        }
        (Err(Error::Certificate), told)
    }
    /// The usual order, with the ones that failed a short while ago last.
    fn order(&self) -> Vec<usize> {
        let now = Instant::now();
        let (usual, last): (Vec<_>, Vec<_>) = (0..self.services.len())
            .partition(|n| self.services[*n].state().is_none_or(|until| until <= now));
        [usual, last].concat()
    }
    /// Asks it last for a while. Says whether that's a change, so one outage is one line in the log and not one for each file.
    fn failed(&self, n: usize, away: bool) -> bool {
        if self.services.len() == 1 {
            return false;
        }
        let now = Instant::now();
        let before = self.services[n].set(Some(now + self.rest));
        let (host, seconds) = (&self.services[n].name, self.rest.as_secs());
        match before {
            None if away => {
                tracing::warn!(host, seconds, "this timestamp service didn't answer, so the others are asked first for a while. Check its address, and that this server can reach it");
            }
            None => tracing::warn!(
                host,
                seconds,
                "the other timestamp services are asked first for a while"
            ),
            Some(until) if until <= now => {
                tracing::info!(host, seconds, "this timestamp service still gives no good answer, so the others go on being asked first");
            }
            Some(_) => return false,
        }
        true
    }
    fn answered(&self, n: usize, moved: bool) {
        let host = &self.services[n].name;
        if self.services[n].set(None).is_some() {
            tracing::info!(
                host,
                "this timestamp service works again, and is asked in its usual place"
            );
        } else if moved {
            tracing::info!(host, "timestamps come from this service for now");
        }
    }
}
impl Service {
    fn state(&self) -> Option<Instant> {
        *self.last_until.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn set(&self, until: Option<Instant>) -> Option<Instant> {
        let mut state = self.last_until.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::replace(&mut state, until)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Clone, Copy)]
    enum Does {
        Answers,
        Refuses,
        Hangs,
        Lies,
    }
    use Does::*;
    fn services(count: usize) -> Services {
        let hosts: Vec<_> = (1..=count).map(|n| format!("tsa{n}.example")).collect();
        Services::named(&hosts)
    }
    /// Which services were asked, in order, how it ended, and how long it took.
    async fn run(
        all: &Services,
        does: &[Does],
    ) -> (Vec<usize>, Result<Vec<u8>, Error>, Stamped, u64) {
        let asked = RefCell::new(vec![]);
        let started = Instant::now();
        let (result, told) = all
            .each(Uuid::nil(), &all.waits, |n| {
                asked.borrow_mut().push(n + 1);
                let does = does[n];
                async move {
                    match does {
                        Answers => Ok(vec![1]),
                        Refuses => Err(Error::Backend),
                        Lies => Err(Error::Certificate),
                        // As long as the client waits.
                        Hangs => {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            Err(Error::Backend)
                        }
                    }
                }
            })
            .await;
        (
            asked.into_inner(),
            result,
            told,
            started.elapsed().as_secs(),
        )
    }
    #[tokio::test(start_paused = true)]
    async fn the_next_is_asked_at_once_and_the_first_comes_back_by_itself() {
        let two = services(2);
        let (asked, result, told, took) = run(&two, &[Hangs, Answers]).await;
        assert!(result.is_ok());
        assert_eq!((asked, took), (vec![1, 2], 5));
        assert_eq!(told.by.as_deref(), Some("tsa2.example"));
        assert!(told.untrusted.is_empty());
        // The next signature doesn't wait for the one that hangs.
        let (asked, _, _, took) = run(&two, &[Hangs, Answers]).await;
        assert_eq!((asked, took), (vec![2], 0));
        // If the other one is away meanwhile, the first is still asked.
        let (asked, result, ..) = run(&two, &[Answers, Refuses]).await;
        assert!(result.is_ok());
        assert_eq!(asked, [2, 1]);
        // It answered, so it's first again.
        assert_eq!(run(&two, &[Answers, Answers]).await.0, [1]);
        // And without that, after a few minutes.
        assert!(run(&two, &[Refuses, Answers]).await.1.is_ok());
        tokio::time::advance(REST - Duration::from_secs(1)).await;
        assert_eq!(run(&two, &[Answers, Answers]).await.0, [2]);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(run(&two, &[Answers, Answers]).await.0, [1]);
    }
    #[tokio::test(start_paused = true)]
    async fn a_wrong_answer_is_never_used_or_asked_for_again() {
        // Alone, it ends there, as it always has.
        let (asked, result, told, took) = run(&services(1), &[Lies]).await;
        assert!(matches!(result, Err(Error::Certificate)));
        assert_eq!((asked, took), (vec![1], 0));
        assert_eq!(
            (told.by, told.untrusted),
            (None, vec!["tsa1.example".into()])
        );
        let (asked, result, told, _) = run(&services(2), &[Lies, Answers]).await;
        assert!(result.is_ok());
        assert_eq!(asked, [1, 2]);
        assert_eq!(told.by.as_deref(), Some("tsa2.example"));
        assert_eq!(told.untrusted, ["tsa1.example"]);
        // Nobody else answers, so it fails for good. Only the one that's away is asked more than once.
        for (does, expected) in [
            ([Lies, Refuses], vec![1, 2, 2, 2, 2]),
            ([Refuses, Lies], vec![1, 2, 1, 1, 1]),
            ([Lies, Lies], vec![1, 2]),
        ] {
            let (asked, result, told, _) = run(&services(2), &does).await;
            assert!(matches!(result, Err(Error::Certificate)));
            assert_eq!(asked, expected);
            assert!(told.by.is_none() && !told.untrusted.is_empty());
        }
    }
    #[tokio::test(start_paused = true)]
    async fn nobody_waits_longer_because_there_are_more_of_them() {
        // One service is asked as often, and for as long, as before there could be several.
        let (asked, result, told, took) = run(&services(1), &[Hangs]).await;
        assert!(matches!(result, Err(Error::Backend)));
        assert_eq!((asked, took), (vec![1; 4], 43));
        assert_eq!(told, Stamped::default());
        assert_eq!(run(&services(1), &[Refuses]).await.3, 23);
        for count in 2..=MOST {
            let (asked, result, _, took) = run(&services(count), &[Hangs; MOST]).await;
            assert!(matches!(result, Err(Error::Backend)));
            assert!(took <= 45, "{count} took {took}");
            for n in 1..=count {
                assert!(asked.iter().filter(|a| **a == n).count() >= 2, "{asked:?}");
            }
        }
    }
    #[test]
    fn two_behind_one_gateway_can_be_told_apart() {
        let names = |hosts: &[&str]| {
            let hosts: Vec<_> = hosts.iter().map(ToString::to_string).collect();
            Services::named(&hosts).names()
        };
        assert_eq!(names(&["a"]), "a");
        assert_eq!(names(&["a", "b"]), serde_json::json!(["a", "b"]));
        assert_eq!(
            names(&["a", "b", "a"]),
            serde_json::json!(["a (service 1)", "b", "a (service 3)"])
        );
    }
}
