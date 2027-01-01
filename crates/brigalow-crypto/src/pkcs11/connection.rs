//! Keeps one logged-in session with an HSM, and opens another when it stops working. The decisions are here, without any
//! PKCS #11 calls, so they can be tested without an HSM.
use crate::{Error, Result};
use cryptoki::error::{Error as Pkcs11Error, RvError};
use std::{
    result::Result as Either,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Between the end of one try to connect and the next, for the whole process.
const BETWEEN_TRIES: Duration = Duration::from_secs(5);
/// After a login with an unclear answer, by how many there were in a row. One more than these, and Brigalow stops: it may have
/// been the PIN each time. Many HSMs lock an account after about ten wrong ones, so five leaves room for a person's mistakes.
/// An HSM that's still starting gets almost thirteen minutes.
const AFTER_UNCLEAR: [Duration; 4] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(2 * 60),
    Duration::from_secs(10 * 60),
];

/// What an error says about the session it came from.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Meaning {
    Lost,
    /// Libraries use these for a lost connection and for other things, so the HSM has to be asked.
    Unclear,
    /// The HSM answered. A new session wouldn't change that.
    Other,
}
pub(super) fn meaning(error: &Pkcs11Error) -> Meaning {
    let Pkcs11Error::Pkcs11(value, _) = error else {
        return Meaning::Other;
    };
    match value {
        RvError::SessionHandleInvalid
        | RvError::SessionClosed
        | RvError::DeviceRemoved
        | RvError::DeviceError
        | RvError::TokenNotPresent
        | RvError::TokenNotRecognized
        | RvError::SlotIdInvalid
        | RvError::UserNotLoggedIn
        | RvError::CryptokiNotInitialized
        // Only one thing at a time uses the session, so this was left over from a call that failed. It never clears.
        | RvError::OperationActive => Meaning::Lost,
        RvError::GeneralError
        | RvError::FunctionFailed
        | RvError::VendorDefined(_)
        | RvError::UnknownErrorCode(_) => Meaning::Unclear,
        _ => Meaning::Other,
    }
}

/// What to do after the HSM didn't accept a login.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Login {
    /// The library still counts this process as logged in, so no PIN was tried.
    Already,
    /// The library didn't even ask the HSM.
    Away,
    /// It may have been the PIN. Only a few of these in a row are safe.
    Unclear,
    /// Another try could lock the account.
    Stop,
}
/// A maker's own code could mean anything, a wrong PIN too, so it stops. Errors that mean a lost connection anywhere else are
/// unclear here: the PIN was sent, and a library may close the session after it was refused.
pub(super) fn after_login(error: &Pkcs11Error) -> Login {
    match error {
        Pkcs11Error::Pkcs11(RvError::UserAlreadyLoggedIn, _) => Login::Already,
        Pkcs11Error::Pkcs11(RvError::SlotIdInvalid | RvError::CryptokiNotInitialized, _) => {
            Login::Away
        }
        Pkcs11Error::Pkcs11(
            RvError::GeneralError
            | RvError::FunctionFailed
            | RvError::DeviceError
            | RvError::DeviceRemoved
            | RvError::SessionClosed
            | RvError::SessionHandleInvalid
            | RvError::TokenNotPresent
            | RvError::TokenNotRecognized
            | RvError::HostMemory
            | RvError::DeviceMemory,
            _,
        ) => Login::Unclear,
        _ => Login::Stop,
    }
}
/// The name of the error and of the call, for the log. Neither can hold a PIN.
pub(super) fn said(error: &Pkcs11Error) -> String {
    match error {
        Pkcs11Error::Pkcs11(value, function) => format!("{value:?} from {function:?}"),
        _ => "an answer that isn't in the standard".into(),
    }
}

/// Why something that used the session didn't work.
#[derive(Debug)]
pub(super) enum Fault {
    Lost(String),
    /// Lost if the HSM doesn't answer a simple question now. Otherwise it's this error.
    Unclear(String, Error),
    Other(Error),
}
impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}
impl From<Pkcs11Error> for Fault {
    fn from(error: Pkcs11Error) -> Self {
        match meaning(&error) {
            Meaning::Lost => Self::Lost(said(&error)),
            Meaning::Unclear => Self::Unclear(said(&error), Error::Backend),
            Meaning::Other => Self::Other(Error::Backend),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Try {
    /// When the server starts. Nothing is overlooked.
    First,
    /// A new session, with the library as it is.
    Session,
    /// The library is ended and started first.
    Library,
}
pub(super) struct Opened<S> {
    pub session: S,
    /// False if the library still counted this process as logged in, so the HSM wasn't asked about the PIN.
    pub pin_accepted: bool,
}
pub(super) enum Failure {
    /// The HSM refused the PIN, or answered with something that can't be tried again.
    Pin(String),
    /// The HSM was sent the PIN, and its answer doesn't say whether that was the problem.
    Unclear(String),
    /// No PIN was sent.
    Away(String),
}
/// What a quick look at the session says.
pub(super) enum Look {
    Fine,
    /// The session is there, and the HSM reports a fault of its own.
    Faulty,
    Gone(String),
}
/// The calls to the HSM itself. All of them are made while the lock in `Connection` is held.
pub(super) trait Hardware: Send + Sync + 'static {
    type Session: Send + 'static;
    fn connect(&self, how: Try) -> Either<Opened<Self::Session>, Failure>;
    /// Asks the HSM for something harmless.
    fn answers(&self, session: &Self::Session) -> bool;
    fn look(&self, session: &Self::Session) -> Look;
}

struct State<S> {
    session: Option<S>,
    /// When the last try to connect again ended.
    tried: Option<Instant>,
    /// How long to wait after that.
    wait: Duration,
    /// Logins with an unclear answer since the HSM last accepted the PIN. Only that clears it, because it's also what clears
    /// the HSM's own count. Losing the connection in between says nothing about the PIN, so it changes nothing.
    unclear: usize,
    /// Nothing has been signed or made since the last try. If this is still so at the next one, a new session wasn't enough,
    /// and the library is restarted too. Some need that: Thales says so for its Luna HSMs after every one of them was away.
    unproven: bool,
    /// The HSM refused the PIN, or may have done so too often. Nothing but a restart clears this.
    refused: bool,
    /// What the log last said about a try, so a long outage doesn't fill it.
    said: Option<String>,
}
pub(super) struct Connection<H: Hardware> {
    hardware: H,
    between: Duration,
    state: Mutex<State<H::Session>>,
}
/// The session was lost, and has been let go of.
struct Gone;

impl<H: Hardware> Connection<H> {
    /// Connects once, or fails.
    pub fn open(hardware: H) -> Result<Arc<Self>> {
        Self::with(hardware, BETWEEN_TRIES)
    }
    fn with(hardware: H, between: Duration) -> Result<Arc<Self>> {
        let opened = hardware.connect(Try::First).map_err(|_| Error::Backend)?;
        Ok(Arc::new(Self {
            hardware,
            between,
            state: Mutex::new(State {
                session: Some(opened.session),
                tried: None,
                wait: between,
                unclear: 0,
                unproven: false,
                refused: false,
                said: None,
            }),
        }))
    }
    /// For work that can be done twice without harm: reading, or setting something to the same value.
    pub fn repeat<T>(&self, work: impl Fn(&H::Session) -> Either<T, Fault>) -> Result<T> {
        let mut state = self.state.lock().map_err(|_| Error::Backend)?;
        self.prepared(&mut state, work)
    }
    /// For work that mustn't be done twice. `prepare` can be, so it finds out whether the session still works, and a lost one
    /// is replaced then. If the connection is lost during `work`, the HSM may have done it, and only the answer is missing. So
    /// this fails, and whoever asked decides: an upload waits for its turn, and a build asks again.
    pub fn once<A, T>(
        &self,
        prepare: impl Fn(&H::Session) -> Either<A, Fault>,
        work: impl FnOnce(&H::Session, A) -> Either<T, Fault>,
    ) -> Result<T> {
        let mut state = self.state.lock().map_err(|_| Error::Backend)?;
        let found = self.prepared(&mut state, prepare)?;
        let done = self
            .attempt(&mut state, |session| work(session, found))
            .unwrap_or(Err(Error::Backend))?;
        state.unproven = false;
        Ok(done)
    }
    /// Whether the HSM can be used, without ever waiting for it: a stuck library can hold the lock for a long time. If the
    /// session is gone, another thread connects again, and a later check sees the result.
    pub fn healthy(self: &Arc<Self>) -> bool {
        let Ok(mut state) = self.state.try_lock() else {
            return false;
        };
        match state.session.as_ref().map(|s| self.hardware.look(s)) {
            Some(Look::Fine) => return true,
            Some(Look::Faulty) => return false,
            Some(Look::Gone(said)) => self.let_go(&mut state, &said),
            None => {}
        }
        let due = self.due(&state);
        drop(state);
        if due {
            let connection = self.clone();
            let work = move || {
                // If something else has the lock, it connects by itself.
                if let Ok(mut state) = connection.state.try_lock() {
                    if state.session.is_none() {
                        let _ = connection.connect(&mut state);
                    }
                }
            };
            let _ = std::thread::Builder::new().name("hsm".into()).spawn(work);
        }
        false
    }

    fn prepared<T>(
        &self,
        state: &mut State<H::Session>,
        work: impl Fn(&H::Session) -> Either<T, Fault>,
    ) -> Result<T> {
        if state.session.is_some() {
            if let Ok(done) = self.attempt(state, &work) {
                return done;
            }
        }
        self.connect(state)?;
        self.attempt(state, &work).unwrap_or(Err(Error::Backend))
    }
    fn attempt<T>(
        &self,
        state: &mut State<H::Session>,
        work: impl FnOnce(&H::Session) -> Either<T, Fault>,
    ) -> Either<Result<T>, Gone> {
        let Some(session) = &state.session else {
            return Err(Gone);
        };
        let said = match work(session) {
            Ok(done) => return Ok(Ok(done)),
            Err(Fault::Other(e)) => return Ok(Err(e)),
            Err(Fault::Unclear(_, e)) if self.hardware.answers(session) => return Ok(Err(e)),
            Err(Fault::Lost(said) | Fault::Unclear(said, _)) => said,
        };
        self.let_go(state, &said);
        Err(Gone)
    }
    /// Closes the old session before there's a new one. A library can give a new session the old one's number, and closing
    /// the old one later would close the new one.
    fn let_go(&self, state: &mut State<H::Session>, said: &str) {
        state.session = None;
        tracing::warn!(
            hsm_said = said,
            "the connection to the HSM was lost; Brigalow connects again by itself"
        );
    }
    fn due(&self, state: &State<H::Session>) -> bool {
        !state.refused && state.tried.is_none_or(|at| at.elapsed() >= state.wait)
    }
    fn connect(&self, state: &mut State<H::Session>) -> Result<()> {
        if !self.due(state) {
            return Err(Error::Backend);
        }
        let how = match state.unproven {
            true => Try::Library,
            false => Try::Session,
        };
        state.unproven = true;
        let result = self.hardware.connect(how);
        // From the end: a try can take a minute when the network is gone.
        state.tried = Some(Instant::now());
        state.wait = self.between;
        match result {
            Ok(opened) => {
                state.session = Some(opened.session);
                if opened.pin_accepted {
                    state.unclear = 0;
                }
                state.said = None;
                tracing::info!("connected to the HSM again");
                Ok(())
            }
            Err(Failure::Pin(said)) => {
                state.refused = true;
                tracing::error!(
                    hsm_said = said,
                    "the HSM didn't accept the login, so Brigalow has stopped trying, because more tries could lock the account; nothing can be signed until somebody checks the PIN and restarts Brigalow"
                );
                Err(Error::Backend)
            }
            Err(Failure::Unclear(said)) => {
                // Each one is logged, because there can only be a few.
                state.said = None;
                state.unclear += 1;
                let logins = state.unclear;
                match AFTER_UNCLEAR.get(logins - 1) {
                    Some(wait) => {
                        state.wait = *wait;
                        tracing::warn!(
                            hsm_said = said,
                            logins,
                            wait_seconds = wait.as_secs(),
                            "the HSM didn't accept the login and didn't say why; Brigalow waits before it tries again"
                        );
                    }
                    None => {
                        state.refused = true;
                        tracing::error!(
                            hsm_said = said,
                            logins,
                            "the HSM didn't accept several logins in a row and didn't say why, so Brigalow has stopped trying in case it's the PIN, because more tries could lock the account; nothing can be signed until somebody checks the HSM and the PIN and restarts Brigalow"
                        );
                    }
                }
                Err(Error::Backend)
            }
            Err(Failure::Away(said)) => {
                if state.said.as_ref() != Some(&said) {
                    tracing::warn!(
                        hsm_said = said,
                        "can't connect to the HSM; Brigalow keeps trying"
                    );
                    state.said = Some(said);
                }
                Err(Error::Backend)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptoki::context::Function;
    use std::{
        collections::VecDeque,
        sync::{
            atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
            mpsc,
        },
    };

    const HOUR: Duration = Duration::from_secs(3600);
    /// How a try ends. One that works says whether the HSM accepted the PIN.
    type End = Either<bool, Failure>;
    /// A session is the number of the try that made it.
    #[derive(Default)]
    struct Pretend {
        tries: Mutex<Vec<Try>>,
        /// How the next tries end. After that, they work.
        ends: Mutex<VecDeque<End>>,
        answers: AtomicBool,
        gone: AtomicBool,
        busy: AtomicUsize,
        slow: Duration,
        stuck: Option<Mutex<mpsc::Receiver<()>>>,
    }
    impl Hardware for Arc<Pretend> {
        type Session = usize;
        fn connect(&self, how: Try) -> Either<Opened<usize>, Failure> {
            assert_eq!(self.busy.fetch_add(1, SeqCst), 0, "two tries at once");
            let number = {
                let mut tries = self.tries.lock().unwrap();
                tries.push(how);
                tries.len()
            };
            if how != Try::First {
                std::thread::sleep(self.slow);
                if let Some(stuck) = &self.stuck {
                    let _ = stuck.lock().unwrap().recv();
                }
            }
            self.busy.fetch_sub(1, SeqCst);
            // What's in `ends` is for later: with a failure at the start, there's no server.
            let end = match how {
                Try::First => None,
                _ => self.ends.lock().unwrap().pop_front(),
            };
            let pin_accepted = end.unwrap_or(Ok(true))?;
            self.gone.store(false, SeqCst);
            Ok(Opened {
                session: number,
                pin_accepted,
            })
        }
        fn answers(&self, _: &usize) -> bool {
            self.answers.load(SeqCst)
        }
        fn look(&self, _: &usize) -> Look {
            match self.gone.load(SeqCst) {
                true => Look::Gone("test".into()),
                false => Look::Fine,
            }
        }
    }
    type Pretended = (Arc<Pretend>, Arc<Connection<Arc<Pretend>>>);
    fn open(pretend: Pretend, between: Duration) -> Pretended {
        let pretend = Arc::new(pretend);
        let connection = Connection::with(pretend.clone(), between).ok().unwrap();
        (pretend, connection)
    }
    fn tries(pretend: &Pretend) -> Vec<Try> {
        pretend.tries.lock().unwrap()[1..].to_vec()
    }
    fn lost<T>() -> Either<T, Fault> {
        Err(Fault::Lost("test".into()))
    }
    fn only_first_is_lost(session: &usize) -> Either<usize, Fault> {
        match session {
            1 => lost(),
            n => Ok(*n),
        }
    }
    fn until(what: &str, done: impl Fn() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(20), "{what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn at_key_12_which_errors_mean_a_lost_connection() {
        use RvError as E;
        let of = |value| meaning(&Pkcs11Error::Pkcs11(value, Function::Sign));
        for value in [
            E::SessionHandleInvalid,
            E::SessionClosed,
            E::DeviceRemoved,
            E::DeviceError,
            E::TokenNotPresent,
            E::TokenNotRecognized,
            E::SlotIdInvalid,
            E::UserNotLoggedIn,
            E::CryptokiNotInitialized,
            E::OperationActive,
        ] {
            assert_eq!(of(value), Meaning::Lost, "{value:?}");
        }
        for value in [E::GeneralError, E::FunctionFailed, E::VendorDefined(1)] {
            assert_eq!(of(value), Meaning::Unclear, "{value:?}");
        }
        for value in [
            E::KeyFunctionNotPermitted,
            E::KeyHandleInvalid,
            E::KeyTypeInconsistent,
            E::ObjectHandleInvalid,
            E::AttributeTypeInvalid,
            E::AttributeValueInvalid,
            E::AttributeReadOnly,
            E::AttributeSensitive,
            E::ActionProhibited,
            E::MechanismInvalid,
            E::TemplateInconsistent,
            E::DataLenRange,
            E::DeviceMemory,
        ] {
            assert_eq!(of(value), Meaning::Other, "{value:?}");
        }
        assert_eq!(meaning(&Pkcs11Error::InvalidValue), Meaning::Other);
    }
    #[test]
    fn at_key_12_which_refused_logins_are_tried_again() {
        use RvError as E;
        let of = |value| after_login(&Pkcs11Error::Pkcs11(value, Function::Login));
        for value in [
            E::PinIncorrect,
            E::PinLocked,
            E::PinExpired,
            E::PinInvalid,
            E::PinLenRange,
            E::UserPinNotInitialized,
            E::UserTypeInvalid,
            // Nobody but the maker knows what these mean.
            E::VendorDefined(1),
            E::UnknownErrorCode(1),
            E::ArgumentsBad,
        ] {
            assert_eq!(of(value), Login::Stop, "{value:?}");
        }
        for value in [E::SlotIdInvalid, E::CryptokiNotInitialized] {
            assert_eq!(of(value), Login::Away, "{value:?}");
        }
        for value in [
            E::GeneralError,
            E::FunctionFailed,
            E::DeviceError,
            E::HostMemory,
            E::DeviceMemory,
            // The PIN was sent, and then the connection went. That can be how a library says that it was wrong.
            E::DeviceRemoved,
            E::TokenNotPresent,
            E::TokenNotRecognized,
            E::SessionHandleInvalid,
            E::SessionClosed,
        ] {
            assert_eq!(of(value), Login::Unclear, "{value:?}");
        }
        assert_eq!(of(E::UserAlreadyLoggedIn), Login::Already);
        assert_eq!(after_login(&Pkcs11Error::PinNotSet), Login::Stop);
    }
    #[test]
    fn at_key_12_a_lost_session_is_replaced_by_the_next_use() {
        let (pretend, connection) = open(Pretend::default(), HOUR);
        assert_eq!(connection.repeat(only_first_is_lost).unwrap(), 2);
        assert_eq!(tries(&pretend), [Try::Session]);
        // The new one is kept.
        assert_eq!(connection.repeat(|s| Ok(*s)).unwrap(), 2);
        let signed = connection.once(only_first_is_lost, |s, found| Ok((*s, found)));
        assert_eq!(signed.unwrap(), (2, 2));
        assert_eq!(tries(&pretend).len(), 1);
    }
    #[test]
    fn at_key_12_a_signature_is_never_asked_for_twice() {
        let (pretend, connection) = open(Pretend::default(), Duration::ZERO);
        let asked = AtomicUsize::new(0);
        let sign = |works: bool| {
            connection.once(
                |_| Ok(()),
                |_, ()| {
                    asked.fetch_add(1, SeqCst);
                    if works {
                        Ok(())
                    } else {
                        lost()
                    }
                },
            )
        };
        assert!(matches!(sign(false), Err(Error::Backend)));
        assert_eq!((asked.load(SeqCst), tries(&pretend).len()), (1, 0));
        // Whoever asks next gets a new session.
        sign(true).unwrap();
        assert_eq!((asked.load(SeqCst), tries(&pretend).len()), (2, 1));
    }
    #[test]
    fn at_key_12_other_errors_dont_log_in_again() {
        let (pretend, connection) = open(Pretend::default(), Duration::ZERO);
        let missing = connection.repeat(|_| Err::<(), _>(Error::Unavailable.into()));
        assert!(matches!(missing, Err(Error::Unavailable)));
        // An unclear error counts as lost only if the HSM doesn't answer.
        let unclear = |s: &usize| match s {
            1 => Err(Fault::Unclear("test".into(), Error::Unavailable)),
            n => Ok(*n),
        };
        pretend.answers.store(true, SeqCst);
        assert!(matches!(
            connection.repeat(unclear),
            Err(Error::Unavailable)
        ));
        assert!(tries(&pretend).is_empty());
        pretend.answers.store(false, SeqCst);
        assert_eq!(connection.repeat(unclear).unwrap(), 2);
    }
    #[test]
    fn at_key_12_a_refused_pin_is_tried_once() {
        let pretend = Pretend {
            ends: Mutex::new([Err(Failure::Pin("PinIncorrect".into()))].into()),
            ..Default::default()
        };
        let (pretend, connection) = open(pretend, Duration::ZERO);
        for _ in 0..20 {
            let used = connection.repeat(only_first_is_lost);
            assert!(matches!(used, Err(Error::Backend)));
            let signed = connection.once(only_first_is_lost, |_, _| Ok(()));
            assert!(matches!(signed, Err(Error::Backend)));
            assert!(!connection.healthy());
        }
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(tries(&pretend).len(), 1);
    }
    fn unclear() -> End {
        Err(Failure::Unclear("GeneralError".into()))
    }
    /// Loses the session, skips the wait, and uses the connection twice. Only the first use tries to connect, because the second
    /// comes too early. Returns how many seconds the next try has to wait.
    fn next(pretend: &Pretend, connection: &Arc<Connection<Arc<Pretend>>>) -> u64 {
        let before = tries(pretend).len();
        let mut state = connection.state.lock().unwrap();
        (state.session, state.tried) = (None, None);
        drop(state);
        let worked = connection.repeat(|_| Ok(())).is_ok();
        assert_eq!(connection.repeat(|_| Ok(())).is_ok(), worked);
        assert_eq!(tries(pretend).len(), before + 1);
        let state = connection.state.lock().unwrap();
        state.wait.as_secs()
    }
    /// However long it waits, it doesn't try again.
    fn stopped(pretend: &Pretend, connection: &Arc<Connection<Arc<Pretend>>>) -> bool {
        let before = tries(pretend).len();
        connection.state.lock().unwrap().tried = None;
        let failed = connection.repeat(|_| Ok(())).is_err() && !connection.healthy();
        std::thread::sleep(Duration::from_millis(50));
        failed && tries(pretend).len() == before
    }
    #[test]
    fn at_key_12_five_unclear_logins_in_a_row_are_the_last() {
        let (pretend, connection) = open(Pretend::default(), BETWEEN_TRIES);
        let end = |ends: Vec<End>| pretend.ends.lock().unwrap().extend(ends);
        end((0..5).map(|_| unclear()).collect());
        let waits: Vec<_> = (0..4).map(|_| next(&pretend, &connection)).collect();
        assert_eq!(waits, [5, 30, 120, 600]);
        next(&pretend, &connection);
        assert!(stopped(&pretend, &connection));
    }
    #[test]
    fn at_key_12_only_an_accepted_pin_clears_the_unclear_logins() {
        let away = || Err(Failure::Away("TokenNotPresent".into()));
        let (pretend, connection) = open(Pretend::default(), BETWEEN_TRIES);
        let end = |ends: Vec<End>| pretend.ends.lock().unwrap().extend(ends);
        let waits = |n| -> Vec<u64> { (0..n).map(|_| next(&pretend, &connection)).collect() };
        // The PIN is right after all, so the count starts again.
        end(vec![unclear(), unclear(), unclear(), unclear(), Ok(true)]);
        assert_eq!(waits(5), [5, 30, 120, 600, 5]);
        // A lost connection doesn't count, however often. It doesn't clear the count either, and neither does a session that
        // opened without the PIN.
        end(vec![unclear(), unclear()]);
        end((0..20).map(|_| away()).collect());
        end(vec![Ok(false), unclear(), unclear()]);
        assert_eq!(waits(2), [5, 30]);
        assert_eq!(waits(21), [5; 21]);
        assert_eq!(waits(2), [120, 600]);
        end(vec![unclear()]);
        waits(1);
        assert!(stopped(&pretend, &connection));
    }
    #[test]
    fn at_key_12_tries_are_apart_and_one_at_a_time() {
        let away = || Err(Failure::Away("TokenNotPresent".into()));
        let slow = Duration::from_millis(50);
        let (pretend, connection) = open(
            Pretend {
                slow,
                ..Default::default()
            },
            HOUR,
        );
        pretend.ends.lock().unwrap().push_back(away());
        std::thread::scope(|all| {
            for _ in 0..8 {
                all.spawn(|| assert!(connection.repeat(only_first_is_lost).is_err()));
                all.spawn(|| connection.healthy());
            }
        });
        assert_eq!(tries(&pretend).len(), 1);

        // When it's time, the next use tries again, and it carries on until the HSM is back.
        let (pretend, connection) = open(Pretend::default(), Duration::ZERO);
        pretend.ends.lock().unwrap().extend([away(), away()]);
        assert!(connection.repeat(only_first_is_lost).is_err());
        assert!(connection.repeat(only_first_is_lost).is_err());
        assert_eq!(connection.repeat(only_first_is_lost).unwrap(), 4);
    }
    #[test]
    fn at_key_12_the_library_is_restarted_if_a_new_session_isnt_enough() {
        let (pretend, connection) = open(Pretend::default(), Duration::ZERO);
        let sign = |lost_until: usize| {
            connection.once(
                |_| Ok(()),
                |s, ()| match *s <= lost_until {
                    true => lost(),
                    false => Ok(()),
                },
            )
        };
        // Reading works in the second session and signing doesn't, so that session proved nothing.
        assert!(sign(2).is_err());
        assert!(sign(2).is_err());
        connection.repeat(|_| Ok(())).unwrap();
        sign(2).unwrap();
        assert_eq!(tries(&pretend), [Try::Session, Try::Library]);
        // It has signed since, so next time a session comes first again.
        assert!(sign(3).is_err());
        sign(3).unwrap();
        assert_eq!(tries(&pretend).last(), Some(&Try::Session));
    }
    #[test]
    fn at_key_12_the_health_check_never_waits_and_recovery_needs_nobody() {
        let (free, stuck) = mpsc::channel();
        let pretend = Pretend {
            stuck: Some(Mutex::new(stuck)),
            ..Default::default()
        };
        let (pretend, connection) = open(pretend, Duration::ZERO);
        assert!(connection.healthy());
        pretend.gone.store(true, SeqCst);
        let start = Instant::now();
        assert!(!connection.healthy());
        until("nothing connects again", || tries(&pretend).len() == 1);
        // The library hangs now. Checks still answer, and none of them starts another try.
        for _ in 0..50 {
            assert!(!connection.healthy());
        }
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(tries(&pretend).len(), 1);
        free.send(()).unwrap();
        until("it doesn't recover", || connection.healthy());
        assert_eq!(tries(&pretend).len(), 1);
    }
}
