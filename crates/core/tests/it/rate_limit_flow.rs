use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use doorman_core::audit::{Actor, AuditEventKind};
use doorman_core::client_ip::ClientIp;
use doorman_core::destructive::DestructiveAction;
use doorman_core::encoding::hex;
use doorman_core::error::{Error, StorageError, StorageResult};
use doorman_core::memory::InMemoryRateLimiter;
use doorman_core::passkey::MAX_CREDENTIAL_ID_LEN;
use doorman_core::rate_limit::{
    RateLimit, RateLimitDecision, RateLimitKey, RateLimitPolicy, RateLimiter, RateLimiting,
    RateLimits,
};
use doorman_core::session::{RequestTransport, ResolvedSession, SessionContext};
use doorman_core::storage::{SessionId, UserId};
use doorman_test_support::{CLIENT_IP, request_context};
use sha2::{Digest, Sha256};
use webauthn_rs_proto::PublicKeyCredential;

use crate::common::{
    Harness, authenticator, kinds, make_user, provision_user, register_passkey, session_for,
};

const EMAIL: &str = "alice@example.com";

fn subject_hash(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

#[derive(Default)]
struct Recording {
    armed: AtomicBool,
    limited: Option<usize>,
    failing: bool,
    charged: Mutex<Vec<String>>,
}

impl Recording {
    fn limiting(charge: usize) -> Self {
        Self {
            limited: Some(charge),
            ..Self::default()
        }
    }

    fn failing() -> Self {
        Self {
            failing: true,
            ..Self::default()
        }
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    fn charged(&self) -> Vec<String> {
        self.charged.lock().expect("lock").clone()
    }
}

#[async_trait]
impl RateLimiter for Recording {
    async fn check_and_charge(
        &self,
        key: &RateLimitKey,
        _policy: RateLimitPolicy,
    ) -> StorageResult<RateLimitDecision> {
        // Unarmed, it lets a step's setup through without counting it.
        if !self.armed.load(Ordering::SeqCst) {
            return Ok(RateLimitDecision::Allowed);
        }
        if self.failing {
            return Err(StorageError::msg("limiter unavailable"));
        }
        let mut charged = self.charged.lock().expect("lock");
        charged.push(key.as_str().to_owned());
        if self.limited == Some(charged.len() - 1) {
            return Ok(RateLimitDecision::Limited {
                retry_after: Duration::from_secs(5),
            });
        }
        Ok(RateLimitDecision::Allowed)
    }
}

#[derive(Debug, Clone, Copy)]
enum Step {
    LoginStart,
    LoginFinish,
    SignupRequest,
    RecoveryRequest,
    EmailChangeRequest,
}

enum Prepared {
    LoginStart,
    LoginFinish {
        challenge_id: String,
        assertion: Box<PublicKeyCredential>,
    },
    SignupRequest,
    RecoveryRequest,
    EmailChangeRequest {
        session: Box<ResolvedSession>,
        user_id: UserId,
    },
}

impl Prepared {
    async fn run(self, h: &Harness, context: SessionContext) -> Result<(), Error> {
        match self {
            Self::LoginStart => h.passkey.start_authentication(context).await.map(drop),
            Self::LoginFinish {
                challenge_id,
                assertion,
            } => h
                .passkey
                .finish_authentication(&challenge_id, &assertion, RequestTransport::Cookie, context)
                .await
                .map(drop),
            Self::SignupRequest => h.signup.request_signup(EMAIL, None, context).await,
            Self::RecoveryRequest => h.recovery.request_recovery(EMAIL, context).await,
            Self::EmailChangeRequest { session, .. } => h
                .session_manager
                .perform(
                    &session,
                    DestructiveAction::RequestEmailChange {
                        new_email: "new@example.com".into(),
                    },
                    None,
                    context,
                )
                .await
                .map(drop),
        }
    }
}

impl Step {
    const ALL: [Step; 5] = [
        Self::LoginStart,
        Self::LoginFinish,
        Self::SignupRequest,
        Self::RecoveryRequest,
        Self::EmailChangeRequest,
    ];

    async fn prepare(self, h: &Harness) -> Prepared {
        match self {
            Self::LoginStart => Prepared::LoginStart,
            Self::LoginFinish => {
                let user = make_user(h, EMAIL).await;
                let mut wa = authenticator();
                let passkey = register_passkey(h, user.id, &mut wa, None).await;
                let (challenge_id, options) = h
                    .passkey
                    .start_authentication(request_context())
                    .await
                    .expect("start login");
                let assertion = wa.do_authentication(options, &passkey.credential_id);
                Prepared::LoginFinish {
                    challenge_id,
                    assertion: Box::new(assertion),
                }
            }
            Self::SignupRequest => Prepared::SignupRequest,
            Self::RecoveryRequest => Prepared::RecoveryRequest,
            Self::EmailChangeRequest => {
                let user = provision_user(h, EMAIL).await;
                let session = session_for(h, &user).await;
                Prepared::EmailChangeRequest {
                    session: Box::new(session),
                    user_id: user.id,
                }
            }
        }
    }

    fn charges(self, ip: &str, subject: &str) -> Vec<(RateLimit, String)> {
        match self {
            Self::LoginStart => vec![(
                RateLimit::LoginStartPerIp,
                format!("login_start_per_ip:{ip}"),
            )],
            Self::LoginFinish => vec![
                (
                    RateLimit::LoginFinishPerIp,
                    format!("login_finish_per_ip:{ip}"),
                ),
                (
                    RateLimit::LoginFinishPerPasskey,
                    format!("login_finish_per_passkey:{subject}"),
                ),
            ],
            Self::SignupRequest => {
                let email = subject_hash(EMAIL.as_bytes());
                vec![
                    (
                        RateLimit::SignupRequestPerIp,
                        format!("signup_request_per_ip:{ip}"),
                    ),
                    (
                        RateLimit::SignupRequestPerEmailPerIp,
                        format!("signup_request_per_email_per_ip:{email}:{ip}"),
                    ),
                    (
                        RateLimit::SignupRequestPerEmail,
                        format!("signup_request_per_email:{email}"),
                    ),
                ]
            }
            Self::RecoveryRequest => {
                let email = subject_hash(EMAIL.as_bytes());
                vec![
                    (
                        RateLimit::RecoveryRequestPerIp,
                        format!("recovery_request_per_ip:{ip}"),
                    ),
                    (
                        RateLimit::RecoveryRequestPerEmailPerIp,
                        format!("recovery_request_per_email_per_ip:{email}:{ip}"),
                    ),
                    (
                        RateLimit::RecoveryRequestPerEmailPerIpDaily,
                        format!("recovery_request_per_email_per_ip_daily:{email}:{ip}"),
                    ),
                    (
                        RateLimit::RecoveryRequestPerEmailDaily,
                        format!("recovery_request_per_email_daily:{email}"),
                    ),
                    (
                        RateLimit::RecoveryRequestGlobal,
                        "recovery_request_global".to_owned(),
                    ),
                ]
            }
            Self::EmailChangeRequest => vec![
                (
                    RateLimit::EmailChangeRequestPerIp,
                    format!("email_change_request_per_ip:{ip}"),
                ),
                (
                    RateLimit::EmailChangeRequestPerUser,
                    format!("email_change_request_per_user:{subject}"),
                ),
            ],
        }
    }
}

fn every_limit_on() -> RateLimits {
    RateLimits {
        recovery_request_global: Some(RateLimitPolicy::new(100, Duration::from_secs(60))),
        ..RateLimits::default()
    }
}

struct Outcome {
    result: Result<(), Error>,
    charges: Vec<(RateLimit, String)>,
    charged: Vec<String>,
    audited: Vec<AuditEventKind>,
    actors: Vec<Actor>,
    session_id: Option<SessionId>,
    emails_sent: usize,
}

async fn take(step: Step, limiter: Recording, limits: RateLimits) -> Outcome {
    take_from(step, limiter, limits, request_context(), CLIENT_IP).await
}

async fn take_from(
    step: Step,
    limiter: Recording,
    limits: RateLimits,
    context: SessionContext,
    expected_ip_key: &str,
) -> Outcome {
    let limiter = Arc::new(limiter);
    let h = Harness::builder()
        .rate_limiting(RateLimiting::Enforced {
            limiter: limiter.clone(),
            limits,
        })
        .build();
    let prepared = step.prepare(&h).await;
    let subject = match &prepared {
        Prepared::LoginFinish { assertion, .. } => subject_hash(assertion.raw_id.as_ref()),
        Prepared::EmailChangeRequest { user_id, .. } => user_id.to_string(),
        _ => String::new(),
    };
    let session_id = match &prepared {
        Prepared::EmailChangeRequest { session, .. } => Some(session.id),
        _ => None,
    };
    let audited_before = h.audit.events().len();
    let mail_before = h.email.sent().len();
    limiter.arm();

    let result = prepared.run(&h, context).await;
    h.drain().await;

    let events = h.audit.events();
    let new_events = &events[audited_before..];
    Outcome {
        result,
        charges: step.charges(expected_ip_key, &subject),
        charged: limiter.charged(),
        audited: kinds(new_events),
        actors: new_events.iter().map(|e| e.actor.clone()).collect(),
        session_id,
        emails_sent: h.email.sent().len() - mail_before,
    }
}

fn audits_a_rate_limit(audited: &[AuditEventKind]) -> bool {
    audited
        .iter()
        .any(|kind| matches!(kind, AuditEventKind::RateLimited { .. }))
}

#[tokio::test]
async fn every_step_charges_its_rate_limits_in_order() {
    for step in Step::ALL {
        let outcome = take(step, Recording::default(), every_limit_on()).await;

        let keys: Vec<_> = outcome.charges.into_iter().map(|(_, key)| key).collect();
        assert_eq!(outcome.charged, keys, "{step:?}");
        assert!(!audits_a_rate_limit(&outcome.audited), "{step:?}");
    }
}

#[tokio::test]
async fn a_hit_rate_limit_refuses_the_step_audits_it_and_charges_nothing_after_it() {
    for step in Step::ALL {
        for hit in 0..step.charges(CLIENT_IP, "").len() {
            let outcome = take(step, Recording::limiting(hit), every_limit_on()).await;

            let (limit, _) = &outcome.charges[hit];
            assert!(
                matches!(outcome.result, Err(Error::RateLimited { retry_after }) if retry_after.as_secs() == 5),
                "{step:?} at {limit:?}: {:?}",
                outcome.result,
            );
            let keys: Vec<_> = outcome.charges[..=hit]
                .iter()
                .map(|(_, key)| key.clone())
                .collect();
            assert_eq!(outcome.charged, keys, "{step:?} at {limit:?}");
            assert_eq!(
                outcome.audited,
                [AuditEventKind::RateLimited { limit: *limit }],
                "{step:?} at {limit:?}",
            );
            assert_eq!(
                outcome.emails_sent, 0,
                "{step:?} at {limit:?}: no email sent"
            );
            match outcome.session_id {
                Some(id) => assert!(
                    matches!(outcome.actors[0], Actor::Session { session_id, .. } if session_id == id),
                    "{step:?} at {limit:?}: expected session actor, got {:?}",
                    outcome.actors[0],
                ),
                None => assert!(
                    matches!(outcome.actors[0], Actor::Subject { .. }),
                    "{step:?} at {limit:?}: expected subject actor, got {:?}",
                    outcome.actors[0],
                ),
            }
        }
    }
}

#[tokio::test]
async fn a_turned_off_rate_limit_is_never_charged() {
    for step in Step::ALL {
        let outcome = take(step, Recording::default(), RateLimits::disabled()).await;

        assert!(
            outcome.charged.is_empty(),
            "{step:?}: {:?}",
            outcome.charged
        );
    }
}

#[tokio::test]
async fn a_failing_limiter_refuses_the_step_without_auditing_a_rate_limit() {
    for step in Step::ALL {
        let outcome = take(step, Recording::failing(), every_limit_on()).await;

        assert!(
            matches!(outcome.result, Err(Error::Storage(_))),
            "{step:?}: {:?}",
            outcome.result,
        );
        assert!(!audits_a_rate_limit(&outcome.audited), "{step:?}");
    }
}

fn actor_ip(actor: &Actor) -> Option<ClientIp> {
    match actor {
        Actor::Session { ip, .. } | Actor::Subject { ip, .. } => Some(*ip),
        Actor::Operator(_) => None,
    }
}

#[tokio::test]
async fn every_step_charges_ipv6_per_ip_limits_by_slash_64_while_auditing_the_full_address() {
    let full_ip: ClientIp = "2001:db8:abcd:1234::cafe".parse().expect("ipv6");
    let expected_network = "2001:db8:abcd:1234::/64";

    for step in Step::ALL {
        let outcome = take_from(
            step,
            Recording::limiting(0),
            every_limit_on(),
            SessionContext::new(full_ip, None),
            expected_network,
        )
        .await;

        let (_, expected_key) = &outcome.charges[0];
        assert_eq!(
            outcome.charged,
            std::slice::from_ref(expected_key),
            "{step:?}"
        );
        assert_eq!(
            actor_ip(&outcome.actors[0]),
            Some(full_ip),
            "{step:?}: audit event keeps the full IPv6 address",
        );
    }
}

#[tokio::test]
async fn one_ipv6_network_is_one_client_to_a_per_ip_limit() {
    let clock = Arc::new(doorman_test_support::MockClock::new(
        jiff::Timestamp::from_second(1_700_000_000).expect("timestamp"),
    ));
    let limiter = Arc::new(InMemoryRateLimiter::new(clock));
    let h = Harness::builder()
        .rate_limiting(RateLimiting::enforced(limiter))
        .build();
    let per_ip = RateLimits::default()
        .login_start_per_ip
        .expect("on by default")
        .max_attempts;

    let mut allowed = 0;
    let mut refused = 0;
    for host in 0..u128::from(per_ip) + 20 {
        let ip = Ipv6Addr::from(0x2001_0db8_0000_0000_0000_0000_0000_0000_u128 + host);
        let ctx = SessionContext::new(ClientIp::new(ip.into()), None);
        match h.passkey.start_authentication(ctx).await {
            Ok(_) => allowed += 1,
            Err(Error::RateLimited { .. }) => refused += 1,
            Err(err) => panic!("unexpected error: {err:?}"),
        }
    }

    assert_eq!(allowed, per_ip);
    assert_eq!(refused, 20);

    let neighbour = SessionContext::new("2001:db8:0:1::1".parse().expect("ipv6"), None);
    h.passkey
        .start_authentication(neighbour)
        .await
        .expect("a neighbouring /64 has its own bucket");
}

#[tokio::test]
async fn login_finish_refuses_empty_or_oversized_credential_ids_without_charging_or_redeeming() {
    let limiter = Arc::new(Recording::default());
    let h = Harness::builder()
        .rate_limiting(RateLimiting::enforced(limiter.clone()))
        .build();
    let user = make_user(&h, EMAIL).await;
    let mut wa = authenticator();
    let passkey = register_passkey(&h, user.id, &mut wa, None).await;
    let (challenge_id, options) = h
        .passkey
        .start_authentication(request_context())
        .await
        .expect("start login");
    let valid = wa.do_authentication(options, &passkey.credential_id);

    let audited_before = h.audit.events().len();
    limiter.arm();

    for invalid_id in [
        Vec::new(),
        vec![7u8; MAX_CREDENTIAL_ID_LEN + 1],
        vec![7u8; 1_000_000],
    ] {
        let mut assertion = valid.clone();
        assertion.raw_id = invalid_id;
        let err = h
            .passkey
            .finish_authentication(
                &challenge_id,
                &assertion,
                RequestTransport::Cookie,
                request_context(),
            )
            .await
            .expect_err("out-of-range credential ID refused");
        assert!(matches!(err, Error::AuthenticationFailed), "{err:?}");
    }

    assert!(
        limiter.charged().is_empty(),
        "out-of-range credential IDs charged the rate limiter: {:?}",
        limiter.charged(),
    );
    assert_eq!(h.audit.events().len(), audited_before);

    // The login challenge stayed untouched and can still finish with the real assertion.
    h.passkey
        .finish_authentication(
            &challenge_id,
            &valid,
            RequestTransport::Cookie,
            request_context(),
        )
        .await
        .expect("valid assertion still succeeds");
}

#[tokio::test]
async fn login_finish_keys_passkey_rate_limit_by_fixed_size_hash() {
    let limiter = Arc::new(Recording::default());
    let h = Harness::builder()
        .rate_limiting(RateLimiting::enforced(limiter.clone()))
        .build();
    let user = make_user(&h, EMAIL).await;
    let mut wa = authenticator();
    let passkey = register_passkey(&h, user.id, &mut wa, None).await;
    let (challenge_id, options) = h
        .passkey
        .start_authentication(request_context())
        .await
        .expect("start login");
    let template = wa.do_authentication(options, &passkey.credential_id);

    let id_a = vec![0xaa; MAX_CREDENTIAL_ID_LEN];
    let id_b = vec![0xbb; MAX_CREDENTIAL_ID_LEN];

    limiter.arm();
    for id in [&id_a, &id_a, &id_b] {
        let mut assertion = template.clone();
        assertion.raw_id = id.clone();
        let _ = h
            .passkey
            .finish_authentication(
                &challenge_id,
                &assertion,
                RequestTransport::Cookie,
                request_context(),
            )
            .await;
    }

    let passkey_keys: Vec<_> = limiter
        .charged()
        .into_iter()
        .filter(|key| key.starts_with("login_finish_per_passkey:"))
        .collect();
    assert_eq!(passkey_keys.len(), 3);
    assert_eq!(passkey_keys[0], passkey_keys[1]);
    assert_ne!(passkey_keys[0], passkey_keys[2]);
    for key in &passkey_keys {
        assert_eq!(key.len(), "login_finish_per_passkey:".len() + 64);
    }
}

fn ipv4_context(octet: u8) -> SessionContext {
    let ip: ClientIp = format!("198.51.100.{octet}").parse().expect("ipv4");
    SessionContext::new(ip, None)
}

fn ipv6_in_prefix_context(host: u128) -> SessionContext {
    let ip = Ipv6Addr::from(0x2001_0db8_0bad_0001_0000_0000_0000_0000_u128 + host);
    SessionContext::new(ClientIp::new(ip.into()), None)
}

#[tokio::test]
async fn a_stranger_cannot_use_up_a_users_recovery_requests() {
    let clock = Arc::new(doorman_test_support::MockClock::new(
        jiff::Timestamp::from_second(1_700_000_000).expect("timestamp"),
    ));
    let limiter = Arc::new(InMemoryRateLimiter::new(clock.clone()));
    let h = Harness::builder()
        .rate_limiting(RateLimiting::enforced(limiter))
        .build();
    provision_user(&h, EMAIL).await;

    let defaults = RateLimits::default();
    let per_pair_hour = defaults
        .recovery_request_per_email_per_ip
        .expect("on by default")
        .max_attempts;
    let per_pair_day = defaults
        .recovery_request_per_email_per_ip_daily
        .expect("on by default")
        .max_attempts;
    let per_email_day = defaults
        .recovery_request_per_email_daily
        .expect("on by default")
        .max_attempts;

    // A stranger rotating addresses inside one IPv6 /64 exhausts their hourly share.
    for host in 1..=u128::from(per_pair_hour) {
        h.recovery
            .request_recovery(EMAIL, ipv6_in_prefix_context(host))
            .await
            .expect("stranger hourly share");
    }
    let err = h
        .recovery
        .request_recovery(EMAIL, ipv6_in_prefix_context(99))
        .await
        .expect_err("stranger hits hourly per-(email, network) limit");
    assert!(matches!(err, Error::RateLimited { .. }), "got {err:?}");

    // Even after the hourly window resets, the same network hits its daily per-(email, network)
    // cap and cannot drain the overall daily per-email budget.
    clock.advance(jiff::SignedDuration::from_hours(2));
    for host in 1..=u128::from(per_pair_day - per_pair_hour) {
        h.recovery
            .request_recovery(EMAIL, ipv6_in_prefix_context(100 + host))
            .await
            .expect("stranger remaining daily share");
    }
    clock.advance(jiff::SignedDuration::from_hours(2));
    let err = h
        .recovery
        .request_recovery(EMAIL, ipv6_in_prefix_context(200))
        .await
        .expect_err("stranger stays capped for the day");
    assert!(matches!(err, Error::RateLimited { .. }), "got {err:?}");

    // The user on their own network still gets their full hourly share.
    for _ in 0..per_pair_hour {
        h.recovery
            .request_recovery(EMAIL, ipv4_context(7))
            .await
            .expect("the user's own recovery request succeeds");
    }

    // Across enough distinct networks, the overall daily per-email cap still stops email bombing.
    let used = per_pair_day + per_pair_hour;
    for i in 0..(per_email_day - used) {
        h.recovery
            .request_recovery(EMAIL, ipv4_context(20 + i as u8))
            .await
            .expect("distinct network within daily email cap");
    }
    let audited_before = h.audit.events().len();
    let err = h
        .recovery
        .request_recovery(EMAIL, ipv4_context(200))
        .await
        .expect_err("overall daily per-email cap holds across networks");
    assert!(matches!(err, Error::RateLimited { .. }), "got {err:?}");
    assert!(
        kinds(&h.audit.events()[audited_before..]).contains(&AuditEventKind::RateLimited {
            limit: RateLimit::RecoveryRequestPerEmailDaily,
        })
    );
}

#[tokio::test]
async fn a_stranger_cannot_use_up_a_users_signup_requests() {
    let clock = Arc::new(doorman_test_support::MockClock::new(
        jiff::Timestamp::from_second(1_700_000_000).expect("timestamp"),
    ));
    let limiter = Arc::new(InMemoryRateLimiter::new(clock));
    let h = Harness::builder()
        .rate_limiting(RateLimiting::enforced(limiter))
        .build();

    let defaults = RateLimits::default();
    let per_pair = defaults
        .signup_request_per_email_per_ip
        .expect("on by default")
        .max_attempts;
    let per_email = defaults
        .signup_request_per_email
        .expect("on by default")
        .max_attempts;

    for host in 1..=u128::from(per_pair) {
        h.signup
            .request_signup(EMAIL, None, ipv6_in_prefix_context(host))
            .await
            .expect("stranger hourly share");
    }
    let err = h
        .signup
        .request_signup(EMAIL, None, ipv6_in_prefix_context(99))
        .await
        .expect_err("stranger hits per-(email, network) limit");
    assert!(matches!(err, Error::RateLimited { .. }), "got {err:?}");

    // The real user on another network still gets their full hourly share.
    for _ in 0..per_pair {
        h.signup
            .request_signup(EMAIL, None, ipv4_context(7))
            .await
            .expect("the user's own signup request succeeds");
    }

    // Distinct networks together still hit the overall per-email cap.
    let used = per_pair * 2;
    for i in 0..(per_email - used) {
        h.signup
            .request_signup(EMAIL, None, ipv4_context(20 + i as u8))
            .await
            .expect("distinct network within per-email cap");
    }
    let audited_before = h.audit.events().len();
    let err = h
        .signup
        .request_signup(EMAIL, None, ipv4_context(200))
        .await
        .expect_err("overall per-email cap holds across networks");
    assert!(matches!(err, Error::RateLimited { .. }), "got {err:?}");
    assert!(
        kinds(&h.audit.events()[audited_before..]).contains(&AuditEventKind::RateLimited {
            limit: RateLimit::SignupRequestPerEmail,
        })
    );
}
