use std::fmt;
#[cfg(feature = "file-email")]
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
#[cfg(feature = "file-email")]
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
#[cfg(feature = "file-email")]
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
#[cfg(feature = "file-email")]
use tokio::fs;
#[cfg(feature = "file-email")]
use tokio::io::AsyncWriteExt;

#[cfg(feature = "file-email")]
use crate::error::EmailError;
use crate::error::{EmailResult, Error};
use crate::storage::{User, UserId};

// The longest address SMTP can deliver to (RFC 5321's 256-byte path, less its angle brackets).
pub const MAX_EMAIL_ADDRESS_LEN: usize = 254;
pub const MAX_EMAIL_LOCAL_PART_LEN: usize = 64;
pub const MAX_EMAIL_DOMAIN_LABEL_LEN: usize = 63;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid email address")]
pub struct EmailAddressError;

impl From<EmailAddressError> for Error {
    fn from(_: EmailAddressError) -> Self {
        Self::InvalidEmail
    }
}

// Only `parse` builds one, so storage, policies and mail senders never see an unvalidated or
// multi-recipient address.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct EmailAddress(String);

impl EmailAddress {
    pub fn parse(input: &str) -> std::result::Result<Self, EmailAddressError> {
        if input.chars().any(char::is_control) {
            return Err(EmailAddressError);
        }
        let trimmed = input.trim_matches(' ');
        if trimmed.is_empty() || trimmed.len() > MAX_EMAIL_ADDRESS_LEN {
            return Err(EmailAddressError);
        }
        let address = trimmed.to_ascii_lowercase();
        let Some((local, domain)) = address.split_once('@') else {
            return Err(EmailAddressError);
        };
        if !is_valid_local_part(local) || !is_valid_domain(domain) {
            return Err(EmailAddressError);
        }
        Ok(Self(address))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn local_part(&self) -> &str {
        self.0.split_once('@').map_or("", |(local, _)| local)
    }

    pub fn domain(&self) -> &str {
        self.0.split_once('@').map_or("", |(_, domain)| domain)
    }
}

fn is_valid_local_part(local: &str) -> bool {
    if local.is_empty() || local.len() > MAX_EMAIL_LOCAL_PART_LEN {
        return false;
    }
    local
        .split('.')
        .all(|atom| !atom.is_empty() && atom.bytes().all(is_atext))
}

fn is_atext(byte: u8) -> bool {
    byte.is_ascii_lowercase()
        || byte.is_ascii_digit()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    let mut label_count = 0usize;
    let mut last_label = "";
    for label in domain.split('.') {
        if !is_valid_domain_label(label) {
            return false;
        }
        label_count += 1;
        last_label = label;
    }
    label_count >= 2 && !last_label.bytes().all(|byte| byte.is_ascii_digit())
}

fn is_valid_domain_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_EMAIL_DOMAIN_LABEL_LEN {
        return false;
    }
    if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
        return false;
    }
    bytes
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

impl AsRef<str> for EmailAddress {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for EmailAddress {
    type Err = EmailAddressError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for EmailAddress {
    type Error = EmailAddressError;

    fn try_from(value: String) -> std::result::Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<EmailAddress> for String {
    fn from(value: EmailAddress) -> Self {
        value.0
    }
}

impl PartialEq<str> for EmailAddress {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for EmailAddress {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for EmailAddress {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Email {
    pub to: EmailAddress,
    pub subject: String,
    pub body_text: String,
    pub body_html: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmailContent {
    pub subject: String,
    pub body_text: String,
    pub body_html: Option<String>,
}

impl EmailContent {
    fn addressed_to(self, to: EmailAddress) -> Email {
        Email {
            to,
            subject: self.subject,
            body_text: self.body_text,
            body_html: self.body_html,
        }
    }
}

#[async_trait]
pub trait EmailSender: Send + Sync {
    async fn send(&self, email: Email) -> EmailResult<()>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TerminalEmailSender;

#[async_trait]
impl EmailSender for TerminalEmailSender {
    async fn send(&self, email: Email) -> EmailResult<()> {
        println!(
            "\n--- doorman email: start ---\nTo: {}\nSubject: {}\n\n{}\n--- doorman email: end ---\n",
            email.to, email.subject, email.body_text
        );
        Ok(())
    }
}

#[cfg(feature = "file-email")]
#[derive(Debug)]
pub struct FileEmailSender {
    dir: PathBuf,
    seq: AtomicU64,
}

#[cfg(feature = "file-email")]
impl FileEmailSender {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            seq: AtomicU64::new(0),
        }
    }

    pub fn dir(&self) -> &std::path::Path {
        &self.dir
    }
}

#[cfg(feature = "file-email")]
#[async_trait]
impl EmailSender for FileEmailSender {
    async fn send(&self, email: Email) -> EmailResult<()> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let stamp = Timestamp::now().strftime("%Y%m%dT%H%M%S%.3fZ");
        let path = self.dir.join(format!("{stamp}-{seq:06}.eml"));

        let mut buf = String::new();
        buf.push_str("To: ");
        buf.push_str(email.to.as_str());
        buf.push_str("\r\n");
        buf.push_str("Subject: ");
        buf.push_str(&email.subject);
        buf.push_str("\r\n");
        buf.push_str("Content-Type: text/plain; charset=utf-8\r\n");
        buf.push_str("\r\n");
        buf.push_str(&email.body_text);
        if !buf.ends_with('\n') {
            buf.push_str("\r\n");
        }

        let mut file = fs::File::create(&path).await.map_err(EmailError::new)?;
        file.write_all(buf.as_bytes())
            .await
            .map_err(EmailError::new)?;
        file.flush().await.map_err(EmailError::new)?;
        Ok(())
    }
}

pub trait EmailTemplates: Send + Sync {
    fn signup_email(&self, _email: &EmailAddress, url: &str) -> EmailContent {
        EmailContent {
            subject: "Finish signing up".to_string(),
            body_text: format!(
                "Hello,\n\n\
                 Click the link below to finish signing up by registering a passkey. \
                 The link can only be used once and expires shortly:\n\n\
                 {url}\n\n\
                 If you did not request this you can safely ignore this message.\n"
            ),
            body_html: None,
        }
    }

    fn recovery_email(&self, _user: &User, url: &str) -> EmailContent {
        EmailContent {
            subject: "Recover access with a new passkey".to_string(),
            body_text: format!(
                "Hello,\n\n\
                 Someone — hopefully you — asked to recover your access. \
                 Click the link below to register a new passkey on this device:\n\n\
                 {url}\n\n\
                 The link can only be used once and expires shortly. \
                 If you did not request a recovery, ignore this message and \
                 log in with one of your existing passkeys.\n"
            ),
            body_html: None,
        }
    }

    fn recovery_requested_notice_email(&self, _user: &User) -> EmailContent {
        EmailContent {
            subject: "Security notice: recovery requested".to_string(),
            body_text: "Hello,\n\n\
                 We received a request to recover your access. \
                 If this was you, use the recovery link we sent separately and continue by \
                 registering a new passkey.\n\n\
                 If this was not you, do not open or forward the recovery link. \
                 Log in with one of your existing passkeys, review your passkeys, and remove \
                 any you do not recognise. Contact support if you cannot regain access.\n"
                .to_string(),
            body_html: None,
        }
    }

    fn recovery_completed_notice_email(&self, _user: &User) -> EmailContent {
        EmailContent {
            subject: "Security notice: recovery completed".to_string(),
            body_text: "Hello,\n\n\
                 A recovery just completed for you, and a new passkey was registered. \
                 If this was you, no action is needed.\n\n\
                 If this was not you, log in with one of your existing passkeys \
                 immediately, review your passkeys and sessions, and revoke anything you \
                 do not recognise. Contact support if you cannot regain \
                 access.\n"
                .to_string(),
            body_html: None,
        }
    }

    fn email_change_confirmation_email(
        &self,
        _user: &User,
        _new_email: &EmailAddress,
        url: &str,
    ) -> EmailContent {
        EmailContent {
            subject: "Confirm your new email address".to_string(),
            body_text: format!(
                "Hello,\n\n\
                 A request was made to use this email address in place of another one. \
                 Click the link below to confirm it:\n\n\
                 {url}\n\n\
                 The link can only be used once and expires shortly. \
                 If you did not request this, you can safely ignore this message.\n"
            ),
            body_html: None,
        }
    }

    fn email_change_requested_notice_email(
        &self,
        _user: &User,
        new_email: &EmailAddress,
    ) -> EmailContent {
        EmailContent {
            subject: "Security notice: email change requested".to_string(),
            body_text: format!(
                "Hello,\n\n\
                 We received a request to change your email address to \
                 {new_email}. The change does not take effect until it is confirmed from the \
                 new address. If this was you, no action is needed.\n\n\
                 If this was not you, log in with one of your passkeys immediately, review your \
                 sessions, and revoke anything you do not recognise. Contact support if you \
                 cannot regain access.\n"
            ),
            body_html: None,
        }
    }

    fn email_change_completed_notice_email(
        &self,
        _user: &User,
        new_email: &EmailAddress,
    ) -> EmailContent {
        EmailContent {
            subject: "Security notice: email change completed".to_string(),
            body_text: format!(
                "Hello,\n\n\
                 Your email address was just changed to {new_email}. Recovery and future \
                 security notices will now go to that address. If this was you, no action is \
                 needed.\n\n\
                 If this was not you, log in with one of your passkeys immediately, change your \
                 email address back, review your passkeys and sessions, and revoke anything you \
                 do not recognise. Contact support if you cannot regain access.\n"
            ),
            body_html: None,
        }
    }

    fn passkey_registered_notice_email(
        &self,
        _user: &User,
        passkey_name: Option<&str>,
    ) -> EmailContent {
        let detail = display_passkey_name(passkey_name)
            .map(|name| format!("A new passkey named \"{name}\" was just registered."))
            .unwrap_or_else(|| "A new passkey was just registered.".to_string());

        EmailContent {
            subject: "Security notice: passkey registered".to_string(),
            body_text: format!(
                "Hello,\n\n\
                 {detail} If this was you, no action is needed.\n\n\
                 If this was not you, log in with one of your existing passkeys \
                 immediately, review your passkeys and sessions, and revoke anything you \
                 do not recognise. Contact support if you cannot regain access.\n"
            ),
            body_html: None,
        }
    }

    fn passkey_removed_notice_email(
        &self,
        _user: &User,
        passkey_name: Option<&str>,
    ) -> EmailContent {
        let detail = display_passkey_name(passkey_name)
            .map(|name| format!("The passkey named \"{name}\" was just removed."))
            .unwrap_or_else(|| "A passkey was just removed.".to_string());

        EmailContent {
            subject: "Security notice: passkey removed".to_string(),
            body_text: format!(
                "Hello,\n\n\
                 {detail} If this was you, no action is needed.\n\n\
                 If this was not you, log in with one of your remaining passkeys \
                 immediately, review your passkeys and sessions, and revoke anything you \
                 do not recognise. Contact support if you cannot log in or regain access.\n"
            ),
            body_html: None,
        }
    }

    fn operator_passkey_removed_notice_email(
        &self,
        _user: &User,
        passkey_name: Option<&str>,
    ) -> EmailContent {
        let detail = display_passkey_name(passkey_name)
            .map(|name| format!("An operator removed the passkey named \"{name}\"."))
            .unwrap_or_else(|| "An operator removed one of your passkeys.".to_string());

        EmailContent {
            subject: "Security notice: a passkey was removed by an operator".to_string(),
            body_text: format!(
                "Hello,\n\n\
                 {detail} This was done by an operator, not from one of your sessions.\n\n\
                 If you have questions about this change, contact support.\n"
            ),
            body_html: None,
        }
    }

    fn operator_sessions_revoked_notice_email(&self, _user: &User) -> EmailContent {
        EmailContent {
            subject: "Security notice: you were logged out by an operator".to_string(),
            body_text: "Hello,\n\n\
                 An operator ended all of your active sessions. You will need to log in \
                 again with one of your passkeys.\n\n\
                 If you have questions about this change, contact support.\n"
                .to_string(),
            body_html: None,
        }
    }

    fn operator_user_disabled_notice_email(&self, _user: &User) -> EmailContent {
        EmailContent {
            subject: "Security notice: your access was disabled by an operator".to_string(),
            body_text: "Hello,\n\n\
                 An operator disabled your access. Until an operator enables it again, you \
                 cannot log in or recover access, and your active sessions have ended.\n\n\
                 If you have questions about this change, contact support.\n"
                .to_string(),
            body_html: None,
        }
    }

    fn other_session_revoked_notice_email(&self, _user: &User) -> EmailContent {
        EmailContent {
            subject: "Security notice: session revoked".to_string(),
            body_text: "Hello,\n\n\
                 A session other than the one you are using was just revoked. If this was \
                 you, no action is needed.\n\n\
                 If this was not you, log in with one of your passkeys immediately, review your \
                 passkeys and sessions, and revoke anything you do not recognise. Contact support if you cannot regain access.\n"
                .to_string(),
            body_html: None,
        }
    }

    fn other_sessions_revoked_notice_email(&self, _user: &User) -> EmailContent {
        EmailContent {
            subject: "Security notice: other sessions revoked".to_string(),
            body_text: "Hello,\n\n\
                 All of your sessions except the one that asked for it were just revoked. \
                 If this was you, no action is needed.\n\n\
                 If this was not you, log in with one of your passkeys immediately, review your \
                 passkeys and sessions, and revoke anything you do not recognise. Contact support if you cannot regain access.\n"
                .to_string(),
            body_html: None,
        }
    }
}

fn display_passkey_name(passkey_name: Option<&str>) -> Option<String> {
    let name = passkey_name?.trim();
    if name.is_empty() {
        return None;
    }
    Some(name.replace(['\r', '\n'], " "))
}

#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultEmailTemplates;

impl EmailTemplates for DefaultEmailTemplates {}

#[derive(Clone)]
pub(crate) struct Mailer {
    sender: Arc<dyn EmailSender>,
    templates: Arc<dyn EmailTemplates>,
}

impl Mailer {
    pub(crate) fn new(sender: Arc<dyn EmailSender>, templates: Arc<dyn EmailTemplates>) -> Self {
        Self { sender, templates }
    }

    async fn send(
        &self,
        to: &EmailAddress,
        render: impl FnOnce(&dyn EmailTemplates) -> EmailContent,
    ) -> EmailResult<()> {
        let email = render(self.templates.as_ref()).addressed_to(to.clone());
        self.sender.send(email).await
    }

    pub(crate) async fn send_unowned_best_effort(
        &self,
        to: &EmailAddress,
        what: &'static str,
        render: impl FnOnce(&dyn EmailTemplates) -> EmailContent,
    ) {
        if let Err(err) = self.send(to, render).await {
            tracing::warn!(error = %err, "{what} email failed (best-effort)");
        }
    }

    pub(crate) async fn send_to_best_effort(
        &self,
        user_id: UserId,
        to: &EmailAddress,
        what: &'static str,
        render: impl FnOnce(&dyn EmailTemplates) -> EmailContent,
    ) {
        if let Err(err) = self.send(to, render).await {
            tracing::warn!(
                error = %err,
                %user_id,
                "{what} email failed (best-effort)"
            );
        }
    }

    pub(crate) async fn send_best_effort(
        &self,
        user: &User,
        what: &'static str,
        render: impl FnOnce(&dyn EmailTemplates) -> EmailContent,
    ) {
        let Some(raw) = user.email.as_deref() else {
            tracing::debug!(
                user_id = %user.id,
                "{what} email skipped because user has no email"
            );
            return;
        };
        let Ok(to) = EmailAddress::parse(raw) else {
            tracing::error!(
                user_id = %user.id,
                "{what} email skipped because stored email address is invalid"
            );
            return;
        };

        self.send_to_best_effort(user.id, &to, what, render).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use crate::storage::UserStatus;

    use super::*;

    #[test]
    fn email_address_normalizes_and_exposes_parts() {
        let address = EmailAddress::parse("  Alice.Bob+Tag@Sub.Example.COM ").expect("valid");
        assert_eq!(address.as_str(), "alice.bob+tag@sub.example.com");
        assert_eq!(address.local_part(), "alice.bob+tag");
        assert_eq!(address.domain(), "sub.example.com");
        assert_eq!(address.to_string(), "alice.bob+tag@sub.example.com");
        assert_eq!(address, "alice.bob+tag@sub.example.com");
        assert_eq!(
            "alice.bob+tag@sub.example.com"
                .parse::<EmailAddress>()
                .expect("from_str"),
            address
        );
    }

    #[test]
    fn email_address_accepts_valid_bare_mailboxes() {
        let valid = [
            "a@b.co",
            "user@example.com",
            "o'connor@example.com",
            "alice+tag-1_2@sub-domain.example.co.uk",
            "!#$%&'*+-/=?^_`{|}~@example.com",
            "user@xn--mnchen-3ya.de",
            "user@123.example.com",
            "user@example.1a",
        ];
        for raw in valid {
            assert!(
                EmailAddress::parse(raw).is_ok(),
                "expected `{raw}` to be accepted"
            );
        }
    }

    #[test]
    fn email_address_rejects_multi_recipient_and_malformed_inputs() {
        let invalid = [
            // Empty or missing parts
            "",
            "   ",
            "nope",
            "@",
            "@example.com",
            "alice@",
            "a@b@example.com",
            // Multi-recipient lists, display names, angle brackets, groups
            "a@example.com, b@example.net, c@example.org",
            "a@example.com,b@example.net",
            "a@example.com; b@example.net",
            "a@example.com;b@example.net",
            "x@example.com> <y@example.net",
            "Alice <alice@example.com>",
            "<alice@example.com>",
            "group:a@example.com,b@example.net;",
            "a@example.com b@example.net",
            "Click https://evil.test @example.com",
            // Quoted strings, comments, escapes
            "\"a,b\"@example.com",
            "\"a@b\"@example.com",
            "\"alice\"@example.com",
            "alice(comment)@example.com",
            "a\\@b@example.com",
            // Local-part dot rules
            ".alice@example.com",
            "alice.@example.com",
            "al..ice@example.com",
            // Domain rules: single-label, dots, hyphens, literals, numeric TLD, underscores
            "a@b",
            "alice@localhost",
            "alice@.example.com",
            "alice@example.com.",
            "alice@example..com",
            "alice@-example.com",
            "alice@example-.com",
            "alice@sub.-example.com",
            "alice@sub.example-.com",
            "alice@[127.0.0.1]",
            "alice@[IPv6:2001:db8::1]",
            "alice@127.0.0.1",
            "alice@example.123",
            "alice@exam_ple.com",
            // Control characters (embedded and at boundaries)
            "a@b.com\r\nBcc: victim@evil.com",
            "a@b.com\nSubject: spoofed",
            "a@b.com\0",
            "a@b.com\r\n",
            "\na@b.com",
            "\ta@b.com",
            "a@b.com\t",
            // Non-ASCII, Unicode whitespace and BiDi controls
            "jos\u{e9}@example.com",
            "JOS\u{c9}@Example.com",
            "alice@m\u{fc}nchen.de",
            "alice\u{00a0}@example.com",
            "\u{00a0}alice@example.com",
            "alice\u{202e}@example.com",
        ];
        for raw in invalid {
            assert_eq!(
                EmailAddress::parse(raw),
                Err(EmailAddressError),
                "expected `{raw:?}` to be rejected"
            );
        }
    }

    #[test]
    fn email_address_enforces_smtp_and_dns_length_limits() {
        let local_at_limit = "a".repeat(MAX_EMAIL_LOCAL_PART_LEN);
        assert!(EmailAddress::parse(&format!("{local_at_limit}@example.com")).is_ok());
        let local_over_limit = "a".repeat(MAX_EMAIL_LOCAL_PART_LEN + 1);
        assert_eq!(
            EmailAddress::parse(&format!("{local_over_limit}@example.com")),
            Err(EmailAddressError)
        );

        let label_at_limit = "b".repeat(MAX_EMAIL_DOMAIN_LABEL_LEN);
        assert!(EmailAddress::parse(&format!("a@{label_at_limit}.com")).is_ok());
        let label_over_limit = "b".repeat(MAX_EMAIL_DOMAIN_LABEL_LEN + 1);
        assert_eq!(
            EmailAddress::parse(&format!("a@{label_over_limit}.com")),
            Err(EmailAddressError)
        );

        // 64 (local) + 1 ('@') + 63 + 1 + 63 + 1 + 57 + 1 + 3 ("com") = 254 bytes.
        let domain_at_limit = format!("{label_at_limit}.{label_at_limit}.{}.com", "c".repeat(57));
        let at_limit = format!("{local_at_limit}@{domain_at_limit}");
        assert_eq!(at_limit.len(), MAX_EMAIL_ADDRESS_LEN);
        assert_eq!(
            EmailAddress::parse(&at_limit)
                .expect("at the limit")
                .as_str(),
            at_limit
        );

        let over_limit = format!(
            "{local_at_limit}@{label_at_limit}.{label_at_limit}.{}.com",
            "c".repeat(58)
        );
        assert_eq!(over_limit.len(), MAX_EMAIL_ADDRESS_LEN + 1);
        assert_eq!(EmailAddress::parse(&over_limit), Err(EmailAddressError));
    }

    #[test]
    fn email_address_serializes_and_deserializes_with_validation() {
        let address = EmailAddress::parse("Alice@Example.com").expect("valid");
        let json = serde_json::to_string(&address).expect("serialize");
        assert_eq!(json, "\"alice@example.com\"");
        assert_eq!(
            serde_json::from_str::<EmailAddress>(&json).expect("deserialize"),
            address
        );
        assert!(serde_json::from_str::<EmailAddress>("\"a@example.com, b@example.net\"").is_err());
    }

    #[tokio::test]
    async fn mailer_skips_corrupted_stored_user_email() {
        #[derive(Default)]
        struct RecordingSender(Mutex<Vec<Email>>);

        #[async_trait]
        impl EmailSender for RecordingSender {
            async fn send(&self, email: Email) -> EmailResult<()> {
                self.0.lock().expect("lock").push(email);
                Ok(())
            }
        }

        let sender = Arc::new(RecordingSender::default());
        let mailer = Mailer::new(sender.clone(), Arc::new(DefaultEmailTemplates));
        let now = jiff::Timestamp::now();
        let user = User {
            id: UserId::new(),
            email: Some("a@example.com, b@example.net".to_owned()),
            status: UserStatus::Active,
            created_at: now,
            updated_at: now,
        };

        mailer
            .send_best_effort(&user, "recovery link", |templates| {
                templates.recovery_email(&user, "https://example.com/recover?t=1")
            })
            .await;

        assert!(
            sender.0.lock().expect("lock").is_empty(),
            "corrupted stored address must never be handed to the sender"
        );
    }

    #[tokio::test]
    async fn terminal_sender_does_not_panic() {
        let sender = TerminalEmailSender;
        sender
            .send(Email {
                to: EmailAddress::parse("test@example.com").expect("valid"),
                subject: "hi".into(),
                body_text: "body".into(),
                body_html: None,
            })
            .await
            .expect("send");
    }

    #[cfg(feature = "file-email")]
    #[tokio::test]
    async fn file_sender_writes_to_dir() {
        let dir = std::env::temp_dir().join(format!(
            "doorman-file-email-{}-{}",
            std::process::id(),
            Timestamp::now().as_nanosecond()
        ));
        fs::create_dir_all(&dir).await.expect("mkdir");
        let sender = FileEmailSender::new(&dir);

        sender
            .send(Email {
                to: EmailAddress::parse("user@example.com").expect("valid"),
                subject: "Hello".into(),
                body_text: "body line".into(),
                body_html: None,
            })
            .await
            .expect("send");

        let mut entries = fs::read_dir(&dir).await.expect("read_dir");
        let mut written = Vec::new();
        while let Some(entry) = entries.next_entry().await.expect("next") {
            written.push(entry.path());
        }
        assert_eq!(written.len(), 1, "exactly one .eml written");
        let body = fs::read_to_string(&written[0]).await.expect("read");
        assert!(body.contains("To: user@example.com"));
        assert!(body.contains("Subject: Hello"));
        assert!(body.contains("body line"));

        let _ = fs::remove_dir_all(&dir).await;
    }
}
