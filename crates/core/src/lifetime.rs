use std::time::Duration;

use jiff::Timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LifetimeError {
    #[error("a lifetime must be greater than zero")]
    Zero,
    #[error("a lifetime ({0:?}) must be at most {max:?}", max = Lifetime::MAX.get())]
    TooLong(Duration),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Lifetime(Duration);

impl Lifetime {
    // Far enough inside jiff's range that a deadline can always be computed from any real
    // clock reading.
    pub const MAX: Self = Self(Duration::from_secs(60 * 60 * 24 * 365 * 10));

    pub const fn new(lifetime: Duration) -> Result<Self, LifetimeError> {
        if lifetime.is_zero() {
            return Err(LifetimeError::Zero);
        }
        if Self::MAX.0.checked_sub(lifetime).is_none() {
            return Err(LifetimeError::TooLong(lifetime));
        }
        Ok(Self(lifetime))
    }

    // Only consts call this, so a lifetime out of bounds fails the build rather than panicking
    // in the host's process.
    #[allow(clippy::panic)]
    pub(crate) const fn from_secs(secs: u64) -> Self {
        match Self::new(Duration::from_secs(secs)) {
            Ok(lifetime) => lifetime,
            Err(_) => panic!("a lifetime const is out of bounds"),
        }
    }

    pub const fn get(self) -> Duration {
        self.0
    }

    pub(crate) fn ends(self, start: Timestamp) -> Timestamp {
        start.checked_add(self.0).unwrap_or(Timestamp::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_longest_lifetime_ends_inside_jiffs_range() {
        let now = Timestamp::now();
        assert!(Lifetime::MAX.ends(now) < Timestamp::MAX);
    }

    #[test]
    fn a_lifetime_saturates_at_the_end_of_time() {
        let lifetime = Lifetime::from_secs(60 * 60);
        assert_eq!(lifetime.ends(Timestamp::MAX), Timestamp::MAX);
    }
}
