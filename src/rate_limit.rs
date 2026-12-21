//! In-memory sliding-window rate limiting keyed by client IP.
//!
//! A custom limiter is used instead of one that keys on the peer address:
//! behind a reverse proxy every request shares the same peer, so the client IP
//! has to come from forwarding headers instead.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Buckets are swept once the map grows past this many entries.
const SWEEP_THRESHOLD: usize = 10_000;

/// Length of the sliding window.
const WINDOW: Duration = Duration::from_secs(60);

type BucketKey = (&'static str, IpAddr);

/// Tracks request timestamps per `(scope, IP)` pair.
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<BucketKey, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a request if `ip` has not yet used up `per_minute` attempts in
    /// `scope` over the last minute. On failure the error says how long the
    /// client should wait before retrying.
    pub fn check(&self, scope: &'static str, ip: IpAddr, per_minute: u32) -> Result<(), Duration> {
        // A poisoned lock only means another thread panicked mid-request; the
        // map is still structurally sound, so keep using it rather than failing.
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();

        let hits = buckets.entry((scope, ip)).or_default();
        while hits
            .front()
            .is_some_and(|seen| now.duration_since(*seen) >= WINDOW)
        {
            hits.pop_front();
        }

        if hits.len() >= per_minute.max(1) as usize {
            let oldest = hits.front().unwrap_or(&now);
            let wait = WINDOW
                .checked_sub(now.duration_since(*oldest))
                .unwrap_or(WINDOW);
            return Err(wait);
        }

        hits.push_back(now);
        if buckets.len() > SWEEP_THRESHOLD {
            buckets.retain(|_, hits| !hits.is_empty());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(last: u8) -> IpAddr {
        IpAddr::V4([192, 0, 2, last].into())
    }

    #[test]
    fn allows_up_to_the_limit_then_rejects() {
        let limiter = RateLimiter::new();
        for _ in 0..3 {
            assert_eq!(limiter.check("submit", addr(1), 3), Ok(()));
        }
        let wait = limiter
            .check("submit", addr(1), 3)
            .expect_err("fourth request is over the limit");
        assert!(wait > Duration::ZERO && wait <= WINDOW);
    }

    #[test]
    fn ips_and_scopes_have_independent_budgets() {
        let limiter = RateLimiter::new();
        assert_eq!(limiter.check("submit", addr(1), 1), Ok(()));
        assert_eq!(limiter.check("submit", addr(2), 1), Ok(()), "other client");
        assert_eq!(limiter.check("login", addr(1), 1), Ok(()), "other scope");
        assert!(limiter.check("submit", addr(1), 1).is_err());
    }

    #[test]
    fn a_budget_of_zero_still_allows_one_request() {
        let limiter = RateLimiter::new();
        assert_eq!(limiter.check("submit", addr(1), 0), Ok(()));
        assert!(limiter.check("submit", addr(1), 0).is_err());
    }
}
