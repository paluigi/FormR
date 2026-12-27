//! In-memory sliding-window rate limiting keyed by client network or by API
//! key, plus a lockout of the login after repeated failures.
//!
//! A custom limiter is used instead of one that keys on the peer address:
//! behind a reverse proxy every request shares the same peer, so the client IP
//! has to come from forwarding headers instead.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Length of the sliding window, and of the interval between two sweeps.
const WINDOW: Duration = Duration::from_secs(60);

/// Hard ceiling on tracked `(scope, client)` buckets in memory, so a
/// distributed flood cannot exhaust RAM on a small VPS.
pub const MAX_BUCKETS: usize = 10_000;

/// Failed logins, from anywhere, that lock the login.
pub const LOCKOUT_FAILURES: usize = 20;

/// Time over which those failures are counted.
const LOCKOUT_WINDOW: Duration = Duration::from_secs(15 * 60);

/// Lock after the first [`LOCKOUT_FAILURES`] failures; twice as long for each
/// repeat, up to [`LOCKOUT_MAX`].
const LOCKOUT_BASE: Duration = Duration::from_secs(60);
const LOCKOUT_MAX: Duration = Duration::from_secs(15 * 60);

/// What a budget is counted for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Client {
    /// A visitor, by its network: an IPv6 client counts by its `/64`.
    Network(IpAddr),
    /// One API key, by the hash stored for it.
    Key(String),
}

type BucketKey = (&'static str, Client);

/// The buckets, and when they were last swept.
#[derive(Default)]
struct Buckets {
    hits: HashMap<BucketKey, VecDeque<Instant>>,
    swept_at: Option<Instant>,
}

/// How many failed logins were seen, and until when the login is locked.
#[derive(Default)]
struct Lockout {
    failures: VecDeque<Instant>,
    /// How many times the lock has tripped in a row without a login between.
    strikes: u32,
    until: Option<Instant>,
}

/// Tracks request timestamps per `(scope, client)` pair, and failed logins
/// as a whole.
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<Buckets>,
    lockout: Mutex<Lockout>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records a request if a client of `ip` has not yet used up `per_minute`
    /// attempts in `scope` over the last minute. On failure the error says how
    /// long the client should wait before retrying.
    pub fn check(&self, scope: &'static str, ip: IpAddr, per_minute: u32) -> Result<(), Duration> {
        self.allow(scope, Client::Network(network(ip)), per_minute)
    }

    /// The same, counted per API key rather than per address, so that two
    /// programs behind one line each keep their own budget.
    pub fn check_key(
        &self,
        scope: &'static str,
        key: &str,
        per_minute: u32,
    ) -> Result<(), Duration> {
        self.allow(scope, Client::Key(key.to_owned()), per_minute)
    }

    fn allow(&self, scope: &'static str, client: Client, per_minute: u32) -> Result<(), Duration> {
        // A poisoned lock only means another thread panicked mid-request; the
        // map is still structurally sound, so keep using it rather than failing.
        let mut buckets = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if buckets
            .swept_at
            .is_none_or(|at| now.duration_since(at) >= WINDOW)
        {
            sweep(&mut buckets, now);
        }

        let key = (scope, client);
        if !buckets.hits.contains_key(&key) && buckets.hits.len() >= MAX_BUCKETS {
            sweep(&mut buckets, now);
            if buckets.hits.len() >= MAX_BUCKETS {
                return Err(WINDOW);
            }
        }

        let hits = buckets.hits.entry(key).or_default();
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
        Ok(())
    }

    /// How long the login stays locked, or `None` while it is not.
    pub fn locked_for(&self) -> Option<Duration> {
        let mut lockout = self.lockout.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        lockout.expire(now)
    }

    /// Notes a failed login. Returns the lockout it tripped, if it did.
    pub fn note_failure(&self) -> Option<Duration> {
        let mut lockout = self.lockout.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        lockout.expire(now);
        while lockout
            .failures
            .front()
            .is_some_and(|seen| now.duration_since(*seen) >= LOCKOUT_WINDOW)
        {
            lockout.failures.pop_front();
        }
        lockout.failures.push_back(now);
        if lockout.failures.len() < LOCKOUT_FAILURES {
            return None;
        }

        // Each lock in a row without a successful login lasts twice as long.
        lockout.strikes = lockout.strikes.saturating_add(1);
        let doubled =
            LOCKOUT_BASE.saturating_mul(1_u32 << lockout.strikes.saturating_sub(1).min(4));
        let duration = doubled.min(LOCKOUT_MAX);
        lockout.until = Some(now + duration);
        lockout.failures.clear();
        Some(duration)
    }

    /// Notes a successful login, which clears the failures and the strikes.
    pub fn note_success(&self) {
        let mut lockout = self.lockout.lock().unwrap_or_else(PoisonError::into_inner);
        *lockout = Lockout::default();
    }
}

impl Lockout {
    /// The remaining lockout, dropping one that has run out.
    fn expire(&mut self, now: Instant) -> Option<Duration> {
        match self.until {
            Some(until) if now < until => Some(until - now),
            _ => {
                self.until = None;
                None
            }
        }
    }
}

/// Drops buckets idle for a full window and shrinks the backing map when it
/// grew far larger than the live set.
fn sweep(buckets: &mut Buckets, now: Instant) {
    buckets.swept_at = Some(now);
    buckets.hits.retain(|_, hits| {
        hits.back()
            .is_some_and(|last| now.duration_since(*last) < WINDOW)
    });
    let capacity = buckets.hits.capacity();
    let len = buckets.hits.len();
    if capacity > MAX_BUCKETS / 2 && len < capacity / 4 {
        buckets.hits.shrink_to(len.max(256));
    }
}

/// The network a client belongs to: the address itself, except that an IPv6
/// client is counted by its `/64`, the block every home connection gets. A
/// single visitor could otherwise pick a fresh address out of it for each
/// request.
pub fn network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            IpAddr::V6(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        ip => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(last: u8) -> IpAddr {
        IpAddr::V4([192, 0, 2, last].into())
    }

    fn six(suffix: u16) -> IpAddr {
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, suffix))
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

    #[test]
    fn ipv6_clients_are_counted_by_their_block() {
        // Addresses of one /64 share a budget; another /64 has its own.
        assert_eq!(network(six(1)), network(six(2)));
        assert_ne!(
            network(six(1)),
            network(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 1)))
        );
        // IPv4 is counted one address at a time, mapped or not.
        assert_eq!(network(addr(7)), addr(7));
        assert_eq!(
            network("::ffff:192.0.2.7".parse().expect("an address")),
            addr(7)
        );

        let limiter = RateLimiter::new();
        assert_eq!(limiter.check("submit", six(1), 1), Ok(()));
        assert!(
            limiter.check("submit", six(0xbeef), 1).is_err(),
            "same block"
        );
    }

    #[test]
    fn idle_buckets_are_swept_and_busy_ones_kept() {
        let mut buckets = Buckets::default();
        let now = Instant::now();
        let idle = now - WINDOW - Duration::from_secs(1);
        for (scope, client, last) in [
            ("submit", Client::Network(addr(1)), idle),
            ("submit", Client::Network(addr(2)), now),
            ("login", Client::Network(addr(3)), idle),
            ("api", Client::Key("a-key".to_owned()), idle),
            ("api", Client::Key("another-key".to_owned()), now),
        ] {
            buckets.hits.insert((scope, client), VecDeque::from([last]));
        }

        // The sweep a `check` runs once a window drops what nobody touched.
        buckets.hits.retain(|_, hits| {
            hits.back()
                .is_some_and(|last| now.duration_since(*last) < WINDOW)
        });
        assert_eq!(
            buckets.hits.len(),
            2,
            "{:?}",
            buckets.hits.keys().collect::<Vec<_>>()
        );
        assert!(
            buckets
                .hits
                .contains_key(&("submit", Client::Network(addr(2))))
        );
        assert!(
            buckets
                .hits
                .contains_key(&("api", Client::Key("another-key".to_owned())))
        );
    }

    #[test]
    fn api_keys_are_counted_one_by_one() {
        let limiter = RateLimiter::new();
        assert_eq!(limiter.check_key("api", "first", 1), Ok(()));
        assert_eq!(limiter.check_key("api", "second", 1), Ok(()), "other key");
        assert_eq!(
            limiter.check_key("bad-key", "first", 1),
            Ok(()),
            "other scope"
        );
        assert!(
            limiter.check_key("api", "first", 1).is_err(),
            "the same key has used up its budget"
        );
        // An address is a different client altogether, whatever its value.
        assert_eq!(limiter.check("api", addr(1), 1), Ok(()));
    }

    #[test]
    fn repeated_failures_lock_the_login_for_longer_and_longer() {
        let limiter = RateLimiter::new();
        assert_eq!(limiter.locked_for(), None, "nothing has failed yet");

        let mut lockouts = Vec::new();
        for _ in 0..5 {
            for _ in 0..LOCKOUT_FAILURES - 1 {
                assert_eq!(limiter.note_failure(), None, "not yet");
            }
            let announced = limiter
                .note_failure()
                .expect("the last failure trips the lock");
            lockouts.push(announced);
            let wait = limiter.locked_for().expect("locked");
            assert!(
                wait > Duration::ZERO && wait <= announced,
                "within what was announced"
            );
        }
        assert_eq!(
            lockouts,
            [
                Duration::from_secs(60),
                Duration::from_secs(120),
                Duration::from_secs(240),
                Duration::from_secs(480),
                LOCKOUT_MAX,
            ],
            "each lock in a row doubles, up to the maximum"
        );

        // A successful login clears everything.
        limiter.note_success();
        assert_eq!(limiter.locked_for(), None);
        for _ in 0..LOCKOUT_FAILURES - 1 {
            assert_eq!(limiter.note_failure(), None, "counting from scratch");
        }
        assert_eq!(
            limiter.note_failure(),
            Some(Duration::from_secs(60)),
            "the first lock is short again"
        );
    }

    #[test]
    fn buckets_are_capped_under_a_distributed_flood() {
        let limiter = RateLimiter::new();
        {
            let mut buckets = limiter.buckets.lock().expect("lock");
            let now = Instant::now();
            buckets.swept_at = Some(now);
            for index in 0..MAX_BUCKETS {
                let ip = IpAddr::V4(std::net::Ipv4Addr::from(index as u32 + 1));
                buckets
                    .hits
                    .insert(("submit", Client::Network(ip)), VecDeque::from([now]));
            }
        }
        // A new client beyond the cap is refused rather than growing the map.
        let overflow_ip = IpAddr::V4([203, 0, 113, 99].into());
        assert_eq!(limiter.check("submit", overflow_ip, 10), Err(WINDOW));
        assert_eq!(
            limiter.buckets.lock().expect("lock").hits.len(),
            MAX_BUCKETS
        );
    }
}
