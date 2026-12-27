//! Per-connection flood control.
//!
//! A token bucket replaces the RFC's buffering timer: excess messages are
//! dropped instead of queued, so a flooding client cannot grow server memory.
//! The default rate is one message every two seconds with a five-message burst.

/// A token bucket for one connection.
#[derive(Debug, Clone)]
pub struct FloodBucket {
    tokens: f64,
    last_refill: u64,
    rate_per_second: f64,
    burst: f64,
}

impl FloodBucket {
    /// Create a full bucket at `now`.
    #[must_use]
    pub fn new(rate_per_second: f64, burst: f64, now: u64) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
            rate_per_second,
            burst,
        }
    }

    /// Try to spend `cost` tokens, refilling for elapsed time first.
    ///
    /// Returns `false` when the caller should drop the message.
    pub fn try_consume(&mut self, now: u64, cost: f64) -> bool {
        let elapsed = now.saturating_sub(self.last_refill) as f64;
        self.tokens = (self.tokens + elapsed * self.rate_per_second).min(self.burst);
        // A clock that steps back must not let the same seconds pay twice.
        self.last_refill = self.last_refill.max(now);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_is_allowed_and_the_next_message_is_not() {
        let mut bucket = FloodBucket::new(0.5, 5.0, 100);
        for _ in 0..5 {
            assert!(bucket.try_consume(100, 1.0));
        }
        assert!(!bucket.try_consume(100, 1.0));
        assert!(!bucket.try_consume(101, 1.0));
        assert!(bucket.try_consume(102, 1.0));
    }

    #[test]
    fn a_long_pause_never_saves_up_more_than_one_burst() {
        let mut bucket = FloodBucket::new(0.5, 2.0, 0);
        assert!(bucket.try_consume(u64::MAX, 2.0));
        assert!(!bucket.try_consume(u64::MAX, 1.0));
    }

    #[test]
    fn a_clock_that_steps_back_grants_no_extra_tokens() {
        let mut bucket = FloodBucket::new(1.0, 5.0, 1_000);
        assert!(bucket.try_consume(1_000, 5.0));
        assert!(!bucket.try_consume(0, 1.0));
        assert!(
            !bucket.try_consume(1_000, 1.0),
            "the same second paid twice"
        );
        assert!(bucket.try_consume(1_001, 1.0));
    }

    #[test]
    fn a_cost_above_the_burst_is_never_granted() {
        let mut bucket = FloodBucket::new(1.0, 5.0, 0);
        assert!(!bucket.try_consume(1_000_000, 5.5));
        assert!(!bucket.try_consume(1_000_000, f64::NAN));
        assert!(!bucket.try_consume(1_000_000, f64::INFINITY));
        assert!(bucket.try_consume(1_000_000, 5.0));
    }
}
