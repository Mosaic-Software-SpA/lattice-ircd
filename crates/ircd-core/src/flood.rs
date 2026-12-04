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
        self.last_refill = now;
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}
