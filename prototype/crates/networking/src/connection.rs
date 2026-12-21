//! Connection lifecycle state machine and deterministic exponential backoff policy.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Idle,
    Connecting,
    Handshaking,
    Connected,
    Backoff,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackoffPolicy {
    pub initial_ms: u64,
    pub max_ms: u64,
    pub multiplier: u64,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            initial_ms: 50,
            max_ms: 2_000,
            multiplier: 2,
        }
    }
}

impl BackoffPolicy {
    pub fn delay_ms(&self, attempt: u32) -> u64 {
        let mut delay = self.initial_ms;
        for _ in 0..attempt {
            delay = delay.saturating_mul(self.multiplier).min(self.max_ms);
        }
        delay
    }
}
