use std::error::Error;
use std::fmt;
use std::time::Instant;

#[derive(Debug)]
pub struct MessageRateLimitExceeded;

impl fmt::Display for MessageRateLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Message rate limit exceeded")
    }
}

impl Error for MessageRateLimitExceeded {}

pub fn message_rate_limit_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::WouldBlock, MessageRateLimitExceeded)
}

pub fn is_message_rate_limit_error(error: &std::io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<MessageRateLimitExceeded>())
        .is_some()
}

const TOKEN_SCALE: u128 = 1_000_000;

#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: u128,
    tokens: u128,
    refill_per_second: u64,
    last_refill: Instant,
    refill_remainder: u128,
}

impl TokenBucket {
    pub fn new(capacity: u64, refill_per_second: u64) -> Self {
        assert!(capacity > 0);
        assert!(refill_per_second > 0);

        let capacity = u128::from(capacity) * TOKEN_SCALE;

        Self {
            capacity,
            tokens: capacity,
            refill_per_second,
            last_refill: Instant::now(),
            refill_remainder: 0,
        }
    }

    pub fn try_consume(&mut self, cost: u64) -> bool {
        self.try_consume_at(cost, Instant::now())
    }

    fn try_consume_at(&mut self, cost: u64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_refill);
        let refill_numerator = elapsed
            .as_nanos()
            .saturating_mul(u128::from(self.refill_per_second))
            .saturating_add(self.refill_remainder);
        let refill = refill_numerator / 1_000;
        self.refill_remainder = refill_numerator % 1_000;

        let updated_tokens = self.tokens.saturating_add(refill);
        if updated_tokens >= self.capacity {
            self.tokens = self.capacity;
            self.refill_remainder = 0;
        } else {
            self.tokens = updated_tokens;
        }
        self.last_refill = self.last_refill.max(now);

        let cost = u128::from(cost).saturating_mul(TOKEN_SCALE);

        if cost > self.capacity || self.tokens < cost {
            return false;
        }

        self.tokens -= cost;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_requests_within_capacity() {
        let mut bucket = TokenBucket::new(5, 1);

        for _ in 0..5 {
            assert!(bucket.try_consume(1));
        }

        assert!(!bucket.try_consume(1));
    }

    #[test]
    fn refills_tokens_over_time() {
        let mut bucket = TokenBucket::new(5, 2);
        let start = Instant::now();

        for _ in 0..5 {
            assert!(bucket.try_consume_at(1, start));
        }

        assert!(!bucket.try_consume_at(1, start));
        assert!(bucket.try_consume_at(1, start + std::time::Duration::from_secs(1)));
    }

    #[test]
    fn preserves_fractional_refill_across_frequent_checks() {
        let mut bucket = TokenBucket::new(2, 1);
        let start = Instant::now();

        assert!(bucket.try_consume_at(2, start));

        for step in 1..=2_000 {
            let now = start + std::time::Duration::from_nanos(step * 500);
            assert!(bucket.try_consume_at(0, now));
        }

        assert_eq!(bucket.tokens, 1_000);
    }

    #[test]
    fn clears_fractional_remainder_when_bucket_becomes_full() {
        let mut bucket = TokenBucket::new(2, 1);
        let start = Instant::now();

        assert!(bucket.try_consume_at(2, start));
        assert!(bucket.try_consume_at(0, start + std::time::Duration::from_nanos(2_000_000_500)));
        assert_eq!(bucket.tokens, bucket.capacity);
        assert_eq!(bucket.refill_remainder, 0);

        assert!(bucket.try_consume_at(1, start + std::time::Duration::from_nanos(2_000_000_500)));
        assert!(bucket.try_consume_at(0, start + std::time::Duration::from_nanos(2_000_001_000)));
        assert_eq!(bucket.tokens, TOKEN_SCALE);
        assert_eq!(bucket.refill_remainder, 500);
    }

    #[test]
    fn rejects_cost_above_capacity() {
        let mut bucket = TokenBucket::new(5, 1);

        assert!(!bucket.try_consume(6));
        assert!(bucket.try_consume(5));
    }

    #[test]
    fn does_not_refill_when_time_moves_backwards() {
        let mut bucket = TokenBucket::new(2, 1);
        let start = Instant::now();

        assert!(bucket.try_consume_at(2, start));
        assert!(!bucket.try_consume_at(1, start - std::time::Duration::from_secs(10)));
    }
}

use super::message::{
    MESSAGE_ANNOUNCE_BLOCK, MESSAGE_AUTH_INIT, MESSAGE_AUTH_PROOF, MESSAGE_BLOCKS,
    MESSAGE_GET_BLOCKS, MESSAGE_GET_HEADERS, MESSAGE_GET_PEERS, MESSAGE_HEADERS, MESSAGE_PEERS,
    MESSAGE_PING, MESSAGE_PONG, MESSAGE_TRANSACTION, MESSAGE_VERSION,
};

const PAYLOAD_COST_UNIT_BYTES: u64 = 64 * 1024;

pub fn message_cost(message_type: u8, payload_length: u32) -> Option<u64> {
    let payload_units = u64::from(payload_length).div_ceil(PAYLOAD_COST_UNIT_BYTES);

    let base_cost = match message_type {
        MESSAGE_PING | MESSAGE_PONG => 1,
        MESSAGE_VERSION => 4,
        MESSAGE_AUTH_INIT | MESSAGE_AUTH_PROOF => 4,
        MESSAGE_GET_HEADERS | MESSAGE_GET_PEERS => 12,
        MESSAGE_GET_BLOCKS => 20,
        MESSAGE_HEADERS | MESSAGE_PEERS => 3,
        MESSAGE_BLOCKS | MESSAGE_ANNOUNCE_BLOCK => 6,
        MESSAGE_TRANSACTION => 8,
        _ => return None,
    };

    Some(base_cost + payload_units)
}

#[cfg(test)]
mod message_cost_tests {
    use super::*;

    #[test]
    fn assigns_low_cost_to_ping_and_pong() {
        assert_eq!(message_cost(MESSAGE_PING, 8), Some(2));
        assert_eq!(message_cost(MESSAGE_PONG, 8), Some(2));
    }

    #[test]
    fn assigns_higher_cost_to_expensive_requests() {
        assert_eq!(message_cost(MESSAGE_GET_HEADERS, 0), Some(12));
        assert_eq!(message_cost(MESSAGE_GET_BLOCKS, 0), Some(20));
        assert_eq!(message_cost(MESSAGE_GET_PEERS, 0), Some(12));
        assert_eq!(message_cost(MESSAGE_ANNOUNCE_BLOCK, 40), Some(7));
    }

    #[test]
    fn increases_cost_with_payload_size() {
        assert_eq!(message_cost(MESSAGE_BLOCKS, 0), Some(6));
        assert_eq!(message_cost(MESSAGE_BLOCKS, 1), Some(7));
        assert_eq!(message_cost(MESSAGE_BLOCKS, 65_536), Some(7));
        assert_eq!(message_cost(MESSAGE_BLOCKS, 65_537), Some(8));
    }

    #[test]
    fn rejects_unknown_message_types() {
        assert_eq!(message_cost(0, 0), None);
        assert_eq!(message_cost(255, 100), None);
    }

    #[test]
    fn assigns_cost_to_every_supported_message_type() {
        for message_type in 1..=13 {
            assert!(message_cost(message_type, 0).is_some());
        }
    }
}

pub fn try_consume_both(first: &mut TokenBucket, second: &mut TokenBucket, cost: u64) -> bool {
    let mut first_candidate = first.clone();
    let mut second_candidate = second.clone();

    if !first_candidate.try_consume(cost) || !second_candidate.try_consume(cost) {
        return false;
    }

    *first = first_candidate;
    *second = second_candidate;
    true
}

#[cfg(test)]
mod atomic_limit_tests {
    use super::*;

    #[test]
    fn consumes_both_buckets_when_both_allow() {
        let mut peer = TokenBucket::new(10, 1);
        let mut ip = TokenBucket::new(20, 1);

        assert!(try_consume_both(&mut peer, &mut ip, 5));
        assert_eq!(peer.tokens, 5 * TOKEN_SCALE);
        assert_eq!(ip.tokens, 15 * TOKEN_SCALE);
    }

    #[test]
    fn does_not_consume_either_bucket_when_peer_rejects() {
        let mut peer = TokenBucket::new(4, 1);
        let mut ip = TokenBucket::new(20, 1);

        assert!(!try_consume_both(&mut peer, &mut ip, 5));
        assert_eq!(peer.tokens, 4 * TOKEN_SCALE);
        assert_eq!(ip.tokens, 20 * TOKEN_SCALE);
    }

    #[test]
    fn does_not_consume_either_bucket_when_ip_rejects() {
        let mut peer = TokenBucket::new(20, 1);
        let mut ip = TokenBucket::new(4, 1);

        assert!(!try_consume_both(&mut peer, &mut ip, 5));
        assert_eq!(peer.tokens, 20 * TOKEN_SCALE);
        assert_eq!(ip.tokens, 4 * TOKEN_SCALE);
    }
}
