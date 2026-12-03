use primitive_types::{U256, U512};

pub fn hash_meets_target(hash: &[u8; 32], target: U256) -> bool {
    U256::from_big_endian(hash) <= target
}

pub fn calculate_next_target(
    previous_target: U256,
    actual_timespan: u64,
    expected_timespan: u64,
    pow_limit: U256,
    adjustment_factor: u64,
) -> Result<U256, String> {
    if expected_timespan == 0 {
        return Err(String::from("Expected timespan must be greater than zero"));
    }

    if adjustment_factor < 2 {
        return Err(String::from("Adjustment factor must be at least 2"));
    }

    if previous_target.is_zero() || pow_limit.is_zero() {
        return Err(String::from("Targets must be greater than zero"));
    }

    if previous_target > pow_limit {
        return Err(String::from("Previous target exceeds proof-of-work limit"));
    }

    let minimum_timespan = (expected_timespan / adjustment_factor).max(1);
    let maximum_timespan = expected_timespan.saturating_mul(adjustment_factor);

    let bounded_timespan = actual_timespan.clamp(minimum_timespan, maximum_timespan);

    let previous_bytes = previous_target.to_big_endian();
    let previous_wide = U512::from_big_endian(&previous_bytes);

    let limit_bytes = pow_limit.to_big_endian();
    let limit_wide = U512::from_big_endian(&limit_bytes);

    let adjusted = previous_wide * U512::from(bounded_timespan) / U512::from(expected_timespan);

    if adjusted >= limit_wide {
        return Ok(pow_limit);
    }

    let adjusted_bytes = adjusted.to_big_endian();
    let next_target = U256::from_big_endian(&adjusted_bytes[32..]);

    if next_target.is_zero() {
        return Ok(U256::one());
    }

    Ok(next_target)
}

pub fn calculate_block_work(target: U256) -> Result<U512, String> {
    if target.is_zero() {
        return Err(String::from(
            "Proof-of-work target must be greater than zero",
        ));
    }

    let numerator = U512::one() << 256;
    let target_bytes = target.to_big_endian();
    let denominator = U512::from_big_endian(&target_bytes) + U512::one();

    let quotient = numerator / denominator;
    Ok(quotient)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maximum_target_requires_one_work_unit() {
        assert_eq!(calculate_block_work(U256::MAX).unwrap(), U512::one());
    }

    #[test]
    fn target_one_requires_half_range_work() {
        assert_eq!(
            calculate_block_work(U256::one()).unwrap(),
            U512::one() << 255
        );
    }

    #[test]
    fn non_divisible_target_uses_floor_rounding() {
        let expected = (U512::one() << 256) / U512::from(3);
        assert_eq!(calculate_block_work(U256::from(2)).unwrap(), expected);
    }

    #[test]
    fn zero_target_is_rejected_for_work_calculation() {
        assert!(calculate_block_work(U256::zero()).is_err());
    }

    #[test]
    fn accepts_hash_equal_to_target() {
        let hash = [0u8; 32];
        assert!(hash_meets_target(&hash, U256::zero()));
    }

    #[test]
    fn rejects_hash_above_target() {
        let mut hash = [0u8; 32];
        hash[31] = 1;

        assert!(!hash_meets_target(&hash, U256::zero()));
    }

    #[test]
    fn unchanged_timespan_keeps_target() {
        let target = U256::from(1000);
        assert_eq!(
            calculate_next_target(target, 1000, 1000, U256::MAX, 4).unwrap(),
            target
        );
    }

    #[test]
    fn faster_blocks_reduce_target() {
        let target = U256::from(1000);
        assert_eq!(
            calculate_next_target(target, 250, 1000, U256::MAX, 4).unwrap(),
            U256::from(250)
        );
    }

    #[test]
    fn slower_blocks_increase_target() {
        let target = U256::from(1000);
        assert_eq!(
            calculate_next_target(target, 4000, 1000, U256::MAX, 4).unwrap(),
            U256::from(4000)
        );
    }

    #[test]
    fn target_never_exceeds_pow_limit() {
        let target = U256::from(1000);
        let limit = U256::from(1500);

        assert_eq!(
            calculate_next_target(target, 4000, 1000, limit, 4).unwrap(),
            limit
        );
    }

    #[test]
    fn extreme_fast_timespan_is_limited_to_fourfold() {
        let target = U256::from(1000);

        assert_eq!(
            calculate_next_target(target, 1, 1000, U256::MAX, 4).unwrap(),
            U256::from(250)
        );
    }

    #[test]
    fn zero_actual_timespan_uses_minimum_adjustment() {
        let target = U256::from(1000);

        assert_eq!(
            calculate_next_target(target, 0, 1000, U256::MAX, 4).unwrap(),
            U256::from(250)
        );
    }

    #[test]
    fn rejects_zero_expected_timespan() {
        assert!(calculate_next_target(U256::from(1000), 100, 0, U256::MAX, 4).is_err());
    }

    #[test]
    fn rejects_invalid_adjustment_factor() {
        assert!(calculate_next_target(U256::from(1000), 100, 1000, U256::MAX, 1).is_err());
    }

    #[test]
    fn rejects_zero_targets() {
        assert!(calculate_next_target(U256::zero(), 100, 1000, U256::MAX, 4).is_err());

        assert!(calculate_next_target(U256::from(1000), 100, 1000, U256::zero(), 4).is_err());
    }

    #[test]
    fn rejects_previous_target_above_pow_limit() {
        assert!(calculate_next_target(U256::from(2000), 100, 1000, U256::from(1000), 4).is_err());
    }

    #[test]
    fn large_target_arithmetic_does_not_overflow() {
        let target = U256::MAX / U256::from(2);

        assert_eq!(
            calculate_next_target(target, 4000, 1000, U256::MAX, 4).unwrap(),
            U256::MAX
        );
    }

    #[test]
    fn adjusted_target_never_becomes_zero() {
        assert_eq!(
            calculate_next_target(U256::one(), 1, 1000, U256::MAX, 4).unwrap(),
            U256::one()
        );
    }

    #[test]
    fn minimum_timespan_never_becomes_zero() {
        let target = U256::from(1000);
        assert_eq!(
            calculate_next_target(target, 0, 1, U256::MAX, 4).unwrap(),
            target
        );
    }

    #[test]
    fn maximum_timespan_saturation_is_safe() {
        let target = U256::from(1000);
        let expected = u64::MAX / 2 + 1;
        assert_eq!(
            calculate_next_target(target, u64::MAX, expected, U256::MAX, 4).unwrap(),
            U256::from(1999)
        );
    }
}
