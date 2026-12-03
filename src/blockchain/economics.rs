use super::chain::{
    COMMUNITY_ALLOCATION, DEVELOPMENT_ALLOCATION, FOUNDER_ALLOCATION, GAMES_REWARDS_ALLOCATION,
    MINING_BUDGET,
};
use super::transaction::is_valid_address;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisAllocations {
    pub founder: String,
    pub community: String,
    pub games_rewards: String,
    pub development: String,
}

impl GenesisAllocations {
    pub fn validate(&self) -> Result<(), String> {
        let addresses = [
            &self.founder,
            &self.community,
            &self.games_rewards,
            &self.development,
        ];

        for address in addresses {
            if !is_valid_address(address) {
                return Err("Invalid Genesis treasury address".to_string());
            }
        }

        for i in 0..addresses.len() {
            for j in (i + 1)..addresses.len() {
                if addresses[i] == addresses[j] {
                    return Err("Genesis treasury addresses must be unique".to_string());
                }
            }
        }

        let total = FOUNDER_ALLOCATION
            .checked_add(COMMUNITY_ALLOCATION)
            .and_then(|v| v.checked_add(GAMES_REWARDS_ALLOCATION))
            .and_then(|v| v.checked_add(DEVELOPMENT_ALLOCATION))
            .ok_or("Genesis allocation total overflow")?;

        if total != MINING_BUDGET {
            return Err(
                "Genesis allocations do not match the initial allocation budget".to_string(),
            );
        }

        Ok(())
    }

    pub fn entries(&self) -> [(&str, u64); 4] {
        [
            (&self.founder, FOUNDER_ALLOCATION),
            (&self.community, COMMUNITY_ALLOCATION),
            (&self.games_rewards, GAMES_REWARDS_ALLOCATION),
            (&self.development, DEVELOPMENT_ALLOCATION),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_allocations() -> GenesisAllocations {
        GenesisAllocations {
            founder: format!("SZ{}", "1".repeat(40)),
            community: format!("SZ{}", "2".repeat(40)),
            games_rewards: format!("SZ{}", "3".repeat(40)),
            development: format!("SZ{}", "4".repeat(40)),
        }
    }

    #[test]
    fn accepts_valid_unique_addresses() {
        assert!(sample_allocations().validate().is_ok());
    }

    #[test]
    fn rejects_invalid_address() {
        let mut allocations = sample_allocations();
        allocations.founder = "invalid".to_string();
        assert!(allocations.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_addresses() {
        let mut allocations = sample_allocations();
        allocations.community = allocations.founder.clone();
        assert!(allocations.validate().is_err());
    }
}

#[cfg(test)]
mod allocation_amount_tests {
    use super::*;

    #[test]
    fn allocation_amounts_match_approved_economics() {
        let allocations = GenesisAllocations {
            founder: String::new(),
            community: String::new(),
            games_rewards: String::new(),
            development: String::new(),
        };

        let amounts = allocations.entries().map(|(_, amount)| amount);

        assert_eq!(
            amounts,
            [
                2_100_000 * 100_000_000,
                2_520_000 * 100_000_000,
                10_500_000 * 100_000_000,
                5_880_000 * 100_000_000,
            ]
        );
    }
}
