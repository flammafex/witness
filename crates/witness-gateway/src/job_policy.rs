use anyhow::{anyhow, Result};

/// Configuration which bounds the lifetime and backlog of attestation jobs.
/// The signing window is applied to the immutable attestation timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationJobPolicy {
    pub signing_window_secs: u64,
    pub workers: usize,
    pub max_active_jobs: u64,
}

impl AttestationJobPolicy {
    pub const DEFAULT_WORKERS: usize = 4;
    pub const DEFAULT_MAX_ACTIVE_JOBS: u64 = 1_000;
    pub const MAX_WORKERS: usize = 64;
    const MIN_SIGNING_WINDOW_SECS: u64 = 31;

    pub fn new(signing_window_secs: u64, workers: usize, max_active_jobs: u64) -> Result<Self> {
        if signing_window_secs < Self::MIN_SIGNING_WINDOW_SECS {
            return Err(anyhow!(
                "WITNESS_JOB_SIGNING_WINDOW_SECS must be greater than 30 seconds"
            ));
        }
        if workers == 0 || workers > Self::MAX_WORKERS {
            return Err(anyhow!(
                "WITNESS_ATTESTATION_WORKERS must be between 1 and {}",
                Self::MAX_WORKERS
            ));
        }
        if max_active_jobs == 0 {
            return Err(anyhow!("WITNESS_MAX_ACTIVE_JOBS must be nonzero"));
        }
        if signing_window_secs > i64::MAX as u64 || max_active_jobs > i64::MAX as u64 {
            return Err(anyhow!("job policy value exceeds SQLite integer range"));
        }
        Ok(Self {
            signing_window_secs,
            workers,
            max_active_jobs,
        })
    }

    pub fn from_env() -> Result<Self> {
        let window = std::env::var("WITNESS_JOB_SIGNING_WINDOW_SECS")
            .map_err(|_| anyhow!("WITNESS_JOB_SIGNING_WINDOW_SECS is required"))?
            .parse::<u64>()
            .map_err(|_| anyhow!("WITNESS_JOB_SIGNING_WINDOW_SECS must be an integer"))?;
        let workers = parse_env_or("WITNESS_ATTESTATION_WORKERS", Self::DEFAULT_WORKERS)?;
        let max_active_jobs =
            parse_env_or("WITNESS_MAX_ACTIVE_JOBS", Self::DEFAULT_MAX_ACTIVE_JOBS)?;
        Self::new(window, workers, max_active_jobs)
    }

    /// Permissive policy for unit fixtures which construct Storage directly.
    /// Production always uses `from_env`.
    pub(crate) fn for_tests() -> Self {
        Self {
            signing_window_secs: i64::MAX as u64,
            workers: Self::DEFAULT_WORKERS,
            max_active_jobs: i64::MAX as u64,
        }
    }

    pub fn deadline(&self, timestamp: u64) -> Option<u64> {
        timestamp.checked_add(self.signing_window_secs)
    }

    /// The complete lease must finish strictly before the exclusive deadline.
    pub fn attempt_fits(&self, timestamp: u64, now: u64, attempt_budget_secs: u64) -> bool {
        self.deadline(timestamp).is_some_and(|deadline| {
            now.checked_add(attempt_budget_secs)
                .is_some_and(|end| end < deadline)
        })
    }
}

fn parse_env_or<T>(name: &str, default: T) -> Result<T>
where
    T: std::str::FromStr,
{
    std::env::var(name)
        .map(|value| {
            value
                .parse()
                .map_err(|_| anyhow!("{name} must be an integer"))
        })
        .unwrap_or(Ok(default))
}

#[cfg(test)]
mod tests {
    use super::AttestationJobPolicy;

    #[test]
    fn deadline_and_attempt_are_exclusive() {
        let policy = AttestationJobPolicy::new(31, 1, 1).unwrap();
        assert_eq!(policy.deadline(100), Some(131));
        assert!(policy.attempt_fits(100, 100, 30));
        assert!(!policy.attempt_fits(100, 100, 31));
    }

    #[test]
    fn signing_window_must_be_greater_than_thirty_seconds() {
        for seconds in [0, 30] {
            let error = AttestationJobPolicy::new(seconds, 1, 1).unwrap_err();
            assert_eq!(
                error.to_string(),
                "WITNESS_JOB_SIGNING_WINDOW_SECS must be greater than 30 seconds"
            );
        }
        assert!(AttestationJobPolicy::new(31, 1, 1).is_ok());
    }
}
