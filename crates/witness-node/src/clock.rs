use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy)]
pub(crate) struct ClockSample {
    pub monotonic: Instant,
    pub wall: SystemTime,
}

pub(crate) trait ClockSource: Send + Sync {
    fn sample(&self) -> ClockSample;
    fn is_synchronized(&self) -> bool;
}

struct SystemClock;

impl ClockSource for SystemClock {
    fn sample(&self) -> ClockSample {
        ClockSample {
            monotonic: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    fn is_synchronized(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: timex is a C struct of integers. Zero initializes modes
            // (read-only query) and all other fields before passing it to libc.
            unsafe {
                let mut state: libc::timex = std::mem::zeroed();
                let result = libc::adjtimex(&mut state);
                result >= 0 && result != libc::TIME_ERROR && state.status & libc::STA_UNSYNC == 0
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            // The config loader rejects require_clock_sync on this platform.
            false
        }
    }
}

struct Calibration {
    baseline: ClockSample,
    recovery_started: Option<Instant>,
}

pub(crate) struct Clock {
    source: Box<dyn ClockSource>,
    calibration: Mutex<Calibration>,
    require_sync: bool,
    recovery: Duration,
}

impl Clock {
    pub fn new(require_sync: bool, recovery_secs: u64) -> Self {
        Self::with_source(Box::new(SystemClock), require_sync, recovery_secs)
    }

    pub(crate) fn with_source(
        source: Box<dyn ClockSource>,
        require_sync: bool,
        recovery_secs: u64,
    ) -> Self {
        let baseline = source.sample();
        Self {
            source,
            calibration: Mutex::new(Calibration {
                baseline,
                recovery_started: None,
            }),
            require_sync,
            recovery: Duration::from_secs(recovery_secs),
        }
    }

    /// Return the timestamp from the exact wall-clock sample that passed the
    /// health check. Unhealthy clocks must never supply a signing timestamp.
    pub(crate) fn signing_time(&self) -> Option<u64> {
        // Sample with the lock held so concurrent handlers cannot process
        // samples out of monotonic order.
        let mut state = self.calibration.lock().ok()?;
        let now = self.source.sample();
        if let Some(started) = state.recovery_started {
            if now.monotonic.checked_duration_since(started)? < self.recovery {
                return None;
            }
            state.baseline = now;
            state.recovery_started = None;
        } else {
            let elapsed = now
                .monotonic
                .checked_duration_since(state.baseline.monotonic)?;
            let expected = state.baseline.wall.checked_add(elapsed)?;
            let drift = now
                .wall
                .duration_since(expected)
                .unwrap_or_else(|e| e.duration());
            if drift > Duration::from_secs(1) + elapsed / 1000 {
                tracing::warn!(?drift, "Detected a wall-clock step; suspending signing");
                state.recovery_started = Some(now.monotonic);
                return None;
            }
        }

        if self.require_sync && !self.source.is_synchronized() {
            return None;
        }
        Some(now.wall.duration_since(UNIX_EPOCH).ok()?.as_secs())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    #[derive(Clone)]
    pub(crate) struct FakeClock(Arc<Mutex<(ClockSample, bool)>>);

    impl FakeClock {
        pub(crate) fn new(wall_secs: u64) -> Self {
            Self(Arc::new(Mutex::new((
                ClockSample {
                    monotonic: Instant::now(),
                    wall: UNIX_EPOCH + Duration::from_secs(wall_secs),
                },
                true,
            ))))
        }

        pub(crate) fn advance(&self, monotonic: Duration, wall: Duration) {
            let mut reading = self.0.lock().unwrap();
            reading.0.monotonic += monotonic;
            reading.0.wall += wall;
        }
    }

    impl ClockSource for FakeClock {
        fn sample(&self) -> ClockSample {
            self.0.lock().unwrap().0
        }

        fn is_synchronized(&self) -> bool {
            self.0.lock().unwrap().1
        }
    }

    #[test]
    fn forward_step_is_detected_against_last_calibration_and_recovers() {
        let source = FakeClock::new(10_000);
        let clock = Clock::with_source(Box::new(source.clone()), false, 60);
        source.advance(Duration::from_secs(1000), Duration::from_secs(1002));
        // Exactly 1 s + 0.1% of 1000 s is allowed.
        assert_eq!(clock.signing_time(), Some(11_002));
        source.advance(Duration::ZERO, Duration::from_millis(1));
        assert_eq!(clock.signing_time(), None);
        source.advance(Duration::from_secs(59), Duration::from_secs(59));
        assert_eq!(clock.signing_time(), None);
        source.advance(Duration::from_secs(1), Duration::from_secs(1));
        assert_eq!(clock.signing_time(), Some(11_062));
        source.advance(Duration::from_secs(1), Duration::from_secs(1));
        assert_eq!(clock.signing_time(), Some(11_063));
    }

    #[test]
    fn backward_step_is_detected() {
        let source = FakeClock::new(10_000);
        let clock = Clock::with_source(Box::new(source.clone()), false, 60);
        source.0.lock().unwrap().0.wall -= Duration::from_secs(2);
        assert_eq!(clock.signing_time(), None);
    }

    #[test]
    fn kernel_sync_is_checked_only_when_required() {
        let source = FakeClock::new(10_000);
        let strict = Clock::with_source(Box::new(source.clone()), true, 60);
        let permissive = Clock::with_source(Box::new(source.clone()), false, 60);
        source.0.lock().unwrap().1 = false;
        assert_eq!(strict.signing_time(), None);
        assert_eq!(permissive.signing_time(), Some(10_000));
        source.0.lock().unwrap().1 = true;
        assert_eq!(strict.signing_time(), Some(10_000));
    }
}
