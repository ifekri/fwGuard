//! Injectable clock for deterministic tests and conservative timestamps.

use std::sync::RwLock;

use chrono::{DateTime, Utc};

/// Source of UTC time.
pub trait Clock: Send + Sync {
    /// Current UTC time.
    fn now_utc(&self) -> DateTime<Utc>;
}

/// Real system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Controllable clock for tests.
#[derive(Debug)]
pub struct FixedClock {
    now: RwLock<DateTime<Utc>>,
}

impl FixedClock {
    /// Build a fixed clock at the given instant.
    pub fn new(now: DateTime<Utc>) -> Self {
        Self {
            now: RwLock::new(now),
        }
    }

    /// Move the clock forward or backward explicitly.
    pub fn set(&self, now: DateTime<Utc>) {
        if let Ok(mut guard) = self.now.write() {
            *guard = now;
        }
    }
}

impl Clock for FixedClock {
    fn now_utc(&self) -> DateTime<Utc> {
        self.now
            .read()
            .map(|guard| *guard)
            .unwrap_or_else(|_| DateTime::<Utc>::UNIX_EPOCH)
    }
}

/// Format an instant as RFC 3339 in UTC with second precision.
pub fn rfc3339(instant: DateTime<Utc>) -> String {
    instant.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn fixed_clock_reports_exact_instant() {
        let instant = Utc
            .with_ymd_and_hms(2026, 12, 1, 12, 0, 0)
            .single()
            .expect("time");
        let clock = FixedClock::new(instant);
        assert_eq!(clock.now_utc(), instant);
    }

    #[test]
    fn fixed_clock_can_move_backward_conservatively_for_tests() {
        let first = Utc
            .with_ymd_and_hms(2026, 12, 1, 12, 0, 0)
            .single()
            .expect("time");
        let second = Utc
            .with_ymd_and_hms(2026, 11, 30, 12, 0, 0)
            .single()
            .expect("time");
        let clock = FixedClock::new(first);
        clock.set(second);
        assert_eq!(clock.now_utc(), second);
    }

    #[test]
    fn rfc3339_is_utc_with_z() {
        let instant = Utc
            .with_ymd_and_hms(2026, 12, 1, 0, 0, 0)
            .single()
            .expect("time");
        assert_eq!(rfc3339(instant), "2026-12-01T00:00:00Z");
    }
}
