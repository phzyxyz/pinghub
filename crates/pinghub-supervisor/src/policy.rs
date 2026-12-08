//! What to do when a child exits. Kept pure so the restart rules can be tested
//! without spawning a process.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Intent {
    Natural,
    UserStop,
    Restart,
    Reload,
    /// Immediate respawn. Watch, memory, and cron triggers use `Reload` so
    /// several instances are replaced one at a time.
    #[allow(dead_code)]
    Watch,
    #[allow(dead_code)]
    Memory,
    #[allow(dead_code)]
    CronRestart,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitInput {
    pub kind_cron: bool,
    pub desired_online: bool,
    pub within_target: bool,
    pub autorestart: bool,
    pub min_uptime_ms: u64,
    pub max_restarts: u32,
    pub restart_delay_ms: u64,
    pub exp_backoff: bool,
    pub uptime_ms: u64,
    pub unstable: u32,
    pub code: Option<i32>,
    pub intent: Intent,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitAction {
    /// Leave the instance down. `AwaitReload` is a down that the rolling
    /// reload will replace.
    Down { status: &'static str, unstable: u32, await_reload: bool },
    Spawn { delay_ms: u64, unstable: u32 },
}

pub fn on_exit(input: &ExitInput) -> ExitAction {
    if matches!(input.intent, Intent::Reload) && input.desired_online && input.within_target {
        return ExitAction::Down {
            status: "launching",
            unstable: 0,
            await_reload: true,
        };
    }
    if !input.desired_online || !input.within_target || matches!(input.intent, Intent::UserStop) {
        return ExitAction::Down {
            status: "stopped",
            unstable: input.unstable,
            await_reload: false,
        };
    }
    if matches!(
        input.intent,
        Intent::Restart | Intent::Watch | Intent::Memory | Intent::CronRestart
    ) {
        return ExitAction::Spawn {
            delay_ms: 0,
            unstable: 0,
        };
    }

    let unstable = if input.uptime_ms < input.min_uptime_ms {
        input.unstable.saturating_add(1)
    } else {
        0
    };
    if input.autorestart && unstable <= input.max_restarts {
        let delay = backoff(input.restart_delay_ms, input.exp_backoff, unstable);
        return ExitAction::Spawn { delay_ms: delay, unstable };
    }
    if input.kind_cron {
        return ExitAction::Down {
            status: "scheduled",
            unstable,
            await_reload: false,
        };
    }
    if input.autorestart {
        return ExitAction::Down {
            status: "errored",
            unstable,
            await_reload: false,
        };
    }
    ExitAction::Down {
        status: if input.code == Some(0) { "stopped" } else { "errored" },
        unstable,
        await_reload: false,
    }
}

fn backoff(base: u64, exp: bool, unstable: u32) -> u64 {
    if !exp {
        return base;
    }
    let base = base.max(100);
    let shift = unstable.saturating_sub(1).min(6);
    base.saturating_mul(1u64 << shift)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn natural() -> ExitInput {
        ExitInput {
            kind_cron: false,
            desired_online: true,
            within_target: true,
            autorestart: true,
            min_uptime_ms: 1000,
            max_restarts: 16,
            restart_delay_ms: 0,
            exp_backoff: false,
            uptime_ms: 50,
            unstable: 0,
            code: Some(1),
            intent: Intent::Natural,
        }
    }

    #[test]
    fn fast_crash_restarts_until_the_cap() {
        let mut input = natural();
        assert!(matches!(on_exit(&input), ExitAction::Spawn { unstable: 1, .. }));
        input.unstable = 15;
        assert!(matches!(on_exit(&input), ExitAction::Spawn { unstable: 16, .. }));
        input.unstable = 16;
        assert!(matches!(
            on_exit(&input),
            ExitAction::Down { status: "errored", .. }
        ));
    }

    #[test]
    fn stable_run_resets_the_unstable_count() {
        let mut input = natural();
        input.uptime_ms = 5_000;
        input.unstable = 4;
        assert!(matches!(on_exit(&input), ExitAction::Spawn { unstable: 0, .. }));
    }

    #[test]
    fn user_stop_stays_down() {
        let mut input = natural();
        input.intent = Intent::UserStop;
        assert!(matches!(on_exit(&input), ExitAction::Down { status: "stopped", .. }));
    }

    #[test]
    fn reload_hands_off_to_the_rolling_start() {
        let mut input = natural();
        input.intent = Intent::Reload;
        assert!(matches!(
            on_exit(&input),
            ExitAction::Down { await_reload: true, .. }
        ));
    }

    #[test]
    fn clean_exit_without_autorestart_stops() {
        let mut input = natural();
        input.autorestart = false;
        input.code = Some(0);
        input.uptime_ms = 5_000;
        assert!(matches!(on_exit(&input), ExitAction::Down { status: "stopped", .. }));
    }

    #[test]
    fn cron_returns_to_the_schedule() {
        let mut input = natural();
        input.kind_cron = true;
        input.autorestart = false;
        input.code = Some(1);
        assert!(matches!(
            on_exit(&input),
            ExitAction::Down { status: "scheduled", .. }
        ));
    }

    #[test]
    fn exponential_backoff_doubles() {
        let mut input = natural();
        input.exp_backoff = true;
        input.restart_delay_ms = 100;
        input.unstable = 2;
        assert!(matches!(on_exit(&input), ExitAction::Spawn { delay_ms: 400, unstable: 3 }));
    }
}
