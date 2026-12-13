//! Restarting the router and waiting until it is really back.
use crate::config::Transport;
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::number;
use crate::router::{Call, Exec, Router};
use std::time::{Duration, Instant};

pub trait Clock {
    /// Time since some fixed moment.
    fn now(&self) -> Duration;
    fn sleep(&self, time: Duration);
}

pub struct SystemClock(Instant);

impl Default for SystemClock {
    fn default() -> Self {
        SystemClock(Instant::now())
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
    fn sleep(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

const POLL: Duration = Duration::from_secs(5);
/// On the router itself: how long a restart may take to end this program.
const ENDS_WITHIN: Duration = Duration::from_secs(180);

/// Whether openwrtctl runs on the router itself, so that a restart ends it too and nothing can
/// wait for the router to come back.
pub fn ends_with_router(ctx: &Ctx) -> bool {
    ctx.config.router.transport == Transport::Local
}
/// A router that is starting can reject sign-ins for a moment.
const SIGN_IN_PATIENCE: Duration = Duration::from_secs(60);

/// How long the router was running at some moment.
#[derive(Debug, Clone, Copy)]
pub struct Mark {
    uptime: u64,
    at: Duration,
}

impl Mark {
    pub fn now(router: &dyn Router, clock: &dyn Clock) -> Result<Self> {
        let at = clock.now();
        let uptime = uptime(router)?;
        Ok(Mark { uptime, at })
    }
    /// Whether a router with this uptime has restarted since. A quick restart can already have
    /// a higher uptime than a router that had just been started before.
    fn restarted(&self, uptime: u64, now: Duration) -> bool {
        uptime < self.uptime || Duration::from_secs(uptime) <= now.saturating_sub(self.at)
    }
}

pub fn uptime(router: &dyn Router) -> Result<u64> {
    let info = router.call(&Call::read("system", "info"))?;
    number(&info, "uptime")
        .ok_or_else(|| Error::failed("the router does not say how long it has been running"))
}

/// Tells the router to restart. Losing the connection meanwhile is expected.
pub fn restart(router: &dyn Router) -> Result<()> {
    restart_answered(router).map(|_| ())
}

/// Like `restart`. `false`: there was no clean answer, which a restart causes, but also a ubus that
/// does not run or a shell that ended; only `until_back` can tell.
pub fn restart_answered(router: &dyn Router) -> Result<bool> {
    let refused = |e: &Error| {
        matches!(
            e,
            Error::Ubus {
                code: 2 | 3 | 4 | 6 | 8,
                ..
            }
        )
    };
    let mut result = router.call(&Call::write("system", "reboot"));
    if result.as_ref().is_err_and(refused) {
        // What LuCI may use when the sign-in has limited rights.
        result = router.call(&Call::write("rpc-sys", "reboot"));
    }
    if result.as_ref().is_err_and(refused) {
        return router
            .exec(&Exec::write(["reboot"]))
            .and_then(|o| o.ok("reboot"))
            .map(|_| true);
    }
    match result {
        Ok(_) => Ok(true),
        Err(e) if lost(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether the connection broke, which a restart also causes.
pub fn lost(e: &Error) -> bool {
    matches!(
        e,
        Error::Unreachable(_) | Error::Failed(_) | Error::Ubus { code: 7 | 10, .. }
    )
}

/// Waits until the router answers again after a restart and returns its uptime. On the router
/// itself the restart ends this program first; it only notices when the restart does not come.
pub fn until_back(ctx: &Ctx, clock: &dyn Clock, mark: Mark, limit: Duration) -> Result<u64> {
    let mut limit = limit;
    if ends_with_router(ctx) {
        super::progress(
            "openwrtctl runs on the router itself and ends when it restarts, so it cannot see it \
             come back. Sign in again in a few minutes.",
        );
        limit = limit.min(ENDS_WITHIN);
    }
    let started = clock.now();
    let mut rejected: Option<Duration> = None;
    let mut still_running = false;
    let mut last = String::new();
    while clock.now().saturating_sub(started) < limit {
        clock.sleep(POLL);
        let answer = ctx
            .router
            .reconnect()
            .and_then(|()| uptime(ctx.router.as_ref()));
        match answer {
            Ok(up) if mark.restarted(up, clock.now()) => return Ok(up),
            Ok(_) => still_running = true,
            // It will not get better, and the user has to see it.
            Err(e @ (Error::IdentityChanged { .. } | Error::NeedInput { .. })) => return Err(e),
            Err(e @ Error::SignIn(_)) => {
                still_running = false;
                let since = *rejected.get_or_insert(clock.now());
                if clock.now().saturating_sub(since) >= SIGN_IN_PATIENCE {
                    return Err(e);
                }
            }
            Err(e) => {
                still_running = false;
                rejected = None;
                last = e.to_string();
            }
        }
    }
    if still_running {
        return Err(Error::failed("the router answers but did not restart"));
    }
    Err(Error::Unreachable(format!(
        "the router did not answer within {} minutes after the restart{}{last}",
        limit.as_secs() / 60,
        if last.is_empty() { "" } else { ": " }
    )))
}

#[cfg(test)]
mod tests {
    use super::super::testenv::FakeClock;
    use super::*;
    use crate::testing::{FakeRouter, ubus_error};
    use serde_json::json;

    /// Answers `system info` with these uptimes; `None` is a router that does not answer.
    fn router(answers: Vec<Option<u64>>) -> FakeRouter {
        let mut answers = answers.into_iter();
        let mut last = None;
        FakeRouter::new().handle(move |c| {
            (c.method == "info").then(|| {
                last = answers.next().unwrap_or(last);
                match last {
                    Some(u) => Ok(json!({ "uptime": u })),
                    None => Err(Error::Unreachable("no route".into())),
                }
            })
        })
    }
    fn wait(answers: Vec<Option<u64>>) -> Result<u64> {
        let (r, clock) = (router(answers), FakeClock::default());
        let mark = Mark::now(&r, &clock)?;
        until_back(&r.ctx(), &clock, mark, Duration::from_secs(60))
    }

    #[test]
    fn back_only_with_a_lower_uptime() {
        assert_eq!(
            wait(vec![Some(900), Some(905), None, None, Some(12)]).unwrap(),
            12
        );
        // It had been running for 8 seconds, and is back with 9 after 20.
        assert_eq!(wait(vec![Some(8), None, None, None, Some(9)]).unwrap(), 9);
    }

    #[test]
    fn a_router_that_keeps_running_is_not_back() {
        let e = wait((0..40).map(|i| Some(900 + i * 5)).collect()).unwrap_err();
        assert!(e.to_string().contains("did not restart"), "{e}");
    }

    #[test]
    fn on_the_router_itself_only_a_restart_that_does_not_come_is_noticed() {
        let (r, clock) = (router(vec![Some(900)]), FakeClock::default());
        let mut ctx = r.ctx();
        ctx.config.router.transport = Transport::Local;
        assert!(ends_with_router(&ctx));
        let mark = Mark::now(&r, &clock).unwrap();
        let e = until_back(&ctx, &clock, mark, Duration::from_secs(900)).unwrap_err();
        assert!(e.to_string().contains("did not restart"), "{e}");
        assert!(clock.now() <= ENDS_WITHIN + POLL, "{:?}", clock.now());
    }

    #[test]
    fn a_router_that_stays_away_is_unreachable() {
        let e = wait(vec![Some(900), None]).unwrap_err();
        assert_eq!(e.exit_code(), 6);
        assert!(e.to_string().contains("no route"), "{e}");
    }

    #[test]
    fn the_connection_may_break_but_not_be_refused() {
        let broken = FakeRouter::new()
            .handle(|c| (c.method == "reboot").then(|| Err(Error::Unreachable("gone".into()))));
        restart(&broken).unwrap();
        assert_eq!(broken.writes().len(), 1);
        let limited =
            FakeRouter::new()
                .fails("system", "reboot", 6)
                .on("rpc-sys", "reboot", json!(null));
        restart(&limited).unwrap();
        let refused =
            FakeRouter::new().handle(|c| (c.method == "reboot").then(|| Err(ubus_error(c, 6))));
        assert!(restart(&refused).is_err());
        let read_only = crate::router::ReadOnly(FakeRouter::new());
        assert!(matches!(restart(&read_only), Err(Error::ReadOnly(_))));
    }
}
