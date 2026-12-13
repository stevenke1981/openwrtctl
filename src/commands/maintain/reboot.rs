use super::wait::{Mark, ends_with_router, restart, restart_answered, until_back};
use super::{Env, progress};
use crate::context::Ctx;
use crate::error::{Error, Result};
use crate::model::release::Board;
use crate::outcome::{Outcome, safe};
use serde_json::json;
use std::time::Duration;

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Do not wait until the router is back
    #[arg(long)]
    pub no_wait: bool,
    /// Give up waiting after this many seconds
    #[arg(long, value_name = "SECONDS", default_value_t = 300)]
    pub timeout: u64,
    /// Only show what would be done
    #[arg(long)]
    pub dry_run: bool,
}

pub fn run(ctx: &Ctx, args: &Args) -> Result<Outcome> {
    run_with(ctx, args, &Env::real()?)
}

fn run_with(ctx: &Ctx, args: &Args, env: &Env) -> Result<Outcome> {
    let router = ctx.router.as_ref();
    let board = Board::load(router)?;
    let name = safe(&format!("{} ({})", board.hostname, board.model));
    if args.dry_run {
        return Ok(Outcome::new(
            json!({"restarted": false, "dry_run": true}),
            format!("Would restart {name}.\n"),
        ));
    }
    let here = ends_with_router(ctx);
    let ends = match here {
        true => " openwrtctl runs on it and ends too.",
        false => "",
    };
    ctx.confirm(&format!(
        "Restart {name}? Every connection through it breaks for about a minute.{ends}"
    ))?;
    let mark = Mark::now(router, env.clock.as_ref())?;
    if here {
        // Nothing can wait for the router to come back: the restart ends this program.
        progress(&format!(
            "Restarting {name}. openwrtctl runs on it and ends now as well."
        ));
        if !restart_answered(router)? {
            // No clean answer: if this program is still running a while later, it did not restart.
            let limit = Duration::from_secs(args.timeout);
            let uptime = until_back(ctx, env.clock.as_ref(), mark, limit)?;
            return Ok(Outcome::new(
                json!({"restarted": true, "uptime": uptime}),
                format!("{name} is back.\n"),
            ));
        }
        return Ok(Outcome::new(
            json!({"restarted": null, "requested": true}),
            format!(
                "{name} restarts now. openwrtctl runs on it and ends with it, so it cannot check that it comes back: sign in again in a minute or two.\n"
            ),
        ));
    }
    restart(router)?;
    if args.no_wait {
        return Ok(Outcome::new(
            json!({"restarted": null, "requested": true}),
            format!("{name} was told to restart; not checked whether it comes back.\n"),
        ));
    }
    progress("Waiting until the router is back ...");
    let limit = Duration::from_secs(args.timeout);
    let uptime = until_back(ctx, env.clock.as_ref(), mark, limit).map_err(|e| match e {
        Error::Unreachable(m) => Error::Unreachable(format!(
            "{m}. It may still be starting; check its power and LEDs"
        )),
        e => e,
    })?;
    Ok(Outcome::new(
        json!({"restarted": true, "uptime": uptime}),
        format!("{name} is back.\n"),
    ))
}

#[cfg(test)]
mod tests {
    use super::super::testenv::env;
    use super::*;
    use crate::download::FakeFetch;
    use crate::testing::FakeRouter;

    fn router() -> FakeRouter {
        let mut asked = 0;
        FakeRouter::new()
            .on(
                "system",
                "board",
                json!({"hostname": "gate", "model": "Acme One"}),
            )
            .on("system", "reboot", json!(null))
            .handle(move |c| {
                (c.method == "info").then(|| {
                    asked += 1;
                    Ok(json!({"uptime": if asked == 1 { 5000 } else { 20 }}))
                })
            })
    }
    fn go(r: &FakeRouter, yes: bool, no_wait: bool, dry_run: bool) -> Result<Outcome> {
        let mut ctx = r.ctx();
        ctx.yes = yes;
        let args = Args {
            no_wait,
            timeout: 60,
            dry_run,
        };
        run_with(&ctx, &args, &env(&FakeFetch::default(), "x".as_ref()))
    }

    #[test]
    fn nothing_is_sent_without_confirmation() {
        let r = router();
        assert_eq!(go(&r, false, false, false).unwrap_err().exit_code(), 3);
        go(&r, true, false, true).unwrap();
        assert!(r.writes().is_empty());
    }

    #[test]
    fn on_the_router_itself_it_does_not_wait_for_itself() {
        let r = router();
        let mut ctx = r.ctx();
        ctx.yes = true;
        ctx.config.router.transport = crate::config::Transport::Local;
        let args = Args {
            no_wait: false,
            timeout: 60,
            dry_run: false,
        };
        let o = run_with(&ctx, &args, &env(&FakeFetch::default(), "x".as_ref())).unwrap();
        assert_eq!(o.data, json!({"restarted": null, "requested": true}));
        assert!(o.text.contains("ends with it"), "{}", o.text);
        assert_eq!(r.writes().len(), 1);
        let info = |s: &&crate::testing::Sent| matches!(s, crate::testing::Sent::Call(c) if c.method == "info");
        assert_eq!(r.sent().iter().filter(info).count(), 1, "never waits");
    }

    #[test]
    fn on_the_router_itself_a_failed_request_is_not_a_restart() {
        // ubus does not run, so `system reboot` fails, and the router keeps running.
        let failed = Error::failed("system reboot failed: ubus is not running");
        let r = FakeRouter::new()
            .on(
                "system",
                "board",
                json!({"hostname": "gate", "model": "Acme One"}),
            )
            .on("system", "info", json!({"uptime": 5000}))
            .handle(move |c| (c.method == "reboot").then(|| Err(failed.clone())));
        let mut ctx = r.ctx();
        ctx.yes = true;
        ctx.config.router.transport = crate::config::Transport::Local;
        let args = Args {
            no_wait: false,
            timeout: 60,
            dry_run: false,
        };
        let e = run_with(&ctx, &args, &env(&FakeFetch::default(), "x".as_ref())).unwrap_err();
        assert!(e.to_string().contains("did not restart"), "{e}");
    }

    #[test]
    fn restarts_and_waits() {
        let r = router();
        let o = go(&r, true, false, false).unwrap();
        assert_eq!(o.data, json!({"restarted": true, "uptime": 20}));
        assert_eq!(r.writes().len(), 1);
        let o = go(&router(), true, true, false).unwrap();
        assert!(o.text.contains("not checked"));
    }
}
