use crate::context::Ctx;
use crate::error::Result;
use crate::outcome::{Outcome, table};

#[derive(Debug, clap::Args)]
pub struct Args {}

pub fn run(ctx: &Ctx, _args: &Args) -> Result<Outcome> {
    let s = ctx.router.session()?;
    let address = match s.client_address {
        Some(a) => a.to_string(),
        None => "unknown".into(),
    };
    let row = |name: &str, value: &str| vec![name.to_string(), value.to_string()];
    let text = table(&[
        row("Router", &s.host),
        row("Transport", &s.transport),
        row("User", &s.user),
        row("This computer", &address),
    ]);
    Ok(Outcome::new(s, text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::FakeRouter;

    #[test]
    fn shows_the_session() {
        let out = run(&FakeRouter::new().ctx(), &Args {}).unwrap();
        assert!(out.text.contains("192.0.2.100"));
        assert_eq!(out.data["user"], "root");
    }
}
