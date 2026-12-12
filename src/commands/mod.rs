pub mod access;
pub mod configure;
pub mod inspect;
pub mod maintain;
pub mod secure;
pub mod serve;

use crate::context::Ctx;
use crate::error::Result;
use crate::outcome::Outcome;

#[derive(Debug, clap::Subcommand)]
pub enum Command {
    /// Write the configuration and test the connection
    Setup(access::setup::Args),
    /// Check configuration, address, identity, sign-in and permissions
    Doctor(access::doctor::Args),
    /// Show how openwrtctl is connected
    Whoami(access::whoami::Args),
    /// Show or reset the trusted SSH host key or TLS certificate
    Trust(access::trust::Args),
    /// Create or show the configuration
    Config(access::config::Args),
    /// List ubus objects or call any of them
    Ubus(access::ubus::Args),
    /// Run a program on the router
    Exec(access::exec::Args),
    /// Model, OpenWrt version, uptime and internet connection
    Status(inspect::status::Args),
    /// Memory, flash, load, temperature, links and errors in the log
    Health(inspect::health::Args),
    /// Devices on the network: leases, Wi-Fi signal and names
    Clients(inspect::clients::Args),
    /// Bytes and current rate per interface
    Traffic(inspect::traffic::Args),
    /// Listening services and who can reach them
    Ports(inspect::ports::Args),
    /// System log, filtered by program, level or text
    Logs(inspect::logs::Args),
    /// Read or change any setting
    Uci(configure::uci::Args),
    /// Show or change interfaces, addresses and routes
    Net(configure::net::Args),
    /// Show or change radios and wireless networks
    Wifi(configure::wifi::Args),
    /// Zones, rules and port forwards
    Firewall(configure::firewall::Args),
    /// Address pool, fixed leases and local DNS names
    Dhcp(configure::dhcp::Args),
    /// Host name, time zone and time servers
    System(configure::system::Args),
    /// List, search, install or remove packages
    Pkg(maintain::pkg::Args),
    /// List, start, stop, enable or disable services
    Service(maintain::service::Args),
    /// Save or restore the configuration
    Backup(maintain::backup::Args),
    /// Check for, download and install a new OpenWrt release
    Upgrade(maintain::upgrade::Args),
    /// Restart the router and wait until it is back
    Reboot(maintain::reboot::Args),
    /// Find risky settings and fix them
    Audit(secure::audit::Args),
    /// Check health and security; push changes to a webhook
    Alert(secure::alert::Args),
    /// Model Context Protocol server on stdio
    Mcp(serve::mcp::Args),
}

pub fn run(ctx: &Ctx, command: &Command) -> Result<Outcome> {
    match command {
        Command::Setup(a) => access::setup::run(ctx, a),
        Command::Doctor(a) => access::doctor::run(ctx, a),
        Command::Whoami(a) => access::whoami::run(ctx, a),
        Command::Trust(a) => access::trust::run(ctx, a),
        Command::Config(a) => access::config::run(ctx, a),
        Command::Ubus(a) => access::ubus::run(ctx, a),
        Command::Exec(a) => access::exec::run(ctx, a),
        Command::Status(a) => inspect::status::run(ctx, a),
        Command::Health(a) => inspect::health::run(ctx, a),
        Command::Clients(a) => inspect::clients::run(ctx, a),
        Command::Traffic(a) => inspect::traffic::run(ctx, a),
        Command::Ports(a) => inspect::ports::run(ctx, a),
        Command::Logs(a) => inspect::logs::run(ctx, a),
        Command::Uci(a) => configure::uci::run(ctx, a),
        Command::Net(a) => configure::net::run(ctx, a),
        Command::Wifi(a) => configure::wifi::run(ctx, a),
        Command::Firewall(a) => configure::firewall::run(ctx, a),
        Command::Dhcp(a) => configure::dhcp::run(ctx, a),
        Command::System(a) => configure::system::run(ctx, a),
        Command::Pkg(a) => maintain::pkg::run(ctx, a),
        Command::Service(a) => maintain::service::run(ctx, a),
        Command::Backup(a) => maintain::backup::run(ctx, a),
        Command::Upgrade(a) => maintain::upgrade::run(ctx, a),
        Command::Reboot(a) => maintain::reboot::run(ctx, a),
        Command::Audit(a) => secure::audit::run(ctx, a),
        Command::Alert(a) => secure::alert::run(ctx, a),
        Command::Mcp(a) => serve::mcp::run(ctx, a),
    }
}
