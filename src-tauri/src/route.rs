//! Per-account proxy route state machine (pure, unit-tested).
//!
//! Every account has its own upstream: none (Direct) or one HTTP/SOCKS5
//! proxy. The core safety rule is unchanged: while a proxy route is
//! desired but not yet verified (proxy answers + public IP proven
//! changed), that account's traffic stays blocked. `Connected` is only
//! reachable through `Verified`.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    /// Direct route, account webviews may load.
    Off,
    /// Switching routes; account traffic is blocked.
    Connecting,
    /// VPN/manual route verified; account webviews may load through it.
    Connected,
    /// Route failed; account traffic stays blocked (fail-closed).
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// User asked for a non-direct route (or startup restoring one).
    BeginConnect,
    /// Tunnel/proxy up and public IP proven different from the direct IP.
    Verified,
    /// Connect or probe failed, or the tunnel died mid-session.
    Failed,
    /// User asked to go back to direct.
    BeginDirect,
    /// Direct route is in place.
    DirectReady,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteMachine {
    pub phase: Phase,
}

impl Default for RouteMachine {
    fn default() -> Self {
        RouteMachine { phase: Phase::Off }
    }
}

impl RouteMachine {
    /// Account webviews may exist and load only in Off/Connected.
    pub fn traffic_allowed(&self) -> bool {
        matches!(self.phase, Phase::Off | Phase::Connected)
    }

    pub fn apply(&mut self, event: Event) -> Phase {
        self.phase = match (self.phase, event) {
            (_, Event::BeginConnect) => Phase::Connecting,
            (Phase::Connecting, Event::Verified) => Phase::Connected,
            // A verified event outside Connecting is a stale async result;
            // never let it unblock traffic.
            (phase, Event::Verified) => phase,
            (_, Event::Failed) => Phase::Failed,
            (_, Event::BeginDirect) => Phase::Connecting,
            (Phase::Connecting, Event::DirectReady) => Phase::Off,
            (phase, Event::DirectReady) => phase,
        };
        self.phase
    }
}

/// What the tunnel monitor should do after an observation.
///
/// Field bug v0.1.4: VPN connected, ~1 minute later "tunnel dropped",
/// repeat. The old monitor declared death after 3 failed `/readyz`
/// checks (~6 s). But `/readyz` only proves an ICMP pong from
/// 1.1.1.1 arrived within CheckAliveInterval+2 s — a provider that
/// rate-limits or drops ICMP makes a perfectly healthy TCP tunnel
/// look dead. Process exit is proof of death; a stale pong is only a
/// suspicion that must be cross-checked with a real TCP probe
/// through the tunnel before dropping the route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthAction {
    Keep,
    /// Pong has been stale long enough: probe the exit IP through
    /// the tunnel. Probe OK (changed IP) = tunnel fine, ICMP is
    /// just blocked. Probe failed/direct = really drop.
    CrossCheck,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Exit IP differs from direct: route is carrying traffic.
    Changed,
    /// Exit IP equals direct IP: possible leak, confirm once more.
    Direct,
    /// Probe could not complete (timeout, echo service down, ...).
    Failed,
}

/// Periodic exit-IP reverify decisions. A single failed probe is
/// never a drop (echo services rate-limit and time out); a direct-IP
/// result must be confirmed by a second probe before dropping.
#[derive(Debug, Default)]
pub struct ReverifyTracker {
    failed_probes: u32,
    direct_seen: bool,
}

impl ReverifyTracker {
    pub fn observe(&mut self, outcome: ProbeOutcome) -> HealthAction {
        match outcome {
            ProbeOutcome::Changed => {
                self.failed_probes = 0;
                self.direct_seen = false;
                HealthAction::Keep
            }
            ProbeOutcome::Direct => {
                if self.direct_seen {
                    self.direct_seen = false;
                    HealthAction::Drop
                } else {
                    self.direct_seen = true;
                    HealthAction::CrossCheck
                }
            }
            ProbeOutcome::Failed => {
                self.failed_probes += 1;
                if self.failed_probes >= 3 {
                    self.failed_probes = 0;
                    // Three minutes of failed probes: cross-check
                    // tunnel health before deciding. The caller
                    // drops only if the tunnel also looks dead.
                    HealthAction::CrossCheck
                } else {
                    HealthAction::Keep
                }
            }
        }
    }

    pub fn reset(&mut self) {
        self.failed_probes = 0;
        self.direct_seen = false;
    }
}

/// Whether two probed IP strings are the same address. String
/// comparison is not enough: echo services may return different
/// textual forms of one address (expanded vs compressed IPv6, or an
/// IPv4-mapped IPv6 form), and treating those as "changed" would
/// declare a leaking route verified. Unparseable values fall back
/// to string equality.
pub fn same_ip(a: &str, b: &str) -> bool {
    use std::net::IpAddr;
    match (a.trim().parse::<IpAddr>(), b.trim().parse::<IpAddr>()) {
        (Ok(left), Ok(right)) => normalize_ip(left) == normalize_ip(right),
        _ => a.trim() == b.trim(),
    }
}

fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    use std::net::IpAddr;
    match ip {
        // ::ffff:1.2.3.4 is the IPv4 address 1.2.3.4.
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

/// Decide whether a probed IP proves the route changed.
/// `direct_ip` may be unknown (probe failed); then a successful route
/// probe alone is accepted, because the tunnel health check already
/// proved traffic flows through the tunnel.
pub fn ip_proves_route_change(direct_ip: Option<&str>, route_ip: &str) -> bool {
    match direct_ip {
        Some(direct) => !same_ip(direct, route_ip),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_vpn_on_and_off() {
        let mut m = RouteMachine::default();
        assert!(m.traffic_allowed());
        assert_eq!(m.apply(Event::BeginConnect), Phase::Connecting);
        assert!(!m.traffic_allowed());
        assert_eq!(m.apply(Event::Verified), Phase::Connected);
        assert!(m.traffic_allowed());
        assert_eq!(m.apply(Event::BeginDirect), Phase::Connecting);
        assert!(!m.traffic_allowed());
        assert_eq!(m.apply(Event::DirectReady), Phase::Off);
        assert!(m.traffic_allowed());
    }

    #[test]
    fn failure_is_fail_closed() {
        let mut m = RouteMachine::default();
        m.apply(Event::BeginConnect);
        assert_eq!(m.apply(Event::Failed), Phase::Failed);
        assert!(!m.traffic_allowed());
        // Retry from Failed goes through Connecting again.
        assert_eq!(m.apply(Event::BeginConnect), Phase::Connecting);
        assert_eq!(m.apply(Event::Verified), Phase::Connected);
        // Tunnel dies mid-session: blocked again.
        assert_eq!(m.apply(Event::Failed), Phase::Failed);
        assert!(!m.traffic_allowed());
    }

    #[test]
    fn stale_verified_never_unblocks() {
        let mut m = RouteMachine::default();
        m.apply(Event::BeginConnect);
        m.apply(Event::Failed);
        // Late success from the cancelled attempt must not unblock.
        assert_eq!(m.apply(Event::Verified), Phase::Failed);
        assert!(!m.traffic_allowed());
    }

    #[test]
    fn failed_probes_are_tolerated_then_cross_checked() {
        let mut t = ReverifyTracker::default();
        assert_eq!(t.observe(ProbeOutcome::Failed), HealthAction::Keep);
        assert_eq!(t.observe(ProbeOutcome::Failed), HealthAction::Keep);
        assert_eq!(t.observe(ProbeOutcome::Failed), HealthAction::CrossCheck);
        // A good probe clears the failure count.
        assert_eq!(t.observe(ProbeOutcome::Failed), HealthAction::Keep);
        assert_eq!(t.observe(ProbeOutcome::Changed), HealthAction::Keep);
        assert_eq!(t.observe(ProbeOutcome::Failed), HealthAction::Keep);
        assert_eq!(t.observe(ProbeOutcome::Failed), HealthAction::Keep);
    }

    #[test]
    fn direct_ip_must_be_confirmed_before_drop() {
        let mut t = ReverifyTracker::default();
        assert_eq!(t.observe(ProbeOutcome::Direct), HealthAction::CrossCheck);
        assert_eq!(t.observe(ProbeOutcome::Direct), HealthAction::Drop);
        // Changed in between clears the suspicion.
        let mut t = ReverifyTracker::default();
        assert_eq!(t.observe(ProbeOutcome::Direct), HealthAction::CrossCheck);
        assert_eq!(t.observe(ProbeOutcome::Changed), HealthAction::Keep);
        assert_eq!(t.observe(ProbeOutcome::Direct), HealthAction::CrossCheck);
    }

    #[test]
    fn ip_change_proof() {
        assert!(ip_proves_route_change(Some("1.2.3.4"), "5.6.7.8"));
        assert!(!ip_proves_route_change(Some("1.2.3.4"), "1.2.3.4"));
        assert!(ip_proves_route_change(None, "5.6.7.8"));
        // Same address, different textual form: NOT a change. A
        // string comparison here would verify a leaking route.
        assert!(!ip_proves_route_change(
            Some("2001:db8::1"),
            "2001:0db8:0000:0000:0000:0000:0000:0001"
        ));
        assert!(!ip_proves_route_change(Some("1.2.3.4"), "::ffff:1.2.3.4"));
        assert!(!ip_proves_route_change(Some("::ffff:0102:0304"), "1.2.3.4"));
        assert!(same_ip("2001:DB8::1", "2001:db8:0:0:0:0:0:1"));
        assert!(!same_ip("1.2.3.4", "1.2.3.5"));
    }
}
