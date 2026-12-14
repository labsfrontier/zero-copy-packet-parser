//! Zero-allocation packet filtering and routing engine operating directly on [`PacketView`].

use crate::error::StreamError;
use crate::parser::PacketView;
use crate::protocol::{PacketFlags, PacketType};
use crate::stream::PacketStream;

/// Matcher over 32-bit source or destination endpoint identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdMatcher {
    /// Matches any identifier.
    Any,
    /// Matches only the exact identifier.
    Exact(u32),
    /// Matches any identifier within the inclusive range `start..=end`.
    Range {
        /// Inclusive lower bound.
        start: u32,
        /// Inclusive upper bound.
        end: u32,
    },
    /// Matches any identifier satisfying `(id & mask) == (value & mask)`.
    Masked {
        /// Network or group prefix value.
        value: u32,
        /// Bitmask selecting significant identifier bits.
        mask: u32,
    },
}

impl IdMatcher {
    /// Evaluates whether `id` satisfies this matcher.
    #[inline]
    #[must_use]
    pub const fn matches(self, id: u32) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(expected) => id == expected,
            Self::Range { start, end } => id >= start && id <= end,
            Self::Masked { value, mask } => (id & mask) == (value & mask),
        }
    }
}

/// Machine-readable reason explaining why a packet was dropped by a routing rule or default policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// No rule matched and the router's default deny policy applied.
    DefaultPolicy,
    /// Source or destination endpoint is denied by access control rules.
    AccessDenied,
    /// Packet carried a disallowed flag combination.
    BlockedFlag,
    /// Traffic matched a rate-limiting or congestion-shedding rule.
    RateLimited,
    /// Payload prefix or extension content matched a block rule.
    BlockedContent,
    /// Application-defined drop reason code.
    Custom(u16),
}

/// Routing or filtering action produced by [`Router`] for a parsed [`PacketView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    /// Forward the packet out through the specified egress interface.
    Forward {
        /// Destination egress interface identifier.
        interface_id: u16,
    },
    /// Drop the packet without forwarding.
    Drop {
        /// Reason code recorded for telemetry or firewall counters.
        reason: DropReason,
    },
    /// Mirror or divert the packet to a deep-packet-inspection port.
    Inspect {
        /// Diagnostic or security inspection mirror port.
        mirror_port: u16,
    },
}

/// Single ordered filtering and routing rule evaluated in first-match-wins order.
///
/// Rules are `const`-constructible so entire routing tables can live in `.rodata` / flash with
/// zero heap usage and zero runtime initialization overhead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule<'r> {
    /// Human-readable rule label borrowed from static or caller-managed storage.
    pub name: &'r str,
    /// Optional exact packet type filter (`None` matches any type).
    pub packet_type: Option<PacketType>,
    /// Source endpoint identifier matcher.
    pub source: IdMatcher,
    /// Destination endpoint identifier matcher.
    pub dest: IdMatcher,
    /// Minimum inclusive QoS priority required (`0` matches all priorities).
    pub min_priority: u8,
    /// All flag bits in this mask must be present on the packet.
    pub required_flags: PacketFlags,
    /// None of the flag bits in this mask may be present on the packet.
    pub forbidden_flags: PacketFlags,
    /// Optional TLV extension kind that must be present on the packet.
    pub required_tlv_kind: Option<u8>,
    /// Required payload byte prefix (empty slice matches any payload).
    pub payload_prefix: &'r [u8],
    /// Action returned when all predicates match.
    pub action: RouteAction,
}

impl<'r> Rule<'r> {
    /// Creates a catch-all rule executing `action` that can be narrowed via builder methods.
    #[inline]
    #[must_use]
    pub const fn new(name: &'r str, action: RouteAction) -> Self {
        Self {
            name,
            packet_type: None,
            source: IdMatcher::Any,
            dest: IdMatcher::Any,
            min_priority: 0,
            required_flags: PacketFlags::NONE,
            forbidden_flags: PacketFlags::NONE,
            required_tlv_kind: None,
            payload_prefix: &[],
            action,
        }
    }

    /// Restricts this rule to packets of `packet_type`.
    #[inline]
    #[must_use]
    pub const fn with_packet_type(mut self, packet_type: PacketType) -> Self {
        self.packet_type = Some(packet_type);
        self
    }

    /// Restricts this rule to packets whose `source_id` satisfies `source`.
    #[inline]
    #[must_use]
    pub const fn with_source(mut self, source: IdMatcher) -> Self {
        self.source = source;
        self
    }

    /// Restricts this rule to packets whose `dest_id` satisfies `dest`.
    #[inline]
    #[must_use]
    pub const fn with_dest(mut self, dest: IdMatcher) -> Self {
        self.dest = dest;
        self
    }

    /// Restricts this rule to packets with `priority >= min_priority`.
    #[inline]
    #[must_use]
    pub const fn with_min_priority(mut self, min_priority: u8) -> Self {
        self.min_priority = min_priority;
        self
    }

    /// Restricts this rule to packets carrying all flag bits in `flags`.
    #[inline]
    #[must_use]
    pub const fn with_required_flags(mut self, flags: PacketFlags) -> Self {
        self.required_flags = flags;
        self
    }

    /// Restricts this rule to packets carrying none of the flag bits in `flags`.
    #[inline]
    #[must_use]
    pub const fn with_forbidden_flags(mut self, flags: PacketFlags) -> Self {
        self.forbidden_flags = flags;
        self
    }

    /// Restricts this rule to packets containing at least one TLV extension of `kind`.
    #[inline]
    #[must_use]
    pub const fn with_required_tlv(mut self, kind: u8) -> Self {
        self.required_tlv_kind = Some(kind);
        self
    }

    /// Restricts this rule to packets whose payload starts with `prefix`.
    #[inline]
    #[must_use]
    pub const fn with_payload_prefix(mut self, prefix: &'r [u8]) -> Self {
        self.payload_prefix = prefix;
        self
    }

    /// Evaluates all rule predicates against `packet` without copying or allocating.
    #[inline]
    #[must_use]
    pub fn matches(&self, packet: &PacketView<'_>) -> bool {
        if let Some(expected_type) = self.packet_type {
            if packet.packet_type() != expected_type {
                return false;
            }
        }
        if packet.priority() < self.min_priority {
            return false;
        }
        if !packet.flags().contains(self.required_flags) {
            return false;
        }
        if packet.flags().intersects(self.forbidden_flags) {
            return false;
        }
        if !self.source.matches(packet.source_id()) {
            return false;
        }
        if !self.dest.matches(packet.dest_id()) {
            return false;
        }
        if !self.payload_prefix.is_empty() && !packet.payload().starts_with(self.payload_prefix) {
            return false;
        }
        if let Some(kind) = self.required_tlv_kind {
            if packet.find_tlv(kind).is_none() {
                return false;
            }
        }
        true
    }
}

/// Detailed routing evaluation result including the matching rule index and name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteDecision<'r> {
    /// Selected action (`Forward`, `Drop`, or `Inspect`).
    pub action: RouteAction,
    /// Zero-based index of the matching rule, or `None` if the default action applied.
    pub matched_rule_index: Option<usize>,
    /// Label of the matching rule, or `None` if the default action applied.
    pub matched_rule_name: Option<&'r str>,
}

/// First-match-wins zero-copy packet router borrowing an ordered slice of [`Rule`] entries.
#[derive(Debug, Clone, Copy)]
pub struct Router<'r> {
    rules: &'r [Rule<'r>],
    default_action: RouteAction,
}

impl<'r> Router<'r> {
    /// Creates a router from an ordered rule table and explicit fallback `default_action`.
    #[inline]
    #[must_use]
    pub const fn new(rules: &'r [Rule<'r>], default_action: RouteAction) -> Self {
        Self {
            rules,
            default_action,
        }
    }

    /// Creates a default-deny router that drops unmatched packets using
    /// [`DropReason::DefaultPolicy`].
    #[inline]
    #[must_use]
    pub const fn with_default_drop(rules: &'r [Rule<'r>]) -> Self {
        Self::new(
            rules,
            RouteAction::Drop {
                reason: DropReason::DefaultPolicy,
            },
        )
    }

    /// Returns the ordered rule slice borrowed by this router.
    #[inline]
    #[must_use]
    pub const fn rules(&self) -> &'r [Rule<'r>] {
        self.rules
    }

    /// Returns the fallback action applied when no rule matches.
    #[inline]
    #[must_use]
    pub const fn default_action(&self) -> RouteAction {
        self.default_action
    }

    /// Evaluates `packet` against the rule table and returns the winning [`RouteAction`].
    #[inline]
    #[must_use]
    pub fn route(&self, packet: &PacketView<'_>) -> RouteAction {
        for rule in self.rules {
            if rule.matches(packet) {
                return rule.action;
            }
        }
        self.default_action
    }

    /// Evaluates `packet` and returns the action alongside the matched rule metadata.
    #[inline]
    #[must_use]
    pub fn evaluate(&self, packet: &PacketView<'_>) -> RouteDecision<'r> {
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.matches(packet) {
                return RouteDecision {
                    action: rule.action,
                    matched_rule_index: Some(index),
                    matched_rule_name: Some(rule.name),
                };
            }
        }
        RouteDecision {
            action: self.default_action,
            matched_rule_index: None,
            matched_rule_name: None,
        }
    }

    /// Parses and routes every packet in a contiguous stream buffer in a single zero-copy pass.
    ///
    /// Invokes `on_decision` for each validated packet and returns the number of routed frames.
    pub fn route_stream<'a, F>(
        &self,
        buffer: &'a [u8],
        mut on_decision: F,
    ) -> Result<usize, StreamError>
    where
        F: FnMut(PacketView<'a>, RouteAction),
    {
        let mut count = 0usize;
        for item in PacketStream::new(buffer) {
            let packet = item?;
            let action = self.route(&packet);
            on_decision(packet, action);
            count += 1;
        }
        Ok(count)
    }
}
