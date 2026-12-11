//! Lock-free GTPv1-U TEID tunnel routing table with atomic EN-DC / X2 handover hot switching.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use arc_swap::ArcSwap;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use mme_common::{Ebi, Imsi, Qci, Teid};
use serde::{Deserialize, Serialize};

use crate::error::GtpuError;

/// Operating mode of a user-plane S1-U bearer tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum UserPlaneMode {
    /// Mode A: Built-in high-performance GTP-U traffic generator and statistics sink.
    #[default]
    BuiltinGenerator,
    /// Mode B: Cross-platform virtual NIC (Linux TUN / Windows Wintun) bridge.
    VirtualNic,
    /// Dual-mode hybrid: built-in traffic engine + external virtual NIC sink.
    Hybrid,
}

/// Cache-line-aligned atomic traffic counters for a single GTP-U tunnel.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct TunnelCounters {
    /// Total uplink (eNB/SgNB -> MME/SGW) G-PDU packets received.
    pub ul_packets: AtomicU64,
    /// Total uplink payload bytes received.
    pub ul_bytes: AtomicU64,
    /// Total downlink (MME/SGW -> eNB/SgNB) G-PDU packets transmitted.
    pub dl_packets: AtomicU64,
    /// Total downlink payload bytes transmitted.
    pub dl_bytes: AtomicU64,
    /// Total `GTP-U End Marker` packets emitted on path switches.
    pub end_markers_sent: AtomicU64,
    /// Total atomic DL endpoint switches (EN-DC Option 3x / X2 / S1 HO).
    pub tunnel_switches: AtomicU64,
}

impl TunnelCounters {
    /// Creates a zero-initialized counter block.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an uplink G-PDU reception.
    pub fn record_ul(&self, bytes: u64) {
        self.ul_packets.fetch_add(1, Ordering::Relaxed);
        self.ul_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records a downlink G-PDU transmission.
    pub fn record_dl(&self, bytes: u64) {
        self.dl_packets.fetch_add(1, Ordering::Relaxed);
        self.dl_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records a batch of downlink G-PDU transmissions with a single atomic update per counter.
    pub fn record_dl_batch(&self, packets: u64, bytes: u64) {
        self.dl_packets.fetch_add(packets, Ordering::Relaxed);
        self.dl_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// Records `count` emitted `GTP-U End Marker` packets.
    pub fn record_end_markers(&self, count: u64) {
        self.end_markers_sent.fetch_add(count, Ordering::Relaxed);
    }

    /// Captures a point-in-time serializable snapshot of all counters.
    pub fn snapshot(&self) -> TunnelCountersSnapshot {
        TunnelCountersSnapshot {
            ul_packets: self.ul_packets.load(Ordering::Relaxed),
            ul_bytes: self.ul_bytes.load(Ordering::Relaxed),
            dl_packets: self.dl_packets.load(Ordering::Relaxed),
            dl_bytes: self.dl_bytes.load(Ordering::Relaxed),
            end_markers_sent: self.end_markers_sent.load(Ordering::Relaxed),
            tunnel_switches: self.tunnel_switches.load(Ordering::Relaxed),
        }
    }
}

/// Serializable point-in-time snapshot of [`TunnelCounters`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelCountersSnapshot {
    pub ul_packets: u64,
    pub ul_bytes: u64,
    pub dl_packets: u64,
    pub dl_bytes: u64,
    pub end_markers_sent: u64,
    pub tunnel_switches: u64,
}

/// Maps a 3GPP QCI to a standard 6-bit Differentiated Services Code Point (DSCP).
pub const fn qci_to_default_dscp(qci: Qci) -> u8 {
    match qci.value() {
        1 => 46,       // EF (Conversational Voice)
        2 | 3 => 34,   // AF41 (Conversational Video / Real-time Gaming)
        4 => 26,       // AF31 (Buffered Streaming)
        5 => 40,       // CS5 (IMS Signaling)
        6 => 18,       // AF21 (Video / TCP interactive)
        7 => 20,       // AF22 (Voice/Video/Interactive)
        8 => 10,       // AF11 (Premium Best Effort)
        _ => 0,        // BE (Default Internet, QCI 9)
    }
}

/// Immutable snapshot of an active S1-U GTPv1-U bearer tunnel.
///
/// Updates (such as EN-DC Option 3x MeNB -> SgNB switches or X2 Handover) replace the
/// `Arc<TunnelEntry>` atomically via [`ArcSwap`], guaranteeing lock-free reads on the
/// data-plane hot path.
#[derive(Debug, Clone)]
pub struct TunnelEntry {
    /// Locally allocated S1-U uplink TEID (primary RX index key).
    pub local_ul_teid: Teid,
    /// Current downlink GTP-U peer address (`MeNB` or `SgNB`, typically port `2152`).
    pub peer_dl_addr: SocketAddr,
    /// Current downlink peer TEID (`MeNB` or `SgNB` DL TEID).
    pub peer_dl_teid: Teid,
    /// UE inner IPv4 or IPv6 address assigned to this PDN connection.
    pub ue_ip: IpAddr,
    /// Subscriber IMSI.
    pub imsi: Imsi,
    /// EPS Bearer Identity (`5..=15`).
    pub ebi: Ebi,
    /// Bearer QoS Class Identifier (`1..=255`).
    pub qci: Qci,
    /// 6-bit DSCP value applied to outer/inner QoS marking.
    pub dscp: u8,
    /// User-plane operating mode for this bearer.
    pub mode: UserPlaneMode,
    /// Monotonic generation counter incremented atomically on every DL endpoint switch.
    pub active_generation: u64,
    /// Shared cache-line-aligned atomic counters preserved across path switches.
    pub counters: Arc<TunnelCounters>,
}

impl TunnelEntry {
    /// Constructs a new `TunnelEntry` with `active_generation = 1`, QCI-derived DSCP,
    /// and fresh zeroed [`TunnelCounters`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        local_ul_teid: Teid,
        peer_dl_addr: SocketAddr,
        peer_dl_teid: Teid,
        ue_ip: IpAddr,
        imsi: Imsi,
        ebi: Ebi,
        qci: Qci,
        mode: UserPlaneMode,
    ) -> Self {
        Self {
            local_ul_teid,
            peer_dl_addr,
            peer_dl_teid,
            ue_ip,
            imsi,
            ebi,
            qci,
            dscp: qci_to_default_dscp(qci),
            mode,
            active_generation: 1,
            counters: Arc::new(TunnelCounters::new()),
        }
    }
}

/// Lock-free hot-path GTPv1-U tunnel routing table indexed by:
/// - `local_ul_teid` (`DashMap<u32, Arc<ArcSwap<TunnelEntry>>>`)
/// - `ue_ip` (`IpAddr -> local_ul_teid`)
/// - `(imsi, ebi)` (`(Imsi, Ebi) -> local_ul_teid`)
#[derive(Debug)]
pub struct TunnelTable {
    by_ul_teid: DashMap<u32, Arc<ArcSwap<TunnelEntry>>>,
    by_ue_ip: DashMap<IpAddr, u32>,
    by_imsi_ebi: DashMap<(Imsi, Ebi), u32>,
    next_teid: AtomicU32,
}

impl Default for TunnelTable {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelTable {
    /// Creates an empty `TunnelTable` with TEID allocation starting at `1`.
    pub fn new() -> Self {
        Self {
            by_ul_teid: DashMap::new(),
            by_ue_ip: DashMap::new(),
            by_imsi_ebi: DashMap::new(),
            next_teid: AtomicU32::new(1),
        }
    }

    /// Allocates the next monotonic non-zero 32-bit TEID (wrapping past `0`).
    pub fn allocate_teid(&self) -> Teid {
        loop {
            let current = self.next_teid.load(Ordering::Relaxed);
            let allocated = if current == 0 { 1 } else { current };
            let next = allocated.wrapping_add(1);
            let next_non_zero = if next == 0 { 1 } else { next };
            if self
                .next_teid
                .compare_exchange_weak(current, next_non_zero, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return Teid(allocated);
            }
        }
    }

    /// Inserts a new bearer tunnel into all three routing indices.
    pub fn create_tunnel(&self, entry: TunnelEntry) -> Result<Arc<TunnelEntry>, GtpuError> {
        let ul_teid = entry.local_ul_teid.value();
        if ul_teid == 0 {
            return Err(GtpuError::InvalidTeid {
                teid: 0,
                reason: "local UL TEID for a data tunnel must be non-zero".to_string(),
            });
        }

        let imsi_ebi = (entry.imsi.clone(), entry.ebi);
        let ue_ip = entry.ue_ip;
        let arc_entry = Arc::new(entry);

        // 1. Reserve primary TEID slot.
        match self.by_ul_teid.entry(ul_teid) {
            Entry::Occupied(_) => {
                return Err(GtpuError::TunnelAlreadyExists { ul_teid });
            }
            Entry::Vacant(slot) => {
                slot.insert(Arc::new(ArcSwap::from(Arc::clone(&arc_entry))));
            }
        }

        // 2. Reserve unique (IMSI, EBI) bearer key; roll back primary slot on collision.
        match self.by_imsi_ebi.entry(imsi_ebi) {
            Entry::Occupied(_) => {
                self.by_ul_teid.remove(&ul_teid);
                return Err(GtpuError::DuplicateImsiEbi {
                    imsi: arc_entry.imsi.as_str().to_string(),
                    ebi: arc_entry.ebi.value(),
                });
            }
            Entry::Vacant(slot) => {
                slot.insert(ul_teid);
            }
        }

        // 3. Register UE IP route (preserving primary default bearer route if multiple bearers share UE IP).
        self.by_ue_ip.entry(ue_ip).or_insert(ul_teid);

        Ok(arc_entry)
    }

    /// Atomically updates the downlink `(peer_dl_addr, peer_dl_teid)` for `ul_teid`,
    /// bumping `active_generation` by 1 and preserving cumulative [`TunnelCounters`].
    ///
    /// Returns `(old_peer_dl_addr, old_peer_dl_teid, new_tunnel_entry)` so the caller can
    /// immediately emit `GTP-U End Marker` to the previous MeNB / source eNB.
    pub fn modify_dl_endpoint(
        &self,
        ul_teid: Teid,
        new_peer_addr: SocketAddr,
        new_dl_teid: Teid,
    ) -> Result<(SocketAddr, Teid, Arc<TunnelEntry>), GtpuError> {
        let slot = self
            .by_ul_teid
            .get(&ul_teid.value())
            .map(|r| Arc::clone(r.value()))
            .ok_or(GtpuError::TunnelNotFound {
                ul_teid: ul_teid.value(),
            })?;

        let mut created: Option<Arc<TunnelEntry>> = None;
        let prev = slot.rcu(|current| {
            let mut next = (**current).clone();
            next.peer_dl_addr = new_peer_addr;
            next.peer_dl_teid = new_dl_teid;
            next.active_generation = current.active_generation.saturating_add(1);
            let arc = Arc::new(next);
            created = Some(Arc::clone(&arc));
            arc
        });

        prev.counters.tunnel_switches.fetch_add(1, Ordering::Relaxed);
        let new_entry = created.unwrap_or_else(|| slot.load_full());
        Ok((prev.peer_dl_addr, prev.peer_dl_teid, new_entry))
    }

    /// Removes the tunnel identified by `ul_teid` from all indices and returns its last snapshot.
    pub fn remove_tunnel(&self, ul_teid: Teid) -> Option<Arc<TunnelEntry>> {
        let (_, slot) = self.by_ul_teid.remove(&ul_teid.value())?;
        let removed = slot.load_full();

        self.by_imsi_ebi
            .remove_if(&(removed.imsi.clone(), removed.ebi), |_, v| {
                *v == ul_teid.value()
            });

        let removed_ip_entry = self
            .by_ue_ip
            .remove_if(&removed.ue_ip, |_, v| *v == ul_teid.value());

        // If another bearer still exists for the same UE IP, re-associate the UE IP index.
        if removed_ip_entry.is_some() {
            for item in self.by_ul_teid.iter() {
                let candidate = item.value().load();
                if candidate.ue_ip == removed.ue_ip {
                    self.by_ue_ip
                        .entry(removed.ue_ip)
                        .or_insert(*item.key());
                    break;
                }
            }
        }

        Some(removed)
    }

    /// Lock-free lookup of a tunnel snapshot by its local UL TEID.
    pub fn lookup_by_ul_teid(&self, ul_teid: u32) -> Option<Arc<TunnelEntry>> {
        self.by_ul_teid.get(&ul_teid).map(|slot| slot.load_full())
    }

    /// Returns the shared `Arc<ArcSwap<TunnelEntry>>` slot for zero-hash hot-path worker reads.
    pub fn lookup_slot_by_ul_teid(&self, ul_teid: u32) -> Option<Arc<ArcSwap<TunnelEntry>>> {
        self.by_ul_teid
            .get(&ul_teid)
            .map(|slot| Arc::clone(slot.value()))
    }

    /// Returns `true` if `ul_teid` currently exists in the tunnel table.
    pub fn contains_ul_teid(&self, ul_teid: u32) -> bool {
        self.by_ul_teid.contains_key(&ul_teid)
    }

    /// Lock-free lookup of a tunnel snapshot by UE inner IP address.
    pub fn lookup_by_ue_ip(&self, ue_ip: IpAddr) -> Option<Arc<TunnelEntry>> {
        let teid = *self.by_ue_ip.get(&ue_ip)?;
        self.lookup_by_ul_teid(teid)
    }

    /// Lock-free lookup of a tunnel snapshot by `(IMSI, EBI)`.
    pub fn lookup_by_imsi_ebi(&self, imsi: &Imsi, ebi: Ebi) -> Option<Arc<TunnelEntry>> {
        let key = (imsi.clone(), ebi);
        let teid = *self.by_imsi_ebi.get(&key)?;
        self.lookup_by_ul_teid(teid)
    }

    /// Returns a snapshot vector of all active tunnels.
    pub fn list_tunnels(&self) -> Vec<Arc<TunnelEntry>> {
        self.by_ul_teid
            .iter()
            .map(|entry| entry.value().load_full())
            .collect()
    }

    /// Returns the number of active tunnels.
    pub fn len(&self) -> usize {
        self.by_ul_teid.len()
    }

    /// Returns `true` if there are no active tunnels.
    pub fn is_empty(&self) -> bool {
        self.by_ul_teid.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::sync::atomic::AtomicBool;
    use std::thread;

    fn sample_entry(ul_teid: Teid, imsi_str: &str, ue_octet: u8) -> TunnelEntry {
        TunnelEntry::new(
            ul_teid,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 10, 0, 1), 2152)),
            Teid(0x1000_0000 + ul_teid.value()),
            IpAddr::V4(Ipv4Addr::new(10, 45, 0, ue_octet)),
            Imsi::new(imsi_str).expect("valid imsi"),
            Ebi::DEFAULT,
            Qci::DEFAULT_INTERNET,
            UserPlaneMode::BuiltinGenerator,
        )
    }

    #[test]
    fn tunnel_counters_are_cache_line_aligned() {
        assert_eq!(std::mem::align_of::<TunnelCounters>(), 64);
    }

    #[test]
    fn monotonic_non_zero_teid_allocator() {
        let table = TunnelTable::new();
        let t1 = table.allocate_teid();
        let t2 = table.allocate_teid();
        let t3 = table.allocate_teid();
        assert_eq!(t1, Teid(1));
        assert_eq!(t2, Teid(2));
        assert_eq!(t3, Teid(3));

        // Verify wraparound skips 0
        table.next_teid.store(u32::MAX, Ordering::Relaxed);
        assert_eq!(table.allocate_teid(), Teid(u32::MAX));
        assert_eq!(table.allocate_teid(), Teid(1));
    }

    #[test]
    fn create_lookup_modify_remove_and_concurrent_reads() {
        let table = Arc::new(TunnelTable::new());
        let ul_teid = table.allocate_teid();
        let imsi = Imsi::new("001010000000001").expect("valid imsi");
        let entry = sample_entry(ul_teid, imsi.as_str(), 2);

        let created = table.create_tunnel(entry).expect("create tunnel");
        assert_eq!(created.active_generation, 1);

        // All three indices resolve to the tunnel.
        assert_eq!(
            table.lookup_by_ul_teid(ul_teid.value()).unwrap().peer_dl_teid,
            Teid(0x1000_0001)
        );
        assert_eq!(
            table
                .lookup_by_ue_ip(IpAddr::V4(Ipv4Addr::new(10, 45, 0, 2)))
                .unwrap()
                .local_ul_teid,
            ul_teid
        );
        assert_eq!(
            table
                .lookup_by_imsi_ebi(&imsi, Ebi::DEFAULT)
                .unwrap()
                .local_ul_teid,
            ul_teid
        );

        // Concurrent readers observe strictly non-decreasing active_generation while writer performs EN-DC switches.
        let stop = Arc::new(AtomicBool::new(false));
        let ready = Arc::new(std::sync::Barrier::new(5));
        let mut readers = Vec::new();
        for _ in 0..4 {
            let t = Arc::clone(&table);
            let s = Arc::clone(&stop);
            let b = Arc::clone(&ready);
            readers.push(thread::spawn(move || {
                let mut last_gen = 0u64;
                let mut reads = 0u64;
                b.wait();
                while !s.load(Ordering::Relaxed) || reads == 0 {
                    if let Some(snap) = t.lookup_by_ul_teid(ul_teid.value()) {
                        assert!(
                            snap.active_generation >= last_gen,
                            "generation went backwards: {} < {}",
                            snap.active_generation,
                            last_gen
                        );
                        last_gen = snap.active_generation;
                        reads += 1;
                    }
                }
                assert!(reads > 0);
            }));
        }
        ready.wait();

        let switches = 200u32;
        for i in 1..=switches {
            let new_addr = SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::new(10, 20, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8),
                2152,
            ));
            let new_dl_teid = Teid(0x2000_0000 + i);
            let (old_addr, old_teid, updated) = table
                .modify_dl_endpoint(ul_teid, new_addr, new_dl_teid)
                .expect("modify dl endpoint");
            assert_eq!(updated.active_generation, 1 + i as u64);
            assert_eq!(updated.peer_dl_addr, new_addr);
            assert_eq!(updated.peer_dl_teid, new_dl_teid);
            if i == 1 {
                assert_eq!(
                    old_addr,
                    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 10, 0, 1), 2152))
                );
                assert_eq!(old_teid, Teid(0x1000_0001));
            }
        }

        stop.store(true, Ordering::Relaxed);
        for r in readers {
            r.join().expect("reader thread joined");
        }

        let final_entry = table.lookup_by_ul_teid(ul_teid.value()).unwrap();
        assert_eq!(final_entry.active_generation, 1 + switches as u64);
        assert_eq!(
            final_entry.counters.tunnel_switches.load(Ordering::Relaxed),
            switches as u64
        );

        let removed = table.remove_tunnel(ul_teid).expect("remove tunnel");
        assert_eq!(removed.local_ul_teid, ul_teid);
        assert!(table.is_empty());
        assert!(table.lookup_by_ul_teid(ul_teid.value()).is_none());
        assert!(table
            .lookup_by_ue_ip(IpAddr::V4(Ipv4Addr::new(10, 45, 0, 2)))
            .is_none());
        assert!(table.lookup_by_imsi_ebi(&imsi, Ebi::DEFAULT).is_none());
    }
}
