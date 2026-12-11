//! Thread-safe UE IPv4 address pool initialized from an [`Ipv4Cidr`].
//!
//! Automatically reserves and skips the network address (`.0`), the gateway address
//! (`network + 1`, typically `.1`), and the subnet broadcast address.

use std::collections::{HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Mutex;

use mme_common::Ipv4Cidr;

use crate::error::CoreError;

#[derive(Debug)]
struct IpPoolState {
    first_host: u32,
    last_host: u32,
    next_cursor: u32,
    exhausted_fresh: bool,
    allocated: HashSet<Ipv4Addr>,
    recycled: VecDeque<Ipv4Addr>,
}

impl IpPoolState {
    fn new(cidr: Ipv4Cidr) -> Self {
        let net = u32::from(cidr.network());
        let host_bits = 32u32.saturating_sub(u32::from(cidr.prefix_len()));
        if host_bits < 2 {
            // /31 or /32 cannot skip network, gateway (.1), and broadcast.
            return Self {
                first_host: 1,
                last_host: 0,
                next_cursor: 1,
                exhausted_fresh: true,
                allocated: HashSet::new(),
                recycled: VecDeque::new(),
            };
        }

        let subnet_size: u64 = 1u64 << host_bits;
        let broadcast_u64 = u64::from(net) + subnet_size - 1;
        let first_u64 = u64::from(net) + 2; // Skip network (+0) and gateway (+1)
        let last_u64 = broadcast_u64.saturating_sub(1); // Skip broadcast

        if first_u64 > last_u64 || last_u64 > u64::from(u32::MAX) {
            return Self {
                first_host: 1,
                last_host: 0,
                next_cursor: 1,
                exhausted_fresh: true,
                allocated: HashSet::new(),
                recycled: VecDeque::new(),
            };
        }

        let first_host = first_u64 as u32;
        let last_host = last_u64 as u32;
        Self {
            first_host,
            last_host,
            next_cursor: first_host,
            exhausted_fresh: false,
            allocated: HashSet::new(),
            recycled: VecDeque::new(),
        }
    }

    fn capacity(&self) -> usize {
        if self.first_host > self.last_host {
            0
        } else {
            (self.last_host - self.first_host) as usize + 1
        }
    }

    fn allocate(&mut self, cidr: Ipv4Cidr) -> Result<Ipv4Addr, CoreError> {
        // First reuse any recycled addresses in FIFO order (O(1)).
        while let Some(ip) = self.recycled.pop_front() {
            if self.allocated.insert(ip) {
                return Ok(ip);
            }
        }

        // Otherwise pull the next fresh address from the cursor (O(1)).
        if !self.exhausted_fresh && self.first_host <= self.last_host {
            loop {
                let candidate = Ipv4Addr::from(self.next_cursor);
                if self.next_cursor == self.last_host {
                    self.exhausted_fresh = true;
                } else {
                    self.next_cursor += 1;
                }

                if self.allocated.insert(candidate) {
                    return Ok(candidate);
                }
                if self.exhausted_fresh {
                    break;
                }
            }
        }

        Err(CoreError::IpPoolExhausted {
            cidr: cidr.to_string(),
        })
    }

    fn release(&mut self, ip: Ipv4Addr) {
        if self.allocated.remove(&ip) {
            let raw = u32::from(ip);
            if raw >= self.first_host && raw <= self.last_host {
                self.recycled.push_back(ip);
            }
        }
    }
}

/// Thread-safe IPv4 address pool for dynamic UE PDN address allocation.
#[derive(Debug)]
pub struct IpPool {
    cidr: Ipv4Cidr,
    state: Mutex<IpPoolState>,
}

impl IpPool {
    /// Initializes a new UE IPv4 pool from `cidr`, reserving network, gateway (`.1`), and broadcast.
    pub fn new(cidr: Ipv4Cidr) -> Self {
        Self {
            cidr,
            state: Mutex::new(IpPoolState::new(cidr)),
        }
    }

    /// Returns the underlying [`Ipv4Cidr`] configured for this pool.
    pub const fn cidr(&self) -> Ipv4Cidr {
        self.cidr
    }

    /// Returns the total number of allocatable UE addresses in this pool.
    pub fn capacity(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.capacity()
    }

    /// Allocates the next available IPv4 address, skipping network, gateway (`.1`), and broadcast.
    pub fn allocate(&self) -> Result<Ipv4Addr, CoreError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.allocate(self.cidr)
    }

    /// Releases a previously allocated IPv4 address back into the pool.
    ///
    /// Releasing an unallocated or out-of-subnet address is a safe no-op.
    pub fn release(&self, ip: Ipv4Addr) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.release(ip);
    }

    /// Returns the number of currently allocated UE IPv4 addresses.
    pub fn allocated_count(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.allocated.len()
    }

    /// Returns `true` if `ip` is currently allocated by this pool.
    pub fn is_allocated(&self, ip: Ipv4Addr) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.allocated.contains(&ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_network_gateway_and_broadcast_and_recycles() {
        // 10.45.0.0/29 -> .0 (net), .1 (gw), .2..=.6 (5 usable), .7 (bcast)
        let cidr = Ipv4Cidr::parse("10.45.0.0/29").expect("valid cidr");
        let pool = IpPool::new(cidr);
        assert_eq!(pool.capacity(), 5);
        assert_eq!(pool.allocated_count(), 0);

        let mut allocated = Vec::new();
        for expected_last in 2..=6u8 {
            let ip = pool.allocate().expect("allocate");
            assert_eq!(ip, Ipv4Addr::new(10, 45, 0, expected_last));
            allocated.push(ip);
        }
        assert_eq!(pool.allocated_count(), 5);
        assert!(matches!(
            pool.allocate(),
            Err(CoreError::IpPoolExhausted { .. })
        ));

        // Releasing gateway/unallocated address is a safe no-op
        pool.release(Ipv4Addr::new(10, 45, 0, 1));
        assert_eq!(pool.allocated_count(), 5);

        // Release two addresses and re-allocate them cleanly
        pool.release(Ipv4Addr::new(10, 45, 0, 3));
        pool.release(Ipv4Addr::new(10, 45, 0, 5));
        assert_eq!(pool.allocated_count(), 3);

        assert_eq!(pool.allocate().expect("reuse 1"), Ipv4Addr::new(10, 45, 0, 3));
        assert_eq!(pool.allocate().expect("reuse 2"), Ipv4Addr::new(10, 45, 0, 5));
        assert_eq!(pool.allocated_count(), 5);
        assert!(pool.allocate().is_err());
    }

    #[test]
    fn slash_30_yields_single_host_and_slash_31_is_empty() {
        let pool30 = IpPool::new(Ipv4Cidr::parse("192.168.1.0/30").expect("valid"));
        assert_eq!(pool30.capacity(), 1);
        assert_eq!(pool30.allocate().expect("dot 2"), Ipv4Addr::new(192, 168, 1, 2));
        assert!(pool30.allocate().is_err());

        let pool31 = IpPool::new(Ipv4Cidr::parse("192.168.1.0/31").expect("valid"));
        assert_eq!(pool31.capacity(), 0);
        assert!(pool31.allocate().is_err());
    }
}
