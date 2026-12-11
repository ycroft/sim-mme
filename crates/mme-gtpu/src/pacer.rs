//! High-precision cross-platform traffic pacing (`RatePacer`) and Windows 1ms multimedia
//! timer resolution RAII guard (`TimerResolutionGuard`).
//!
//! Designed for stable 1~5 Gbps GTPv1-U downlink transmission on Windows and Linux without
//! 15.6 ms OS scheduler jitter (see `docs/requirements/04-data-plane-and-traffic-engine.md` §6).

use std::time::{Duration, Instant};

use crate::engine::RateMode;

/// Minimum remaining wait duration for which the hybrid pacer yields to the OS scheduler
/// via `sleep` before finishing the final sub-millisecond tail with a tight QPC spin loop.
const HYBRID_SLEEP_THRESHOLD: Duration = Duration::from_millis(2);

/// Safety margin subtracted from OS sleep duration so the thread wakes up slightly early
/// and finishes pacing accurately via monotonic spin-wait.
const HYBRID_SLEEP_HEADROOM: Duration = Duration::from_millis(1);

/// Maximum single sleep slice so stop / live `update_flow_rate` notifications stay responsive.
const MAX_SLEEP_SLICE: Duration = Duration::from_millis(5);

/// Maximum burst accumulation cap (4 MiB) to avoid sudden multi-megabyte catch-up spikes.
const MAX_BURST_CAP_BYTES: f64 = 4.0 * 1024.0 * 1024.0;

/// RAII guard that requests 1 ms multimedia timer resolution on Windows via
/// `timeBeginPeriod(period_ms)` and restores it via `timeEndPeriod(period_ms)` on `Drop`.
///
/// Eliminates the default Windows 15.6 ms timer tick granularity while high-rate traffic
/// flows are active. On non-Windows platforms this is a zero-cost no-op.
#[derive(Debug)]
pub struct TimerResolutionGuard {
    #[cfg(windows)]
    period_ms: u32,
    #[cfg(windows)]
    active: bool,
}

impl TimerResolutionGuard {
    /// Acquires a 1 ms OS timer resolution guard (recommended for high-precision pacing).
    pub fn acquire_1ms() -> Self {
        Self::acquire(1)
    }

    /// Acquires a Windows multimedia timer resolution guard for `period_ms` milliseconds.
    pub fn acquire(period_ms: u32) -> Self {
        #[cfg(windows)]
        {
            let clamped = period_ms.max(1);
            // SAFETY: `timeBeginPeriod` is a thread-safe Win32 multimedia timer API taking a
            // plain `u32` period in milliseconds. We only call `timeEndPeriod` with the exact
            // same period in `Drop` when `TIMERR_NOERROR` (0) is returned.
            let res = unsafe { windows_sys::Win32::Media::timeBeginPeriod(clamped) };
            Self {
                period_ms: clamped,
                active: res == windows_sys::Win32::Media::TIMERR_NOERROR,
            }
        }
        #[cfg(not(windows))]
        {
            let _ = period_ms;
            Self {}
        }
    }

    /// Returns `true` if high-resolution OS timer period elevation is currently active.
    pub fn is_active(&self) -> bool {
        #[cfg(windows)]
        {
            self.active
        }
        #[cfg(not(windows))]
        {
            false
        }
    }
}

impl Drop for TimerResolutionGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if self.active {
                // SAFETY: Paired 1:1 with the successful `timeBeginPeriod(self.period_ms)` call.
                unsafe {
                    windows_sys::Win32::Media::timeEndPeriod(self.period_ms);
                }
                self.active = false;
            }
        }
    }
}

/// Non-blocking pacing action returned by [`RatePacer::poll_async`] for async Tokio tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacerAction {
    /// Transmit up to `n` packets immediately and then call [`RatePacer::consume`].
    Send(usize),
    /// Sleep asynchronously for the given duration (capped for prompt cancellation).
    Sleep(Duration),
    /// Remaining wait is sub-millisecond; spin-wait briefly or yield cooperatively.
    Yield,
}

/// Hybrid Spin-Sleep microsecond token-bucket pacer with micro-burst batching.
///
/// - Uses monotonic [`Instant::now`] (`QueryPerformanceCounter` on Windows, `CLOCK_MONOTONIC`
///   on Linux) for sub-microsecond elapsed-time accounting with zero cumulative drift.
/// - Batches sends in micro-bursts (1..=32 packets based on per-worker bitrate) to amortize
///   UDP syscall and timer overhead at 100 Mbps .. 5+ Gbps.
/// - Sleeps via OS scheduler only when remaining wait `>= 2 ms`, and finishes sub-millisecond
///   intervals with `std::hint::spin_loop()`.
#[derive(Debug, Clone)]
pub struct RatePacer {
    mode: RateMode,
    packet_bytes: f64,
    workers: usize,
    rate_bytes_per_sec: f64,
    batch_size: usize,
    target_batch_bytes: f64,
    max_burst_bytes: f64,
    tokens_bytes: f64,
    last_refill: Instant,
    burst_epoch: Instant,
}

impl RatePacer {
    /// Creates a new `RatePacer` configured for `mode`, wire `packet_bytes`, and `workers`
    /// concurrent TX worker threads sharing the aggregate target rate.
    pub fn new(mode: RateMode, packet_bytes: usize, workers: usize) -> Self {
        let now = Instant::now();
        let mut pacer = Self {
            mode,
            packet_bytes: 1.0,
            workers: 1,
            rate_bytes_per_sec: 1.0,
            batch_size: 1,
            target_batch_bytes: 1.0,
            max_burst_bytes: 1.0,
            tokens_bytes: 0.0,
            last_refill: now,
            burst_epoch: now,
        };
        pacer.reset(mode, packet_bytes, workers);
        pacer
    }

    /// Cleanly resets the token bucket and burst epoch for a new [`RateMode`] (used on live
    /// runtime `update_flow_rate` changes).
    pub fn reset(&mut self, mode: RateMode, packet_bytes: usize, workers: usize) {
        let now = Instant::now();
        let workers = workers.max(1);
        let pkt_bytes = packet_bytes.max(1) as f64;

        let effective_bps = match mode {
            RateMode::Cbr { bps } => (bps as f64 / workers as f64).max(1.0),
            RateMode::Burst { peak_bps, .. } => (peak_bps as f64 / workers as f64).max(1.0),
            RateMode::MaxRate => f64::INFINITY,
        };

        let batch_size = Self::recommended_batch_size_for_worker_bps(mode, effective_bps);
        let rate_bytes_per_sec = if effective_bps.is_finite() {
            (effective_bps / 8.0).max(1.0)
        } else {
            f64::INFINITY
        };

        let target_batch_bytes = pkt_bytes * batch_size as f64;
        let max_burst_bytes = if rate_bytes_per_sec.is_finite() {
            (target_batch_bytes * 2.0)
                .max(rate_bytes_per_sec * 0.01)
                .min(MAX_BURST_CAP_BYTES)
                .max(target_batch_bytes)
        } else {
            target_batch_bytes
        };

        self.mode = mode;
        self.packet_bytes = pkt_bytes;
        self.workers = workers;
        self.rate_bytes_per_sec = rate_bytes_per_sec;
        self.batch_size = batch_size;
        self.target_batch_bytes = target_batch_bytes;
        self.max_burst_bytes = max_burst_bytes;
        self.tokens_bytes = target_batch_bytes;
        self.last_refill = now;
        self.burst_epoch = now;
    }

    /// Computes the recommended micro-burst batch size for a single worker at `effective_bps`.
    pub fn recommended_batch_size_for_worker_bps(mode: RateMode, effective_bps: f64) -> usize {
        match mode {
            RateMode::MaxRate => 32,
            RateMode::Cbr { .. } | RateMode::Burst { .. } => {
                if effective_bps >= 2_000_000_000.0 {
                    32
                } else if effective_bps >= 500_000_000.0 {
                    16
                } else if effective_bps >= 100_000_000.0 {
                    8
                } else if effective_bps >= 10_000_000.0 {
                    4
                } else {
                    1
                }
            }
        }
    }

    /// Returns the currently configured micro-burst batch size.
    #[inline]
    pub fn batch_size(&self) -> usize {
        self.batch_size
    }

    /// Returns the currently active [`RateMode`].
    #[inline]
    pub fn rate_mode(&self) -> RateMode {
        self.mode
    }

    /// Deducts `packets_sent` packets from the token bucket (no-op for `MaxRate`).
    #[inline]
    pub fn consume(&mut self, packets_sent: usize) {
        if self.mode != RateMode::MaxRate && packets_sent > 0 {
            self.tokens_bytes -= packets_sent as f64 * self.packet_bytes;
        }
    }

    /// Refills the token bucket using elapsed monotonic time since the previous refill.
    #[inline]
    fn refill(&mut self, now: Instant) {
        let dt_secs = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens_bytes =
            (self.tokens_bytes + dt_secs * self.rate_bytes_per_sec).min(self.max_burst_bytes);
    }

    /// Blocking hybrid spin-sleep wait for dedicated OS TX worker threads.
    ///
    /// Returns the number of packets (`1..=batch_size`) ready to transmit, or `0` if
    /// `should_interrupt()` returned `true` (e.g., flow stopped or live rate updated).
    pub fn wait_for_batch_blocking(&mut self, should_interrupt: impl Fn() -> bool) -> usize {
        match self.mode {
            RateMode::MaxRate => {
                if should_interrupt() {
                    0
                } else {
                    self.batch_size
                }
            }
            RateMode::Burst { on_ms, off_ms, .. } => {
                if off_ms > 0 {
                    let cycle_ms = on_ms.saturating_add(off_ms).max(1);
                    let pos_ms = (self.burst_epoch.elapsed().as_millis() as u64) % cycle_ms;
                    if pos_ms >= on_ms {
                        let remaining_ms = cycle_ms - pos_ms;
                        let target = Instant::now() + Duration::from_millis(remaining_ms);
                        while Instant::now() < target {
                            if should_interrupt() {
                                return 0;
                            }
                            let rem = target.saturating_duration_since(Instant::now());
                            if rem >= HYBRID_SLEEP_THRESHOLD {
                                let slice = (rem - HYBRID_SLEEP_HEADROOM).min(MAX_SLEEP_SLICE);
                                std::thread::sleep(slice);
                            } else {
                                for _ in 0..64 {
                                    std::hint::spin_loop();
                                }
                            }
                        }
                        self.last_refill = Instant::now();
                        self.tokens_bytes = self.target_batch_bytes;
                    }
                }
                self.wait_tokens_blocking(should_interrupt)
            }
            RateMode::Cbr { .. } => self.wait_tokens_blocking(should_interrupt),
        }
    }

    fn wait_tokens_blocking(&mut self, should_interrupt: impl Fn() -> bool) -> usize {
        let now = Instant::now();
        self.refill(now);

        if self.tokens_bytes >= self.target_batch_bytes {
            let available = (self.tokens_bytes / self.packet_bytes).floor() as usize;
            return available.min(self.batch_size).max(1);
        }

        let deficit = self.target_batch_bytes - self.tokens_bytes;
        let wait_secs = deficit / self.rate_bytes_per_sec;
        let target = now + Duration::from_secs_f64(wait_secs);

        loop {
            if should_interrupt() {
                return 0;
            }
            let current = Instant::now();
            if current >= target {
                self.refill(current);
                let available = (self.tokens_bytes / self.packet_bytes).floor() as usize;
                if available >= 1 {
                    return available.min(self.batch_size);
                }
                // Floating-point rounding left a sub-nanosecond shortfall: spin briefly.
                std::hint::spin_loop();
                continue;
            }

            let rem = target.saturating_duration_since(current);
            if rem >= HYBRID_SLEEP_THRESHOLD {
                let slice = (rem - HYBRID_SLEEP_HEADROOM).min(MAX_SLEEP_SLICE);
                std::thread::sleep(slice);
            } else {
                for _ in 0..64 {
                    std::hint::spin_loop();
                }
            }
        }
    }

    /// Non-blocking pacing poll for cooperative async Tokio tasks (low-rate flows).
    pub fn poll_async(&mut self) -> PacerAction {
        match self.mode {
            RateMode::MaxRate => PacerAction::Send(self.batch_size),
            RateMode::Burst { on_ms, off_ms, .. } => {
                if off_ms > 0 {
                    let cycle_ms = on_ms.saturating_add(off_ms).max(1);
                    let pos_ms = (self.burst_epoch.elapsed().as_millis() as u64) % cycle_ms;
                    if pos_ms >= on_ms {
                        let remaining_ms = (cycle_ms - pos_ms).min(10);
                        self.last_refill = Instant::now();
                        self.tokens_bytes = self.target_batch_bytes;
                        return PacerAction::Sleep(Duration::from_millis(remaining_ms.max(1)));
                    }
                }
                self.poll_tokens_async()
            }
            RateMode::Cbr { .. } => self.poll_tokens_async(),
        }
    }

    fn poll_tokens_async(&mut self) -> PacerAction {
        let now = Instant::now();
        self.refill(now);

        if self.tokens_bytes >= self.packet_bytes {
            let available = (self.tokens_bytes / self.packet_bytes).floor() as usize;
            return PacerAction::Send(available.min(self.batch_size).max(1));
        }

        let deficit = self.packet_bytes - self.tokens_bytes;
        let wait_secs = (deficit / self.rate_bytes_per_sec).min(0.005);
        let wait = Duration::from_secs_f64(wait_secs);
        if wait >= HYBRID_SLEEP_THRESHOLD {
            PacerAction::Sleep(wait - HYBRID_SLEEP_HEADROOM)
        } else {
            PacerAction::Yield
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn timer_resolution_guard_raii_lifecycle() {
        let guard = TimerResolutionGuard::acquire_1ms();
        #[cfg(windows)]
        assert!(
            guard.is_active(),
            "Windows timeBeginPeriod(1) should succeed"
        );
        #[cfg(not(windows))]
        assert!(!guard.is_active());
        drop(guard);
    }

    #[test]
    fn pacer_cbr_accuracy_at_100mbps_and_1gbps() {
        let _timer = TimerResolutionGuard::acquire_1ms();
        let wire_pkt_len = 1396usize; // 8B GTP-U + 20B IPv4 + 8B UDP + 1360B payload

        for target_bps in [100_000_000u64, 1_000_000_000u64] {
            let mut pacer = RatePacer::new(RateMode::Cbr { bps: target_bps }, wire_pkt_len, 1);
            let start = Instant::now();
            let duration = Duration::from_millis(300);
            let mut total_packets = 0u64;

            while start.elapsed() < duration {
                let batch = pacer.wait_for_batch_blocking(|| start.elapsed() >= duration);
                if batch == 0 {
                    break;
                }
                total_packets += batch as u64;
                pacer.consume(batch);
            }

            let elapsed_secs = start.elapsed().as_secs_f64();
            let measured_bps = (total_packets as f64 * wire_pkt_len as f64 * 8.0) / elapsed_secs;
            let accuracy_pct = (measured_bps / target_bps as f64) * 100.0;

            assert!(
                (94.0..=106.0).contains(&accuracy_pct),
                "CBR target {target_bps} bps pacing accuracy out of range: {accuracy_pct:.2}% (measured {measured_bps:.0} bps)"
            );
        }
    }

    #[test]
    fn pacer_reset_cleanly_changes_rate_immediately() {
        let _timer = TimerResolutionGuard::acquire_1ms();
        let wire_pkt_len = 1396usize;

        let mut pacer = RatePacer::new(RateMode::Cbr { bps: 50_000_000 }, wire_pkt_len, 1);
        assert_eq!(pacer.batch_size(), 4);

        let phase1_start = Instant::now();
        let mut phase1_pkts = 0u64;
        while phase1_start.elapsed() < Duration::from_millis(120) {
            let n = pacer.wait_for_batch_blocking(|| phase1_start.elapsed() >= Duration::from_millis(120));
            if n == 0 {
                break;
            }
            phase1_pkts += n as u64;
            pacer.consume(n);
        }

        // Step up 10x to 500 Mbps and verify immediate increase
        pacer.reset(RateMode::Cbr { bps: 500_000_000 }, wire_pkt_len, 1);
        assert_eq!(pacer.batch_size(), 16);

        let phase2_start = Instant::now();
        let mut phase2_pkts = 0u64;
        while phase2_start.elapsed() < Duration::from_millis(120) {
            let n = pacer.wait_for_batch_blocking(|| phase2_start.elapsed() >= Duration::from_millis(120));
            if n == 0 {
                break;
            }
            phase2_pkts += n as u64;
            pacer.consume(n);
        }

        assert!(
            phase2_pkts > phase1_pkts * 5,
            "expected phase2 ({phase2_pkts}) >> phase1 ({phase1_pkts}) after 10x live rate reset"
        );
    }

    #[test]
    fn pacer_burst_and_interrupt_handling() {
        let stop = AtomicBool::new(false);
        let mut pacer = RatePacer::new(
            RateMode::Burst {
                peak_bps: 100_000_000,
                on_ms: 20,
                off_ms: 40,
            },
            1396,
            1,
        );

        let batch = pacer.wait_for_batch_blocking(|| stop.load(Ordering::Relaxed));
        assert!(batch >= 1);
        pacer.consume(batch);

        stop.store(true, Ordering::Relaxed);
        let max_pacer = &mut RatePacer::new(RateMode::MaxRate, 1396, 1);
        assert_eq!(
            max_pacer.wait_for_batch_blocking(|| stop.load(Ordering::Relaxed)),
            0
        );
    }
}
