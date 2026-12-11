//! `mme-pcap` — Zero-dependency native PCAPNG real-time capture synthesizer and exporter.
//!
//! Implements IETF PCAPNG (little-endian v1.0) writing three virtual interfaces into a single
//! Wireshark-ready `.pcapng` file:
//! - **IF 0 (`s1-mme`)**: `LINKTYPE_ETHERNET (1)` carrying synthesized
//!   `Ethernet + IPv4 + SCTP (CRC32c, PPID=18) + S1AP`.
//! - **IF 1 (`nas-plain`)**: `LINKTYPE_USER0 (147)` carrying decrypted plain NAS companion frames
//!   annotated with UTF-8 `opt_comment` (`IMSI / Direction / Algo / NAS_COUNT`).
//! - **IF 2 (`s1-u`)**: `LINKTYPE_ETHERNET (1)` carrying synthesized
//!   `Ethernet + IPv4 + UDP + GTP-U` with configurable `Off | ControlOnly | Sampled | All` filtering.

pub mod error;
pub mod pcapng;
pub mod recorder;
pub mod synth;

pub use error::PcapError;
pub use pcapng::{
    current_timestamp_ns, write_default_headers, write_epb, write_idb, write_shb, InterfaceDesc,
    ShbOptions, BLOCK_TYPE_EPB, BLOCK_TYPE_IDB, BLOCK_TYPE_SHB, BYTE_ORDER_MAGIC, DEFAULT_SNAPLEN,
    INTERFACE_NAS_PLAIN, INTERFACE_S1_MME, INTERFACE_S1_U, LINKTYPE_ETHERNET, LINKTYPE_USER0,
    OPT_COMMENT, OPT_ENDOFOPT, OPT_IF_DESCRIPTION, OPT_IF_NAME, OPT_IF_TSRESOL, TS_RESOL_MICROS,
    TS_RESOL_NANOS,
};
pub use recorder::{
    PcapGtpuMode, PcapHandle, PcapRecorder, PcapSessionInfo, PcapSessionManager, PcapStats,
    DEFAULT_CHANNEL_CAPACITY,
};
pub use synth::{
    internet_checksum, ipv4_header_checksum, sctp_crc32c, synth_eth_ipv4_sctp_s1ap,
    synth_eth_ipv4_udp_gtpu, udp_ipv4_checksum, verify_sctp_crc32c, ETHERTYPE_IPV4, ETH_HEADER_LEN,
    IPV4_HEADER_LEN, IP_PROTO_SCTP, IP_PROTO_UDP, SCTP_COMMON_HEADER_LEN,
    SCTP_DATA_CHUNK_HEADER_LEN, SCTP_DEFAULT_S1AP_PORT, SCTP_PPID_S1AP, UDP_DEFAULT_GTPU_PORT,
    UDP_HEADER_LEN,
};

/// Crate name identifier.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

/// Crate version from Cargo metadata.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns a human-readable health marker for workspace diagnostics.
pub fn health_status() -> &'static str {
    "mme-pcap: native PCAPNG engine ready"
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use bytes::BytesMut;

    use super::*;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "mme-pcap-test-{}-{}-{}",
                std::process::id(),
                tag,
                seq
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self { path: dir }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Debug)]
    enum ParsedBlock {
        Shb {
            byte_order_magic: u32,
            major: u16,
            minor: u16,
            section_length: i64,
            options: Vec<(u16, Vec<u8>)>,
        },
        Idb {
            link_type: u16,
            snaplen: u32,
            options: Vec<(u16, Vec<u8>)>,
        },
        Epb {
            interface_id: u32,
            timestamp_ns: u64,
            captured_len: u32,
            original_len: u32,
            packet_data: Vec<u8>,
            options: Vec<(u16, Vec<u8>)>,
        },
    }

    fn read_u16_le(data: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([data[off], data[off + 1]])
    }

    fn read_u32_le(data: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
    }

    fn read_i64_le(data: &[u8], off: usize) -> i64 {
        i64::from_le_bytes([
            data[off],
            data[off + 1],
            data[off + 2],
            data[off + 3],
            data[off + 4],
            data[off + 5],
            data[off + 6],
            data[off + 7],
        ])
    }

    fn parse_options(buf: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut opts = Vec::new();
        let mut pos = 0;
        while pos < buf.len() {
            assert!(pos + 4 <= buf.len(), "truncated PCAPNG option header");
            let code = read_u16_le(buf, pos);
            let len = usize::from(read_u16_le(buf, pos + 2));
            pos += 4;
            if code == OPT_ENDOFOPT {
                assert_eq!(len, 0, "opt_endofopt must have length 0");
                break;
            }
            assert!(pos + len <= buf.len(), "truncated PCAPNG option value");
            opts.push((code, buf[pos..pos + len].to_vec()));
            let pad = (4 - (len % 4)) % 4;
            for &b in &buf[pos + len..pos + len + pad] {
                assert_eq!(b, 0, "option padding bytes must be zero");
            }
            pos += len + pad;
        }
        opts
    }

    fn parse_pcapng(data: &[u8]) -> Vec<ParsedBlock> {
        let mut blocks = Vec::new();
        let mut pos = 0;
        while pos < data.len() {
            assert!(pos + 12 <= data.len(), "truncated PCAPNG block header");
            let block_type = read_u32_le(data, pos);
            let total_len = usize::try_from(read_u32_le(data, pos + 4)).expect("u32 len");
            assert_eq!(total_len % 4, 0, "block length must be 32-bit aligned");
            assert!(total_len >= 12, "block length must be at least 12 bytes");
            assert!(pos + total_len <= data.len(), "block extends past EOF");

            let trailing_len =
                usize::try_from(read_u32_le(data, pos + total_len - 4)).expect("trailing len");
            assert_eq!(
                total_len, trailing_len,
                "leading and trailing Block Total Length must match"
            );

            let body = &data[pos + 8..pos + total_len - 4];
            match block_type {
                BLOCK_TYPE_SHB => {
                    assert!(body.len() >= 16);
                    let byte_order_magic = read_u32_le(body, 0);
                    let major = read_u16_le(body, 4);
                    let minor = read_u16_le(body, 6);
                    let section_length = read_i64_le(body, 8);
                    let options = parse_options(&body[16..]);
                    blocks.push(ParsedBlock::Shb {
                        byte_order_magic,
                        major,
                        minor,
                        section_length,
                        options,
                    });
                }
                BLOCK_TYPE_IDB => {
                    assert!(body.len() >= 8);
                    let link_type = read_u16_le(body, 0);
                    let reserved = read_u16_le(body, 2);
                    assert_eq!(reserved, 0, "IDB reserved field must be 0");
                    let snaplen = read_u32_le(body, 4);
                    let options = parse_options(&body[8..]);
                    blocks.push(ParsedBlock::Idb {
                        link_type,
                        snaplen,
                        options,
                    });
                }
                BLOCK_TYPE_EPB => {
                    assert!(body.len() >= 20);
                    let interface_id = read_u32_le(body, 0);
                    let ts_high = u64::from(read_u32_le(body, 4));
                    let ts_low = u64::from(read_u32_le(body, 8));
                    let timestamp_ns = (ts_high << 32) | ts_low;
                    let captured_len = read_u32_le(body, 12);
                    let original_len = read_u32_le(body, 16);
                    let cap = usize::try_from(captured_len).expect("cap len");
                    let pad = (4 - (cap % 4)) % 4;
                    assert!(20 + cap + pad <= body.len());
                    let packet_data = body[20..20 + cap].to_vec();
                    for &b in &body[20 + cap..20 + cap + pad] {
                        assert_eq!(b, 0, "EPB packet padding must be zero");
                    }
                    let options = parse_options(&body[20 + cap + pad..]);
                    blocks.push(ParsedBlock::Epb {
                        interface_id,
                        timestamp_ns,
                        captured_len,
                        original_len,
                        packet_data,
                        options,
                    });
                }
                other => panic!("unexpected PCAPNG block type 0x{other:08x}"),
            }

            pos += total_len;
        }
        blocks
    }

    fn opt_str(options: &[(u16, Vec<u8>)], code: u16) -> Option<String> {
        options
            .iter()
            .find(|(c, _)| *c == code)
            .map(|(_, v)| String::from_utf8(v.clone()).expect("UTF-8 option"))
    }

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn health_marker_and_send_sync_traits() {
        assert_eq!(CRATE_NAME, "mme-pcap");
        assert!(!VERSION.is_empty());
        assert!(!health_status().is_empty());
        assert_send_sync::<PcapRecorder>();
        assert_send_sync::<PcapHandle>();
        assert_send_sync::<PcapSessionManager>();
    }

    #[test]
    fn synth_sctp_s1ap_checksums_and_headers_valid_for_all_pad_alignments() {
        // RFC 3309 / Castagnoli standard CRC32c test vector check
        assert_eq!(sctp_crc32c(b"123456789"), 0xE306_9283);

        let enb_ip = Ipv4Addr::new(192, 168, 10, 50);
        let mme_ip = Ipv4Addr::new(192, 168, 10, 10);

        for extra_len in 0..=7usize {
            let payload: Vec<u8> = (0..(13 + extra_len)).map(|i| (i * 17 + 3) as u8).collect();
            let frame = synth_eth_ipv4_sctp_s1ap(
                enb_ip,
                49152,
                mme_ip,
                SCTP_DEFAULT_S1AP_PORT,
                2,
                42 + extra_len as u32,
                &payload,
            );

            // Ethernet II
            assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETHERTYPE_IPV4);
            assert_eq!(frame[0] & 0x01, 0, "dst MAC must be unicast");
            assert_eq!(frame[6] & 0x01, 0, "src MAC must be unicast");

            // IPv4
            let ip = &frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_HEADER_LEN];
            assert_eq!(ip[0], 0x45);
            assert_eq!(ip[9], IP_PROTO_SCTP);
            assert_eq!(
                ipv4_header_checksum(ip),
                0,
                "embedded IPv4 checksum verification must equal 0"
            );
            let ip_total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            assert_eq!(ETH_HEADER_LEN + ip_total_len, frame.len());
            assert_eq!(&ip[12..16], &enb_ip.octets());
            assert_eq!(&ip[16..20], &mme_ip.octets());

            // SCTP Common Header
            let sctp = &frame[ETH_HEADER_LEN + IPV4_HEADER_LEN..];
            assert_eq!(sctp.len() % 4, 0, "SCTP packet must be 4-byte padded");
            assert_eq!(u16::from_be_bytes([sctp[0], sctp[1]]), 49152);
            assert_eq!(
                u16::from_be_bytes([sctp[2], sctp[3]]),
                SCTP_DEFAULT_S1AP_PORT
            );
            let vtag = u32::from_be_bytes([sctp[4], sctp[5], sctp[6], sctp[7]]);
            assert_ne!(vtag, 0, "SCTP verification tag must be non-zero");
            assert!(
                verify_sctp_crc32c(sctp),
                "SCTP little-endian CRC32c must validate"
            );

            // SCTP DATA Chunk
            let chunk = &sctp[SCTP_COMMON_HEADER_LEN..];
            assert_eq!(chunk[0], 0x00, "DATA chunk type");
            assert_eq!(chunk[1], 0x03, "B=1, E=1 flags");
            let chunk_len = usize::from(u16::from_be_bytes([chunk[2], chunk[3]]));
            assert_eq!(chunk_len, SCTP_DATA_CHUNK_HEADER_LEN + payload.len());
            assert_eq!(
                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
                42 + extra_len as u32
            );
            assert_eq!(u16::from_be_bytes([chunk[8], chunk[9]]), 2);
            assert_eq!(
                u32::from_be_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]),
                SCTP_PPID_S1AP
            );
            assert_eq!(
                &chunk[SCTP_DATA_CHUNK_HEADER_LEN..chunk_len],
                payload.as_slice()
            );
            for &pad_byte in &chunk[chunk_len..] {
                assert_eq!(pad_byte, 0, "SCTP chunk padding must be zero");
            }
        }
    }

    #[test]
    fn synth_udp_gtpu_checksums_valid_for_even_and_odd_payloads() {
        let enb_ip = Ipv4Addr::new(10, 20, 0, 2);
        let sgw_ip = Ipv4Addr::new(10, 20, 0, 1);

        for len in [8usize, 9, 12, 15, 64, 1401] {
            let payload: Vec<u8> = (0..len).map(|i| (0x30 + (i % 200)) as u8).collect();
            let frame = synth_eth_ipv4_udp_gtpu(
                enb_ip,
                UDP_DEFAULT_GTPU_PORT,
                sgw_ip,
                UDP_DEFAULT_GTPU_PORT,
                &payload,
            );

            assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETHERTYPE_IPV4);

            let ip = &frame[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_HEADER_LEN];
            assert_eq!(ip[9], IP_PROTO_UDP);
            assert_eq!(ipv4_header_checksum(ip), 0);
            let ip_total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            assert_eq!(ip_total_len, IPV4_HEADER_LEN + UDP_HEADER_LEN + len);

            let udp = &frame[ETH_HEADER_LEN + IPV4_HEADER_LEN..];
            assert_eq!(
                u16::from_be_bytes([udp[0], udp[1]]),
                UDP_DEFAULT_GTPU_PORT
            );
            assert_eq!(
                u16::from_be_bytes([udp[2], udp[3]]),
                UDP_DEFAULT_GTPU_PORT
            );
            assert_eq!(
                usize::from(u16::from_be_bytes([udp[4], udp[5]])),
                UDP_HEADER_LEN + len
            );
            let stored_cksum = u16::from_be_bytes([udp[6], udp[7]]);
            assert_ne!(stored_cksum, 0, "RFC 768 UDP checksum must never be 0x0000");
            assert_eq!(
                udp_ipv4_checksum(enb_ip, sgw_ip, udp),
                0,
                "UDP checksum verification must equal 0"
            );
            assert_eq!(&udp[UDP_HEADER_LEN..], payload.as_slice());
        }
    }

    #[test]
    fn pcapng_binary_blocks_parse_with_exact_symmetry_and_options() {
        let mut buf = BytesMut::new();
        write_default_headers(&mut buf);

        let s1ap_frame = synth_eth_ipv4_sctp_s1ap(
            Ipv4Addr::new(192, 168, 1, 20),
            36412,
            Ipv4Addr::new(192, 168, 1, 10),
            36412,
            0,
            1,
            &[0x00, 0x11, 0x00, 0x07, 0x01, 0x02, 0x03],
        );
        let ts1: u64 = 1_733_846_400_123_456_789;
        write_epb(
            &mut buf,
            INTERFACE_S1_MME,
            ts1,
            &s1ap_frame,
            DEFAULT_SNAPLEN,
            Some("S1SetupRequest eNB=0x00102"),
        );

        let nas_plain = vec![0x07, 0x41, 0x71, 0x08, 0x09];
        let ts2: u64 = ts1 + 500_000;
        let nas_comment = "IMSI=001010000000001 / UL / EEA2+EIA2 / NAS_COUNT=1";
        write_epb(
            &mut buf,
            INTERFACE_NAS_PLAIN,
            ts2,
            &nas_plain,
            DEFAULT_SNAPLEN,
            Some(nas_comment),
        );

        let gtpu_frame = synth_eth_ipv4_udp_gtpu(
            Ipv4Addr::new(10, 0, 0, 2),
            2152,
            Ipv4Addr::new(10, 0, 0, 1),
            2152,
            &[0x30, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        );
        let ts3: u64 = ts2 + 250_000;
        write_epb(&mut buf, INTERFACE_S1_U, ts3, &gtpu_frame, DEFAULT_SNAPLEN, None);

        let blocks = parse_pcapng(&buf);
        assert_eq!(blocks.len(), 7, "1 SHB + 3 IDBs + 3 EPBs");

        // Verify SHB
        match &blocks[0] {
            ParsedBlock::Shb {
                byte_order_magic,
                major,
                minor,
                section_length,
                options,
            } => {
                assert_eq!(*byte_order_magic, BYTE_ORDER_MAGIC);
                assert_eq!(*major, 1);
                assert_eq!(*minor, 0);
                assert_eq!(*section_length, -1);
                assert!(opt_str(options, pcapng::OPT_SHB_USERAPPL)
                    .expect("userappl")
                    .starts_with("mme-simulator/"));
            }
            other => panic!("expected SHB, got {other:?}"),
        }

        // Verify 3 IDBs
        let expected_idbs = [
            (LINKTYPE_ETHERNET, "s1-mme"),
            (LINKTYPE_USER0, "nas-plain"),
            (LINKTYPE_ETHERNET, "s1-u"),
        ];
        for (idx, (exp_dlt, exp_name)) in expected_idbs.iter().enumerate() {
            match &blocks[1 + idx] {
                ParsedBlock::Idb {
                    link_type,
                    snaplen,
                    options,
                } => {
                    assert_eq!(*link_type, *exp_dlt);
                    assert_eq!(*snaplen, DEFAULT_SNAPLEN);
                    assert_eq!(opt_str(options, OPT_IF_NAME).as_deref(), Some(*exp_name));
                    let tsresol = options
                        .iter()
                        .find(|(c, _)| *c == OPT_IF_TSRESOL)
                        .map(|(_, v)| v.as_slice());
                    assert_eq!(tsresol, Some(&[TS_RESOL_NANOS][..]));
                }
                other => panic!("expected IDB at {idx}, got {other:?}"),
            }
        }

        // Verify EPB 0 (S1-MME)
        match &blocks[4] {
            ParsedBlock::Epb {
                interface_id,
                timestamp_ns,
                captured_len,
                original_len,
                packet_data,
                options,
            } => {
                assert_eq!(*interface_id, INTERFACE_S1_MME);
                assert_eq!(*timestamp_ns, ts1);
                assert_eq!(*captured_len as usize, s1ap_frame.len());
                assert_eq!(*original_len as usize, s1ap_frame.len());
                assert_eq!(packet_data, &s1ap_frame);
                assert_eq!(
                    opt_str(options, OPT_COMMENT).as_deref(),
                    Some("S1SetupRequest eNB=0x00102")
                );
            }
            other => panic!("expected EPB, got {other:?}"),
        }

        // Verify EPB 1 (Plain NAS)
        match &blocks[5] {
            ParsedBlock::Epb {
                interface_id,
                timestamp_ns,
                packet_data,
                options,
                ..
            } => {
                assert_eq!(*interface_id, INTERFACE_NAS_PLAIN);
                assert_eq!(*timestamp_ns, ts2);
                assert_eq!(packet_data, &nas_plain);
                assert_eq!(opt_str(options, OPT_COMMENT).as_deref(), Some(nas_comment));
            }
            other => panic!("expected EPB, got {other:?}"),
        }

        // Verify EPB 2 (S1-U)
        match &blocks[6] {
            ParsedBlock::Epb {
                interface_id,
                timestamp_ns,
                packet_data,
                options,
                ..
            } => {
                assert_eq!(*interface_id, INTERFACE_S1_U);
                assert_eq!(*timestamp_ns, ts3);
                assert_eq!(packet_data, &gtpu_frame);
                assert!(options.is_empty());
            }
            other => panic!("expected EPB, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn gtpu_mode_filtering_off_control_only_sampled_and_all() {
        let tmp = TempDirGuard::new("gtpu-modes");
        let src = Ipv4Addr::new(10, 1, 0, 2);
        let dst = Ipv4Addr::new(10, 1, 0, 1);
        let echo_req = [0x32u8, 0x01, 0x00, 0x04, 0, 0, 0, 0, 0, 1, 0, 0];
        let gpdu = [0x30u8, 0xFF, 0x00, 0x04, 0, 0, 0x12, 0x34, 0x45, 0, 0, 4];

        // 1. Off: 0 recorded
        let rec_off = PcapRecorder::start(tmp.path().join("off.pcapng"), PcapGtpuMode::Off, 10)
            .expect("start off");
        rec_off.record_gtpu(src, 2152, dst, 2152, &echo_req, true);
        for _ in 0..10 {
            rec_off.record_gtpu(src, 2152, dst, 2152, &gpdu, false);
        }
        let stats_off = rec_off.flush_and_close().await.expect("close off");
        assert_eq!(stats_off.gtpu_packets, 0);

        // 2. ControlOnly: keeps Echo/EndMarker, drops all G-PDU
        let rec_ctrl = PcapRecorder::start(
            tmp.path().join("ctrl.pcapng"),
            PcapGtpuMode::ControlOnly,
            10,
        )
        .expect("start ctrl");
        rec_ctrl.record_gtpu(src, 2152, dst, 2152, &echo_req, true);
        rec_ctrl.record_gtpu(src, 2152, dst, 2152, &echo_req, true);
        for _ in 0..25 {
            rec_ctrl.record_gtpu(src, 2152, dst, 2152, &gpdu, false);
        }
        let stats_ctrl = rec_ctrl.flush_and_close().await.expect("close ctrl");
        assert_eq!(stats_ctrl.gtpu_packets, 2);

        // 3. Sampled (1/5): keeps all 3 control + 4 out of 20 G-PDU = 7
        let rec_samp =
            PcapRecorder::start(tmp.path().join("sampled.pcapng"), PcapGtpuMode::Sampled, 5)
                .expect("start sampled");
        for _ in 0..3 {
            rec_samp.record_gtpu(src, 2152, dst, 2152, &echo_req, true);
        }
        for _ in 0..20 {
            rec_samp.record_gtpu(src, 2152, dst, 2152, &gpdu, false);
        }
        let stats_samp = rec_samp.flush_and_close().await.expect("close sampled");
        assert_eq!(stats_samp.gtpu_packets, 3 + 4);

        // 4. All: keeps all 2 control + 15 G-PDU = 17
        let rec_all = PcapRecorder::start(tmp.path().join("all.pcapng"), PcapGtpuMode::All, 5)
            .expect("start all");
        for _ in 0..2 {
            rec_all.record_gtpu(src, 2152, dst, 2152, &echo_req, true);
        }
        for _ in 0..15 {
            rec_all.record_gtpu(src, 2152, dst, 2152, &gpdu, false);
        }
        let stats_all = rec_all.flush_and_close().await.expect("close all");
        assert_eq!(stats_all.gtpu_packets, 17);
    }

    #[tokio::test]
    async fn recorder_async_end_to_end_roundtrip_and_checksum_verification() {
        let tmp = TempDirGuard::new("e2e");
        let pcap_path = tmp.path().join("nested").join("attach_flow.pcapng");

        let recorder =
            PcapRecorder::start(&pcap_path, PcapGtpuMode::All, 1).expect("start recorder");
        let enb_ip = Ipv4Addr::new(192, 168, 56, 20);
        let mme_ip = Ipv4Addr::new(192, 168, 56, 10);

        let s1ap_pdu = vec![0x00, 0x0C, 0x40, 0x10, 0xDE, 0xAD, 0xBE, 0xEF, 0x01];
        let nas_pdu = vec![0x07, 0x42, 0x02, 0xE0, 0x06, 0x00];
        let gtpu_pdu = vec![0x30, 0xFF, 0x00, 0x05, 0x00, 0x00, 0x00, 0x01, 1, 2, 3, 4, 5];

        recorder.record_s1ap(
            enb_ip,
            36412,
            mme_ip,
            36412,
            1,
            &s1ap_pdu,
            Some("InitialUEMessage IMSI=001010000000001".to_string()),
        );
        recorder.record_plain_nas(
            &nas_pdu,
            "IMSI=001010000000001 / DL / EEA2+EIA2 / NAS_COUNT=3".to_string(),
        );
        recorder.record_gtpu(enb_ip, 2152, mme_ip, 2152, &gtpu_pdu, false);

        let stats = recorder.flush_and_close().await.expect("flush_and_close");
        assert_eq!(stats.path, pcap_path);
        assert_eq!(stats.s1ap_packets, 1);
        assert_eq!(stats.plain_nas_packets, 1);
        assert_eq!(stats.gtpu_packets, 1);
        assert_eq!(stats.total_packets(), 3);
        assert_eq!(stats.dropped_packets, 0);

        let raw = fs::read(&pcap_path).expect("read pcapng file");
        assert_eq!(raw.len() as u64, stats.bytes_written);

        let blocks = parse_pcapng(&raw);
        assert_eq!(blocks.len(), 7);

        let mut per_if_counts: HashMap<u32, usize> = HashMap::new();
        for block in &blocks[4..] {
            if let ParsedBlock::Epb {
                interface_id,
                packet_data,
                options,
                ..
            } = block
            {
                *per_if_counts.entry(*interface_id).or_default() += 1;
                match *interface_id {
                    INTERFACE_S1_MME => {
                        let ip = &packet_data[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_HEADER_LEN];
                        assert_eq!(ipv4_header_checksum(ip), 0);
                        let sctp = &packet_data[ETH_HEADER_LEN + IPV4_HEADER_LEN..];
                        assert!(verify_sctp_crc32c(sctp));
                        let ppid = u32::from_be_bytes([
                            sctp[SCTP_COMMON_HEADER_LEN + 12],
                            sctp[SCTP_COMMON_HEADER_LEN + 13],
                            sctp[SCTP_COMMON_HEADER_LEN + 14],
                            sctp[SCTP_COMMON_HEADER_LEN + 15],
                        ]);
                        assert_eq!(ppid, SCTP_PPID_S1AP);
                        assert_eq!(
                            opt_str(options, OPT_COMMENT).as_deref(),
                            Some("InitialUEMessage IMSI=001010000000001")
                        );
                    }
                    INTERFACE_NAS_PLAIN => {
                        assert_eq!(packet_data, &nas_pdu);
                        assert_eq!(
                            opt_str(options, OPT_COMMENT).as_deref(),
                            Some("IMSI=001010000000001 / DL / EEA2+EIA2 / NAS_COUNT=3")
                        );
                    }
                    INTERFACE_S1_U => {
                        let ip = &packet_data[ETH_HEADER_LEN..ETH_HEADER_LEN + IPV4_HEADER_LEN];
                        assert_eq!(ipv4_header_checksum(ip), 0);
                        let udp = &packet_data[ETH_HEADER_LEN + IPV4_HEADER_LEN..];
                        assert_eq!(udp_ipv4_checksum(enb_ip, mme_ip, udp), 0);
                        assert_eq!(&udp[UDP_HEADER_LEN..], gtpu_pdu.as_slice());
                    }
                    other => panic!("unexpected interface {other}"),
                }
            }
        }

        assert_eq!(per_if_counts.get(&INTERFACE_S1_MME), Some(&1));
        assert_eq!(per_if_counts.get(&INTERFACE_NAS_PLAIN), Some(&1));
        assert_eq!(per_if_counts.get(&INTERFACE_S1_U), Some(&1));
    }

    #[tokio::test]
    async fn session_manager_lifecycle_and_fanout() {
        let tmp = TempDirGuard::new("session-mgr");
        let mgr = PcapSessionManager::new(tmp.path(), PcapGtpuMode::ControlOnly, 10);

        // Reject empty session name
        assert!(matches!(
            mgr.start_session("   "),
            Err(PcapError::InvalidSessionName { .. })
        ));

        let s1 = mgr
            .start_session("test_endc_attach.pcapng")
            .expect("start s1");
        let s2 = mgr
            .start_session_with_options("../evil/path name", PcapGtpuMode::All, 1)
            .expect("start s2");

        // Ensure path traversal was sanitized inside output_dir
        assert_eq!(s2.path.parent(), Some(tmp.path()));

        let active = mgr.active_sessions();
        assert_eq!(active.len(), 2);
        assert_eq!(mgr.session_path(&s1.id), Some(s1.path.clone()));
        assert_eq!(mgr.session_path(&s2.id), Some(s2.path.clone()));

        // Fan-out traffic across both active sessions
        let src = Ipv4Addr::new(192, 168, 10, 2);
        let dst = Ipv4Addr::new(192, 168, 10, 1);
        mgr.record_s1ap(src, 36412, dst, 36412, 0, &[0x00, 0x11, 0x00, 0x02, 0xAA, 0xBB], None);
        mgr.record_plain_nas(&[0x07, 0x41], "IMSI=001010000000001 / UL / EEA0 / NAS_COUNT=0".to_string());
        // G-PDU: filtered out in s1 (ControlOnly), recorded in s2 (All)
        mgr.record_gtpu(src, 2152, dst, 2152, &[0x30, 0xFF, 0x00, 0x02, 0, 0, 0, 1, 0xAA, 0xBB], false);

        let stats1 = mgr.stop_session(&s1.id).await.expect("stop s1");
        assert_eq!(stats1.s1ap_packets, 1);
        assert_eq!(stats1.plain_nas_packets, 1);
        assert_eq!(stats1.gtpu_packets, 0);

        // After stopping s1, only s2 remains active, but s1's path is still retrievable for download
        assert_eq!(mgr.active_sessions().len(), 1);
        assert_eq!(mgr.session_path(&s1.id), Some(s1.path.clone()));

        // Stopping an already stopped / unknown session yields SessionNotFound
        assert!(matches!(
            mgr.stop_session(&s1.id).await,
            Err(PcapError::SessionNotFound { .. })
        ));

        let stats2 = mgr.stop_session(&s2.id).await.expect("stop s2");
        assert_eq!(stats2.s1ap_packets, 1);
        assert_eq!(stats2.plain_nas_packets, 1);
        assert_eq!(stats2.gtpu_packets, 1);
        assert!(mgr.active_sessions().is_empty());

        // Verify both output files are valid PCAPNG
        let b1 = parse_pcapng(&fs::read(&s1.path).expect("read s1"));
        let b2 = parse_pcapng(&fs::read(&s2.path).expect("read s2"));
        assert_eq!(b1.len(), 4 + 2);
        assert_eq!(b2.len(), 4 + 3);
    }

    #[test]
    fn epb_snaplen_truncation_and_multibyte_utf8_comment() {
        let mut buf = BytesMut::new();
        write_default_headers(&mut buf);

        let big_payload = vec![0xABu8; 100];
        let comment = "IMSI=001010000000001 / UL / EEA2 / 中文注释 / NAS_COUNT=9";
        write_epb(&mut buf, INTERFACE_NAS_PLAIN, 42, &big_payload, 37, Some(comment));

        let blocks = parse_pcapng(&buf);
        assert_eq!(blocks.len(), 5);
        match &blocks[4] {
            ParsedBlock::Epb {
                captured_len,
                original_len,
                packet_data,
                options,
                ..
            } => {
                assert_eq!(*captured_len, 37);
                assert_eq!(*original_len, 100);
                assert_eq!(packet_data.len(), 37);
                assert_eq!(opt_str(options, OPT_COMMENT).as_deref(), Some(comment));
            }
            other => panic!("expected EPB, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn bounded_channel_backpressure_never_blocks_and_counts_drops() {
        let tmp = TempDirGuard::new("backpressure");
        let path = tmp.path().join("burst.pcapng");
        let recorder =
            PcapRecorder::start_with_capacity(&path, PcapGtpuMode::All, 1, 2).expect("start");

        let src = Ipv4Addr::new(10, 0, 0, 2);
        let dst = Ipv4Addr::new(10, 0, 0, 1);
        let payload = vec![0x30u8; 1200];
        let total_sent = 5_000u64;
        for _ in 0..total_sent {
            recorder.record_gtpu(src, 2152, dst, 2152, &payload, false);
        }

        let stats = recorder.flush_and_close().await.expect("close");
        assert_eq!(
            stats.gtpu_packets + stats.dropped_packets,
            total_sent,
            "every submitted packet must be either written or accounted as dropped"
        );
        // File must still be valid PCAPNG regardless of drops
        let blocks = parse_pcapng(&fs::read(&path).expect("read burst file"));
        assert_eq!(blocks.len(), 4 + stats.gtpu_packets as usize);
    }

    #[test]
    fn common_pcap_gtpu_mode_converts_cleanly() {
        assert_eq!(
            PcapGtpuMode::from(mme_common::PcapGtpuMode::Off),
            PcapGtpuMode::Off
        );
        assert_eq!(
            PcapGtpuMode::from(mme_common::PcapGtpuMode::HeadersOnly),
            PcapGtpuMode::ControlOnly
        );
        assert_eq!(
            PcapGtpuMode::from(mme_common::PcapGtpuMode::Full),
            PcapGtpuMode::All
        );
    }
}
