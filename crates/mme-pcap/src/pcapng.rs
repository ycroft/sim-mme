//! Pure-Rust IETF PCAPNG binary encoder (little-endian, v1.0).
//!
//! Encodes Section Header Blocks (SHB), Interface Description Blocks (IDB),
//! and Enhanced Packet Blocks (EPB) with strict 32-bit block-length alignment
//! and optional UTF-8 `opt_comment` annotations so Wireshark/`tshark` can
//! open generated `.pcapng` files out-of-the-box.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::{BufMut, BytesMut};

/// PCAPNG Section Header Block type (`0x0A0D0D0A`).
pub const BLOCK_TYPE_SHB: u32 = 0x0A0D_0D0A;
/// PCAPNG Interface Description Block type (`0x00000001`).
pub const BLOCK_TYPE_IDB: u32 = 0x0000_0001;
/// PCAPNG Enhanced Packet Block type (`0x00000006`).
pub const BLOCK_TYPE_EPB: u32 = 0x0000_0006;

/// Little-endian byte-order magic stored inside SHB (`0x1A2B3C4D`).
pub const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;
/// PCAPNG major version (1).
pub const PCAPNG_VERSION_MAJOR: u16 = 1;
/// PCAPNG minor version (0).
pub const PCAPNG_VERSION_MINOR: u16 = 0;

/// Link-layer type: IEEE 802.3 Ethernet (`LINKTYPE_ETHERNET = 1`).
pub const LINKTYPE_ETHERNET: u16 = 1;
/// Link-layer type: Private/user-defined DLT 0 (`LINKTYPE_USER0 = 147`),
/// used for decrypted plain NAS companion frames (`nas-eps`).
pub const LINKTYPE_USER0: u16 = 147;

/// Default snapshot length (65,535 bytes).
pub const DEFAULT_SNAPLEN: u32 = 65_535;

/// Interface ID 0: S1-MME control plane (Eth + IPv4 + SCTP + S1AP).
pub const INTERFACE_S1_MME: u32 = 0;
/// Interface ID 1: Decrypted plain NAS companion frames (`DLT_USER0`).
pub const INTERFACE_NAS_PLAIN: u32 = 1;
/// Interface ID 2: S1-U user plane (Eth + IPv4 + UDP + GTP-U).
pub const INTERFACE_S1_U: u32 = 2;

/// Timestamp resolution option value for nanoseconds (`10^-9` s).
pub const TS_RESOL_NANOS: u8 = 9;
/// Timestamp resolution option value for microseconds (`10^-6` s).
pub const TS_RESOL_MICROS: u8 = 6;

/// Option code: End of options list.
pub const OPT_ENDOFOPT: u16 = 0;
/// Option code: UTF-8 comment string (valid in SHB, IDB, EPB).
pub const OPT_COMMENT: u16 = 1;
/// SHB option code: Hardware description.
pub const OPT_SHB_HARDWARE: u16 = 2;
/// SHB option code: Operating system description.
pub const OPT_SHB_OS: u16 = 3;
/// SHB option code: User application description.
pub const OPT_SHB_USERAPPL: u16 = 4;

/// IDB option code: Interface name.
pub const OPT_IF_NAME: u16 = 2;
/// IDB option code: Interface description.
pub const OPT_IF_DESCRIPTION: u16 = 3;
/// IDB option code: Timestamp resolution (1 octet).
pub const OPT_IF_TSRESOL: u16 = 9;

/// Optional metadata encoded in a Section Header Block (SHB).
#[derive(Debug, Clone, Default)]
pub struct ShbOptions<'a> {
    pub hardware: Option<&'a str>,
    pub os: Option<&'a str>,
    pub userappl: Option<&'a str>,
    pub comment: Option<&'a str>,
}

/// Metadata encoded in an Interface Description Block (IDB).
#[derive(Debug, Clone)]
pub struct InterfaceDesc<'a> {
    pub link_type: u16,
    pub snaplen: u32,
    pub name: &'a str,
    pub description: Option<&'a str>,
    pub ts_resol: u8,
}

/// Returns the current UTC wall-clock timestamp in nanoseconds since Unix epoch.
///
/// Never panics even if the system clock is set earlier than 1970-01-01.
#[inline]
pub fn current_timestamp_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Returns the number of zero padding bytes (0..=3) needed to reach a 32-bit boundary.
#[inline]
pub const fn pad4(len: usize) -> usize {
    (4 - (len % 4)) % 4
}

fn truncate_utf8_to_u16(s: &str) -> &[u8] {
    let bytes = s.as_bytes();
    if bytes.len() <= usize::from(u16::MAX) {
        return bytes;
    }
    let mut end = usize::from(u16::MAX);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &bytes[..end]
}

fn write_option(buf: &mut BytesMut, code: u16, value: &[u8]) {
    let len = u16::try_from(value.len()).unwrap_or(u16::MAX);
    let slice = &value[..usize::from(len)];
    buf.put_u16_le(code);
    buf.put_u16_le(len);
    buf.put_slice(slice);
    let pad = pad4(slice.len());
    if pad > 0 {
        buf.put_bytes(0, pad);
    }
}

fn write_end_of_options(buf: &mut BytesMut) {
    buf.put_u16_le(OPT_ENDOFOPT);
    buf.put_u16_le(0);
}

fn write_block<F>(buf: &mut BytesMut, block_type: u32, write_body: F)
where
    F: FnOnce(&mut BytesMut),
{
    let start = buf.len();
    buf.put_u32_le(block_type);
    buf.put_u32_le(0); // Placeholder for leading Block Total Length.

    write_body(buf);

    let body_len = buf.len() - start - 8;
    let pad = pad4(body_len);
    if pad > 0 {
        buf.put_bytes(0, pad);
    }

    let total_len = u32::try_from(buf.len() - start + 4).unwrap_or(u32::MAX);
    buf[start + 4..start + 8].copy_from_slice(&total_len.to_le_bytes());
    buf.put_u32_le(total_len);
}

/// Appends a PCAPNG Section Header Block (SHB, v1.0, little-endian) to `buf`.
pub fn write_shb(buf: &mut BytesMut, opts: &ShbOptions<'_>) {
    write_block(buf, BLOCK_TYPE_SHB, |b| {
        b.put_u32_le(BYTE_ORDER_MAGIC);
        b.put_u16_le(PCAPNG_VERSION_MAJOR);
        b.put_u16_le(PCAPNG_VERSION_MINOR);
        b.put_i64_le(-1); // Unspecified section length (streaming writer).

        let mut wrote_opt = false;
        if let Some(hw) = opts.hardware {
            write_option(b, OPT_SHB_HARDWARE, truncate_utf8_to_u16(hw));
            wrote_opt = true;
        }
        if let Some(os) = opts.os {
            write_option(b, OPT_SHB_OS, truncate_utf8_to_u16(os));
            wrote_opt = true;
        }
        if let Some(app) = opts.userappl {
            write_option(b, OPT_SHB_USERAPPL, truncate_utf8_to_u16(app));
            wrote_opt = true;
        }
        if let Some(comment) = opts.comment {
            write_option(b, OPT_COMMENT, truncate_utf8_to_u16(comment));
            wrote_opt = true;
        }
        if wrote_opt {
            write_end_of_options(b);
        }
    });
}

/// Appends a PCAPNG Interface Description Block (IDB) to `buf`.
pub fn write_idb(buf: &mut BytesMut, desc: &InterfaceDesc<'_>) {
    write_block(buf, BLOCK_TYPE_IDB, |b| {
        b.put_u16_le(desc.link_type);
        b.put_u16_le(0); // Reserved.
        b.put_u32_le(desc.snaplen);

        write_option(b, OPT_IF_NAME, truncate_utf8_to_u16(desc.name));
        if let Some(description) = desc.description {
            write_option(b, OPT_IF_DESCRIPTION, truncate_utf8_to_u16(description));
        }
        write_option(b, OPT_IF_TSRESOL, &[desc.ts_resol]);
        write_end_of_options(b);
    });
}

/// Appends the standard `mme-simulator` SHB and all three virtual IDBs:
/// - IF 0 (`s1-mme`): `LINKTYPE_ETHERNET (1)`, snaplen 65535, nanosecond timestamps
/// - IF 1 (`nas-plain`): `LINKTYPE_USER0 (147)`, snaplen 65535, nanosecond timestamps
/// - IF 2 (`s1-u`): `LINKTYPE_ETHERNET (1)`, snaplen 65535, nanosecond timestamps
pub fn write_default_headers(buf: &mut BytesMut) {
    let userappl = format!("mme-simulator/{}", crate::VERSION);
    let shb_opts = ShbOptions {
        hardware: Some(std::env::consts::ARCH),
        os: Some(std::env::consts::OS),
        userappl: Some(&userappl),
        comment: Some("Native synthesized S1-MME / Plain-NAS / S1-U capture"),
    };
    write_shb(buf, &shb_opts);

    write_idb(
        buf,
        &InterfaceDesc {
            link_type: LINKTYPE_ETHERNET,
            snaplen: DEFAULT_SNAPLEN,
            name: "s1-mme",
            description: Some("S1-MME control plane (Eth/IPv4/SCTP/S1AP)"),
            ts_resol: TS_RESOL_NANOS,
        },
    );
    write_idb(
        buf,
        &InterfaceDesc {
            link_type: LINKTYPE_USER0,
            snaplen: DEFAULT_SNAPLEN,
            name: "nas-plain",
            description: Some("Decrypted plain NAS-EPS companion frames (DLT_USER0)"),
            ts_resol: TS_RESOL_NANOS,
        },
    );
    write_idb(
        buf,
        &InterfaceDesc {
            link_type: LINKTYPE_ETHERNET,
            snaplen: DEFAULT_SNAPLEN,
            name: "s1-u",
            description: Some("S1-U user plane (Eth/IPv4/UDP/GTP-U)"),
            ts_resol: TS_RESOL_NANOS,
        },
    );
}

/// Appends a PCAPNG Enhanced Packet Block (EPB) to `buf`.
///
/// `timestamp_ns` is encoded as 64-bit unsigned integer split into
/// `(Timestamp High, Timestamp Low)` matching `if_tsresol = 9` (nanoseconds).
/// If `packet_data` exceeds `snaplen`, only the first `snaplen` bytes are written
/// while `Original Packet Length` preserves the full untruncated length.
pub fn write_epb(
    buf: &mut BytesMut,
    interface_id: u32,
    timestamp_ns: u64,
    packet_data: &[u8],
    snaplen: u32,
    comment: Option<&str>,
) {
    let orig_len = u32::try_from(packet_data.len()).unwrap_or(u32::MAX);
    let cap_limit = if snaplen == 0 {
        packet_data.len()
    } else {
        usize::try_from(snaplen).unwrap_or(usize::MAX)
    };
    let captured = &packet_data[..packet_data.len().min(cap_limit)];
    let cap_len = u32::try_from(captured.len()).unwrap_or(u32::MAX);

    let ts_high = (timestamp_ns >> 32) as u32;
    let ts_low = (timestamp_ns & 0xFFFF_FFFF) as u32;

    write_block(buf, BLOCK_TYPE_EPB, |b| {
        b.put_u32_le(interface_id);
        b.put_u32_le(ts_high);
        b.put_u32_le(ts_low);
        b.put_u32_le(cap_len);
        b.put_u32_le(orig_len);
        b.put_slice(captured);

        let pkt_pad = pad4(captured.len());
        if pkt_pad > 0 {
            b.put_bytes(0, pkt_pad);
        }

        if let Some(comment_str) = comment {
            write_option(b, OPT_COMMENT, truncate_utf8_to_u16(comment_str));
            write_end_of_options(b);
        }
    });
}
