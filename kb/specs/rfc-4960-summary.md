# IETF RFC 4960 (and RFC 9260) — SCTP Reference Summary for S1-MME

- **Specifications**: IETF RFC 4960 (SCTP), obsoleted/clarified by RFC 9260
- **S1-MME Binding**: Standard SCTP Destination Port = **36412**, Payload Protocol Identifier (**PPID**) = **18** (`0x00000012` big-endian) for **S1AP**
- **Stream Allocation (TS 36.412 Section 7)**: Stream `0` for non-UE-associated signaling (`S1Setup`, `Reset`, `Paging`, `Overload`); Streams `1..N-1` for UE-associated signaling (all messages for a given UE pinned to the same stream to preserve in-order delivery without head-of-line blocking across UEs).

---

## 1. SCTP Common Header (12 Bytes, Section 3.1)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|     Source Port Number        |     Destination Port Number   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                      Verification Tag                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                           Checksum                            |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                          Chunk #1 ...                         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **Source / Destination Port**: 16-bit unsigned big-endian integers.
- **Verification Tag**: 32-bit big-endian tag negotiated during INIT/INIT-ACK (`0` ONLY for INIT packets; every subsequent packet MUST carry the peer's Initiate Tag to prevent blind injection).
- **Checksum (CRC32c — Castagnoli, RFC 4960 Appendix B)**:
  - Generator polynomial: `0x1EDC6F41` (bit-reversed representation **`0x82F63B78`**).
  - **Calculation Procedure**:
    1. Set the 4-byte Checksum field (bytes `8..11`) to **`0x00000000`**.
    2. Compute standard reflected CRC32c (init `0xFFFFFFFF`, final XOR `0xFFFFFFFF`) over the **entire SCTP packet** (common header + all chunks + any padding bytes).
    3. Write the resulting 32-bit CRC32c in **little-endian** (network byte order note in RFC 4960 Appendix B: reflected CRC32c result `crc` is placed as `[crc & 0xff, (crc>>8)&0xff, (crc>>16)&0xff, (crc>>24)&0xff]`).
    4. **Self-test vector**: Standard ASCII `"123456789"` yields CRC32c = **`0xE3069283`** (wire bytes `83 92 06 e3`).

---

## 2. Generic Chunk Format & Padding Rule (Section 3.2)

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   Chunk Type  |  Chunk Flags  |         Chunk Length          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                         Chunk Value ...                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **`Chunk Length`**: Includes the 4-byte chunk header + Chunk Value, **excluding** trailing zero-padding bytes.
- **4-Byte Alignment**: Every chunk MUST be padded with `0..3` zero bytes to a multiple of 4 octets before the next chunk (or end of packet).
- **Unknown Chunk Type Handling (top 2 bits of Chunk Type)**:
  - `00`: Stop processing packet, discard.
  - `01`: Stop processing, discard, report in `ERROR` chunk.
  - `10`: Skip chunk, continue processing.
  - `11`: Skip chunk, continue processing, report in `ERROR` chunk.

---

## 3. Core SCTP Chunk Types & Wire Layouts (Section 3.3)

| Type | Name | Key Fields & Role in S1-MME |
| :---: | :--- | :--- |
| **0** | **`DATA`** | Flags: `I` (0x08), `U` (0x04 unordered), `B` (0x02 begin), `E` (0x01 end) -> unfragmented ordered S1AP = **`0x03` (`B\|E`)**. Header (16B): `Type(1) \| Flags(1) \| Len(2) \| TSN(4) \| StreamID(2) \| StreamSeqNum(2) \| PPID(4 = 0x00000012)` + S1AP PDU bytes. |
| **1** | **`INIT`** | Sent with `VTag=0`. Fixed 16B value: `InitiateTag(4) \| a_rwnd(4) \| OutboundStreams(2) \| InboundStreams(2) \| InitialTSN(4)` + optional TLV params (IPv4 `0x0005`, IPv6 `0x0006`, Supported Addr Types `0x000c`). |
| **2** | **`INIT-ACK`** | Sent with `VTag = peer's InitiateTag`. Same 16B fixed fields + **mandatory State Cookie TLV (`Type=0x0007`)**. |
| **3** | **`SACK`** | Fixed 12B value: `CumulativeTSNAck(4) \| a_rwnd(4) \| NumGapAckBlocks(2) \| NumDupTSNs(2)` + Gap Ack Blocks (`StartOffset(2) \| EndOffset(2)`) + Dup TSNs (`4B` each). |
| **4** | **`HEARTBEAT`** | Contains Heartbeat Info TLV (`Type=0x0001`, timestamp/nonce) to keep NAT/idle S1 association alive. |
| **5** | **`HEARTBEAT-ACK`** | Echoes the exact Heartbeat Info TLV verbatim. |
| **6** | **`ABORT`** | Terminates association immediately (no graceful shutdown). Flags bit 0 (`T=1`) if using peer's VTag from received packet when no TCB exists. Optional Error Cause TLVs. Used by `mme-fault` `force_sctp_abort`. |
| **7** | **`SHUTDOWN`** | Graceful close initiation carrying `CumulativeTSNAck(4)`. |
| **8** | **`SHUTDOWN-ACK`** | 4-byte empty chunk acknowledging `SHUTDOWN`. |
| **9** | **`ERROR`** | Carries one or more Error Cause TLVs (`CauseCode(2) \| CauseLen(2) \| CauseInfo`). |
| **10** | **`COOKIE-ECHO`** | Echoes State Cookie received in `INIT-ACK` (with `VTag = server's InitiateTag`). May be bundled with initial `DATA`. |
| **11** | **`COOKIE-ACK`** | 4-byte empty chunk completing the 4-way handshake (`ESTABLISHED` state). |
| **14** | **`SHUTDOWN-COMPLETE`** | 4-byte chunk completing graceful close (`T` flag bit 0 if no TCB). |

---

## 4. 4-Way Handshake & S1-MME Lifecycle

```text
eNB (Client)                                     MME Simulator (Server :36412)
  | --- INIT (VTag=0, InitTag_A, InitTSN_A) --------------------> |
  | <--- INIT-ACK (VTag=InitTag_A, InitTag_B, StateCookie) ------ |
  | --- COOKIE-ECHO (VTag=InitTag_B, StateCookie) --------------> |
  | <--- COOKIE-ACK (VTag=InitTag_A) ---------------------------- |
  |        [Association ESTABLISHED]                              |
  | --- DATA (B|E, Stream=0, SSN=0, PPID=18, S1SetupRequest) ---> |
  | <--- SACK + DATA (Stream=0, SSN=0, PPID=18, S1SetupResp) ---- |
```

- **Windows Implementation Note**: Because Windows lacks native kernel SCTP sockets, `mme-transport` supports pure-Rust **userspace SCTP over UDP encapsulation (RFC 6951, default UDP port 9899)** or raw IP protocol 132 / Npcap for direct real-eNB interoperability, while Linux uses native `IPPROTO_SCTP` sockets (with userspace RFC 4960 codec available for fault injection such as `force_sctp_abort` and CRC32c manipulation).
