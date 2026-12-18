# OneMira C1 File Transfer — Reverse-Engineered Spec for an Obsidian Plugin

**Version:** 0.1 (draft) · **Date:** 2026-12-18
**Sources analyzed:**
- Official docs: `https://onemira.com/docs/local-sync` (updated 2026-12-02), `https://onemira.com/docs/cli` (2026-11-15)
- OneMira Android app **v1.0.7** (APK, `com.onemira.app`, decompiled with jadx; Kotlin + UniFFI bindings)
- OneMira macOS app **v1.0.63** (DMG `OneMira-macOS-1.0.63-arm64`; Swift + bundled Rust core, `mira-cli`)
- Native protocol core: `libmira_mobile_ffi.so` (Rust, UniFFI) — shared sync/codec/crypto engine
- `AndroidManifest.xml` (permissions, foreground services)

> Everything below marked **[observed]** comes straight from code/strings; **[inferred]** items are
> reconstructed from decoder logic or naming and should be verified against a live device (checklist in §11).

---

## 1. Executive summary

The C1 recorder moves data to a host (desktop or phone) over **two interchangeable transports**
(USB-C or Bluetooth LE 5.4) using a single framed binary protocol called **MBC1 v2**. All file
transfer is **encrypted, chunked, resumable, and conflict-aware**. There are two distinct data
planes:

| Plane | Carries | Direction | Key mechanism |
|---|---|---|---|
| **A. Recording plane** | Audio recordings (MOP1/c1opus containers), session inventory | Device → Host | `LIST_SESSIONS` → `REQUEST_BACKFILL` → `CHUNK_BATCH`×N → `TRANSFER_BATCH_ACK`×N → `TRANSFER_DONE` → `RELEASE_RECORDING` |
| **B. Document plane** | Markdown context/wiki files, text snapshots, tasks | Bidirectional | `BEGIN_SYNC` → dir summary → per-file read/write with CRC32 + windowed ACKs → file transactions → `END_SYNC` |

Security: pairing via **EC-JPAKE (P-256)** with a **6-digit passcode** (PBKDF2-SHA256, 10 000
iterations); session payloads protected with **AES-GCM "secure envelopes"**; device identity is
bound per host (`host_id`), with **credential generations** to survive factory resets.

The protocol core is a **Rust library** (`mira_mobile_ffi`) exposing a transport-agnostic SPI
(`MobileSyncDeviceAdapter`, 13 methods). The Android and macOS apps are thin clients over it.
**For an Obsidian plugin this is the key finding: the entire host-side sync engine (diffing,
conflicts, manifest, recovery) already exists in Rust and can be reused rather than reimplemented**
(§10).

---

## 2. System architecture

```
┌─────────────── OneMira C1 device ───────────────┐
│  Recordings store (MOP1/c1opus, 32/64 GB)       │
│  Object store + manifest (context/wiki snapshots)│
│  Firmware (OTA-able over BLE + USB)             │
└───────┬─────────────────────────┬───────────────┘
        │ USB-C                   │ BLE 5.4 LE
        │ vendor bulk iface       │ GATT service 0xFE01
        │ (desktop only)          │ (desktop + phone)
┌───────┴─────────────────────────┴───────────────┐
│  Host: OneMira Desktop / Mobile app             │
│  ┌──────────────────────────────────────────┐   │
│  │ Rust core (mira core / mira_mobile_ffi)  │   │
│  │  • MBC1 encode/decode, crypto            │   │
│  │  • sync planner (diff/merge/conflicts)   │   │
│  │  • audio containers (MOP1/c1opus/opus)   │   │
│  │  • SQLite workspace + git versioning     │   │
│  └──────────────────────────────────────────┘   │
│  Transport adapters (Swift/Kotlin):             │
│   • BLE GATT (FE01..FE06)                       │
│   • USB vendor-bulk "serial replay" (macOS)     │
│  Output: ~/.onemira/context, ~/.onemira/wiki    │
│          (plain Markdown) + SQLite + audio      │
└─────────────────────────────────────────────────┘
```

Facts from docs that frame the design **[observed]**:
- C1 connects to **exactly one host at a time**; a second paired host takes over when the first
  disconnects (like BT headphones).
- **Cable first:** plugging in USB-C immediately preempts/speeds up sync; unplugging mid-sync
  resumes over BLE **from the previous transfer point**.
- A short **safety delay** on cable plug/unplug prevents file corruption from flapping.
- If a different (non-activated/foreign) device is plugged in over USB, the host falls back to
  **charging only** ("A different device was connected over USB. To prevent data conflicts, only
  charging is active." — observed in macOS binary).
- While disconnected, C1 keeps recording to onboard storage; on reconnect the host shows
  "Some audio is awaiting transfer" and recovers the missing segments after the session stops
  (`OfflineSyncStage`: NONE→QUEUED→SYNCING→PAUSED→SYNCED→TRANSCRIBING).
- C1 carries **encrypted text snapshots between computers**; edits happen on computers; same-file
  edits on both sides produce a **conflict prompt** (keep local vs keep device snapshot).
- Transcripts/wiki are **open local Markdown files**; the app explicitly handles "Content changed
  elsewhere" conflicts with VS Code/Obsidian (side-by-side compare).

---

## 3. Transports

### 3.1 Bluetooth LE **[observed]**

**GATT service & characteristics** (all `0000xxxx-0000-1000-8000-00805F9B34FB`):

| UUID | Name | Role |
|---|---|---|
| `FE01` | Service | Primary service; BLE scan filter uses this UUID |
| `FE02` | Signal/notify | Device→host notifications (MBC1 frames can arrive here; controller tracks `sourceIsFe02`) |
| `FE03` | Audio | Live recording audio stream (Opus frames, live ASR) |
| `FE04` | ACK | Ack channel (`CharacteristicTarget.FE04_ACK`) |
| `FE05` | State cmd | Host writes state queries; device reports `StateReportV3`, battery, session owner |
| `FE06` | **MBC1** | **Main protocol channel** — MBC1 frames written here, notifications read here |

Vendor-specific 128-bit UUIDs also present: `F000FFC0-…`, `F000FFC1-…`, `F000FFC2-…`
(base `0451-4000-B000-000000000000`). `FFC2` is the **OTA transmit** characteristic
(`otaTransmitUuid`, matched with prefix `F000FFC2-` / suffix `FFC2`); `FFC0/C1` appear in the Rust
core next to pairing/OTA machinery (likely OTA control/progress) **[inferred]**.

**Connection/discovery:**
- Scan with filter `serviceUuid = FE01`.
- **Pairing advertisement** parses into `{ serialNumber: String, session: [u8; 8], capabilities: u16 }`
  (`MobilePairingAdvertisement`). A **reconnect advertisement** is matched against the saved
  credential (`matches_reconnect Advertisement(b, credential)`), so a previously paired host
  recognizes the device without a pairing window.
- MTU handling: controller stores `initialMtu`, computes `maxMbc1WriteLength` / `maxOtaWriteLength`;
  MBC1 frames larger than the ATT PDU are sent as **fragmented writes** (`OutgoingWrite.isFragmentContinuation`,
  ordered queue, only FE06_MBC1 supports continuation). File-read chunk sizes are derived from the
  negotiated PDU (`file_read_chunk_size(maxPdu)`; default read request `maxLen = 3892` bytes).
- Writes are queued with per-write options: `delayMs`, `withResponse`, `highPriority`, fragment flag.
- Heartbeat: `FT_PING(epochSeconds u64, nonce8 [u8;8])` → `FT_PONG`; pong timeout **10 s**.
- Android runs sync in a foreground service
  (`OneMiraC1BleForegroundService`, `FOREGROUND_SERVICE_DATA_SYNC` + `CONNECTED_DEVICE`);
  permissions: `BLUETOOTH_SCAN/CONNECT`, `ACCESS_FINE_LOCATION` (classic scan helper).

### 3.2 USB-C (desktop only) **[observed]**

- The device exposes a **vendor-specific USB interface** (app checks `bInterfaceClass` and matches
  with `IOServiceMatching` by **VID/PID** on macOS; concrete VID/PID are compile-time constants not
  exposed as strings — capture from a live device, §11).
- Transport label in app: `com.onemira.mira.usb-replay.vendor-bulk.io` — raw **vendor bulk
  endpoints**, wrapped as a serial-like connection ("usb replay serial configured baud=115200
  dtr=true" — the 115200/DTR values are serial-emulation cosmetics; the wire carries MBC1 frames).
- A **USB event stream** runs alongside (decoded by `BHProductionUSBEventStreamDecoder`,
  `BHProductionUSBVendorOpcode`, inbox pattern) — used for device events and **USB OTA**
  (`application-mbc1-usb-app-ota-v1`, partition plans, `enterUsbOta`/`enterUsbOtaAck`).
- Swift protocols: `FileSyncTransport`, `SyncDeviceAdapter`, `USBReplaySerialConnection`,
  `ReplayTransport` — i.e. USB and BLE plug into the **same** sync engine via one SPI (§5.5).
- Docs-observed behavior: cable preempts BLE for speed; unplug mid-transfer resumes on BLE from the
  last point; plug/unplug debounce ("safety delay"); foreign USB device → charge-only.

**Implication for Obsidian (desktop plugin):** the plugin can talk to C1 over either transport from
Electron/Node — BLE via `noble` (or Web Bluetooth in restricted contexts) and USB-C via
`serialport`/`node-hid`-style vendor-bulk access (macOS IOKit, Windows WinUSB/libusb, Linux
usbfs). The protocol layer is identical; only the byte pipe differs.

---

## 4. MBC1 wire protocol

### 4.1 Frame format **[inferred header layout; struct observed]**

16-byte big-endian-field header + payload (little-endian integers, per `readU16LE/readU32LE`
helpers and the decoder's LE length check):

```
 0       4   Magic: "MBC1" (4D 42 43 31)
 4       1   Version  — must be 2 (MBC1_VERSION); mismatch → stream reset
 5       1   Frame type (FT_*, table below)
 6       2   Flags    (u16 LE)
 8       4   Sequence (u32 LE) — monotonic per direction; host assigns via nextSeq()
12       4   Payload length (u32 LE) — max 16384 (MAX_PAYLOAD_LENGTH)
16       N   Payload
```

`Mbc1Frame { version: u8, frameType: u8, flags: u16, sequence: u32, payload: [u8] }` (UniFFI
record — observed). A `StreamDecoder` reassembles frames from arbitrary chunk boundaries
(`push(chunk) -> [Frame]`, `hasBufferedData`, `reset`); the Kotlin wrapper rejects a first frame
whose version ≠ 2 or whose declared length exceeds the buffer limit, then resets.

Flags: used for secure-envelope framing (`enqueueMbc1(..., secure, flags, ...)` — payload sealed
with AES-GCM before framing, §5.3) and priority/continuation hints at the transport layer.

### 4.2 Frame type catalog **[observed — exact values]**

Host → device (commands):

| FT | Value | Name | Payload (observed fields) |
|---:|---:|---|---|
| `FT_LIST_SESSIONS` | 2 | List recording sessions | `cursor: u32, limit: u16 (1..48)` |
| `FT_REQUEST_BACKFILL` | 3 | Request recording audio | session entry + `transfer_id[16]` + optional `startChunkSeq: u32` (resume) |
| `FT_RELEASE_RECORDING` | 4 | Delete recording from device | `MobileReleaseProof { device_sn, credential_generation: u32, recording_id[16], manifest_revision: u32, content_digest[32], transfer_id[16], release_transaction_id[16] }` |
| `FT_PING` | 5 | Heartbeat | `epoch_seconds: u64, nonce8[8]` |
| `FT_REQUEST_FILE_WRITE` | 11 | Begin host→device file write | `path: String, data ≤ u32::MAX` (inline first chunk) |
| `FT_FILE_CHUNK_DOWN` | 12 | File chunk (host→device) | `offset: u32, data` |
| `FT_FILE_WRITE_FINALIZE` | 13 | Finalize write | `expected_crc32: u32` |
| `FT_GET_DEVICE_INFO` | 15 | Query device info | — |
| `FT_DELETE_FILE` | 16 | Delete device file | `path: String` |
| `FT_GET_LAST_SYNC_HOST_ID` | 17 | Ownership probe | — |
| `FT_GET_SYNC_STATUS` | 19 | Query sync status | — |
| `FT_BEGIN_SYNC` | 21 | Begin document sync session | `host_id: [u8]` |
| `FT_CONTROL_OP` | 22 | Control op (recording start/stop etc.) | `ControlOp { START=1, STOP=2, … }, session_token: u64, seq` |
| `FT_REQUEST_DIR_SUMMARY` | 23 | Device store summary | `sync_id: u32` |
| `FT_REQUEST_FILE_READ` | 28 | Read device file chunk | `sync_id: u32, offset: u64, max_len: u32, path: String` |
| `FT_FILE_TX_BEGIN` | 33 | Begin file transaction | `sync_id: u32` |
| `FT_FILE_TX_COMMIT` | 34 | Commit transaction | `sync_id: u32` |
| `FT_FILE_TX_ABORT` | 35 | Abort transaction | `sync_id: u32` |
| `FT_OPEN_PAIRING_WINDOW` | 36 | Open pairing window | — |
| `FT_PAIR_BEGIN` | 37 | PAKE round 0 | `session[8], host_caps: u32 (HOST_CAPABILITIES)` |
| `FT_PASSWORD_ROUND_ONE` | 38 | J-PAKE round 1 | EC-JPAKE message |
| `FT_PASSWORD_ROUND_TWO` | 39 | J-PAKE round 2 | EC-JPAKE message |
| `FT_PASSWORD_CONFIRM` | 40 | J-PAKE confirm | EC-JPAKE message |
| `FT_ACTIVATION_PREPARE/COMMIT/VERIFY` | 41/42/43 | Device activation | challenge/proof envelopes |
| `FT_RECONNECT_BEGIN` | 44 | Reconnect (paired host) | `host_id, host_nonce[16?], host_caps: u32` |
| `FT_RECONNECT_PROVE` | 45 | Prove host identity | proof envelope |
| `FT_PASSWORD_UPDATE` | 46 | Change passcode | set/clear/change variants (PBKDF2 salt+iterations) |
| `FT_PASSWORD_UPDATE_BEGIN` | 47 | Passcode update begin | — |
| `FT_FACTORY_RESET_BEGIN/COMMIT` | 48/49 | Factory reset | challenge w/ serial + 6-digit passcode + salt |
| `FT_TRANSFER_BATCH_ACK` | 50 | ACK a received audio batch | `session_seq: u32, recording_id[16], manifest_revision: u32, content_digest[32], transfer_id[16], next_chunk_seq: u32 (≥1)` |
| `FT_END_SYNC` | 53 | End document sync session | `sync_id: u32` |

Device → host (responses/reports):

| FT | Value | Name | Payload (observed fields) |
|---:|---:|---|---|
| `FT_SESSION_LIST` | 130 | Session inventory | `[MobileRecordingSessionEntry]` (see §6.1) |
| `FT_TRANSFER_DONE` | 132 | Recording transfer complete | `session_seq, recording_id[16], manifest_revision, content_digest[32], transfer_id[16], next_chunk_seq` |
| `FT_PONG` | 133 | Heartbeat reply | echo |
| `FT_CHUNK_BATCH` | 136 | Audio batch | **88-byte header** (`CHUNK_BATCH_HEADER_BYTES`) + MOP1 payload; parsed into `MobileChunkBatch { session_seq, recording_id[16], manifest_revision: u32, content_digest[32], transfer_id[16], first_chunk_seq: u32, next_chunk_seq: u32, sample_rate: u32, duration_ms: u32, record_count: u16, mop1_payload_bytes: u32 }` |
| `FT_FILE_WRITE_READY` | 139 | Write admission | `ok: bool, max_chunk_size: u32` |
| `FT_FILE_CHUNK_ACK` | 140 | Chunk ACK | `ok: bool, ack_offset: u32` |
| `FT_FILE_WRITE_VERIFY` | 141 | Verify request | (verify envelope) |
| `FT_RELEASE_COMMITTED` | 142 | Release committed | `session_seq + ReleaseProof` echo |
| `FT_DEVICE_INFO` | 143 | Device info | `MobileDeviceInfo` |
| `FT_DELETE_FILE_ACK` | 144 | Delete ack | `ok: bool` |
| `FT_LAST_SYNC_HOST_ID` | 145 | Last sync host | `host_id, host_id_hex: String` |
| `FT_BEGIN_SYNC_ACK` | 149 | Sync session started | `sync_id: u32` (parseBeginSyncAck → u32) |
| `FT_CONTROL_ACK` | 150 | Control ack | — |
| `FT_DIR_SUMMARY_UP` | 151 | Store summary | `MobileDirSummary { manifest_exists: bool, manifest_size: u32, object_count: u32, tmp_count: u32, unknown_count: u32 }` |
| `FT_REFRESH_SYNC_LEASE_ACK` | 156 | Lease renewed | `u32` |
| `FT_FILE_CHUNK_UP` | 157 | File chunk (device→host) | `MobileFileChunkUp { chunk_offset: u64, chunk_data: [u8] }` |
| `FT_FILE_READ_COMPLETE` | 158 | Read complete | `crc32: u32, total_read: u64` |
| `FT_FILE_TX_BEGIN_ACK/COMMIT_ACK/ABORT_ACK` | 161/162/163 | Transaction acks | `MobileFileTransactionAck { ok: bool, outcome_unknown: bool }` |
| `FT_OPEN_PAIRING_WINDOW_ACK` | 164 | … | — |
| `FT_PAIR_BEGIN_ACK` | 165 | PAKE ack | `MobilePairBeginAck` (device SN etc., verified against expected SN) |
| `FT_PASSWORD_ROUND_ONE/TWO/CONFIRM_ACK` | 166/167/168 | J-PAKE acks | messages |
| `FT_ACTIVATION_PREPARE/COMMIT/VERIFY_ACK` | 169/170/171 | Activation acks | — |
| `FT_RECONNECT_BEGIN_ACK` | 172 | Reconnect ack | `device_nonce, generation: u32, selected_capabilities: u32` |
| `FT_RECONNECT_PROVE_ACK` | 173 | Prove ack | — |
| `FT_PASSWORD_UPDATE(_BEGIN)_ACK` | 174/175 | … | — |
| `FT_FACTORY_RESET_BEGIN/COMMIT_ACK` | 176/177 | … | — |
| `FT_SYNC_STATUS` | 147 | Sync status | `MobileSyncStatus { device_id: String, binding_epoch: u32, reset_counter: u32, last_sync_host_id, current_session_seq: u32, capabilities: u32, storage_ready: u32, storage_state: u8 }` |
| `FT_END_SYNC_ACK` | 181 | Sync ended | `MobileEndSyncReceipt { status: u8, sync_session_id: u32, proves_standby: bool }` |
| `FT_BATTERY_REPORT` | 10 | Battery | `MobileBatteryReport` (alerts: LOW=1, HIGH_TEMP=2, CRITICAL_LOW=4, THERMAL_SHUTDOWN=8) |
| `FT_ERROR` | 127 | Error | error code (table below) |

Other observed constants: `MBC1_VERSION = 2`, `MAX_PAYLOAD_LENGTH = 16384`,
`HOST_CAPABILITIES = 0xD8030F0C` (host feature bitmask advertised in pair/reconnect),
OTA uses separate packet framing (`MobileBleOtaHeader/Packet`, CRC16-CCITT-FALSE checksums,
`ble_ota_*` functions) and is out of scope for file transfer.

### 4.3 Error codes (`FT_ERROR` payload) **[observed]**

| Code | Name | Code | Name |
|---:|---|---:|---|
| 1 | `ERR_BAD_PAYLOAD` | 13 | `ERR_OTA_ERROR` |
| 2 | `ERR_UNSUPPORTED_VERSION` | 15 | `ERR_PAIRING_TIMEOUT` |
| 3 | `ERR_TIMEOUT` | 16 | `ERR_STORAGE_NOT_READY` |
| 4 | `ERR_AUTH_FAILED` | 17 | `ERR_BUSY_CLOSING` |
| 5 | `ERR_BUSY` / `ERR_BUSY_RECORDING` | 18 | `ERR_BUSY_OTA` |
| 6 | `ERR_SESSION_NOT_FOUND` | 19 | `ERR_PAIRING_SESSION` |
| 7 | `ERR_STORAGE_FULL` | 20 | `ERR_WRONG_PASSCODE` |
| 8 | `ERR_BUSY_OWNER` | 21 | `ERR_PASSCODE_LOCKED` / `ERR_PASSCODE_COOLDOWN` |
| 9 | `ERR_STORAGE_ERROR` | 22 | `ERR_ACTIVATION_CONFLICT` |
| 10 | `ERR_LOW_POWER` | 23 | `ERR_ACTIVATION_REQUIRED` |
| 11 | `ERR_OVER_TEMP` | 24 | `ERR_DEVICE_UNPROVISIONED` |
| 12 | `ERR_SANDBOX_VIOLATION` | 25 | `ERR_ALREADY_PROVISIONED` |
| 26 | `ERR_FILE_NOT_FOUND` | 255 | `ERR_INTERNAL_ERROR` |

`isCredentialInvalidationErrorCode(code)` marks errors that invalidate the saved pairing credential
(force re-pair). `classifyProtocolErrorCode` maps codes to a `ProtocolErrorKind` enum for retry
policy (transient-busy detection in the coordinator).

---

## 5. Device onboarding & key registration

This section is the full pairing/activation/credential lifecycle, decoded from
`OneMiraC1BleSessionController` + `OneMiraC1Protocol` + Rust FFI strings. It is the security core
of the product: **no cloud, no accounts — trust is established entirely over the BLE/USB link.**

### 5.0 Identities & key material **[observed]**

| Identity | Size | Origin | Purpose |
|---|---|---|---|
| Device serial number | String (`C1-XXXXXXXX`) | Factory (advertisement + PAIR_BEGIN_ACK, verified constant-time) | Device identity |
| Pairing session | 8 bytes | Device BLE advertisement (`MobilePairingAdvertisement.session`) | Binds a pairing window to one handshake; also input to physical-pairing key |
| `host_id` | 16 bytes | **Generated by host at activation** (`randomBytes(16)`) | Host identity in reconnect + every `BEGIN_SYNC` |
| Credential | 32 bytes | **Generated by host at activation**, transferred inside the PAKE-encrypted tunnel | Long-term shared secret for reconnect proofs |
| Credential generation | u32 | Device counter, `new = current + 1` at each activation | Anti-rollback / ownership epoch |
| `binding_epoch`, `reset_counter` | u32 | Device (`MobileSyncStatus`) | Binding context for sync state |
| Session key | 32 bytes | PAKE `deriveSecret()` (pairing) or `reconnectProof(...)` (reconnect) | AES-GCM envelope key for the live session |

HMAC-SHA256 with **domain separation** is used for every proof; `constantTimeEquals` for all
comparisons; secrets are zeroized (`Arrays.fill(0)`) after use.

**HMAC domain separators [observed]:**

| Domain | Used for |
|---|---|
| `onemira-pair-host-v2` | Host proof in PAKE confirm |
| `onemira-pair-device-v2` | Device proof in PAKE confirm |
| `onemira-activation-commit-v1` | Device proof it accepted the new credential |
| `onemira-activation-host-v2` | Host proof in activation verify |
| `onemira-activation-device-v2` | Device proof in activation verify (binds generation + capabilities) |
| `onemira-reconnect-session-v2` | Reconnect session-key derivation |
| `onemira-reconnect-host-v2` | Host reconnect proof |
| `onemira-reconnect-device-v2` | Device reconnect proof |
| `onemira-physical-pair-v1` | Physical-pairing key derivation (Rust FFI) |
| `onemira-reconnect-advertisement-v1` | Reconnect-advertisement matching (Rust FFI) |
| `onemira-factory-reset-v1` | Factory-reset proofs (Rust FFI) |

### 5.1 Discovery & pairing-window opening **[observed]**

- Device advertises while in **pairing mode** (hold center button 3 s → white LED flashes, docs).
  Advertisement parses (FFI `parse_pairingAdvertisement`) into
  `{ serialNumber: String, session: [u8;8], capabilities: u16 }`. BLE scan filters on service
  `FE01`; device shows as `C1-XXXXXXXX`.
- An **already-paired host** instead matches a *reconnect advertisement* against its saved
  credential (`matches_reconnect Advertisement(b, credential)`, domain
  `onemira-reconnect-advertisement-v1`) and skips pairing entirely (§5.4).
- An authenticated host can remotely open the pairing window for another device:
  `FT_OPEN_PAIRING_WINDOW (36)` → `FT_OPEN_PAIRING_WINDOW_ACK (164)`
  (tracked via `pairingWindowSequence`).

### 5.2 First-time onboarding (fresh device, no passcode) **[observed]**

The app's guided flow (docs "GET STARTED"): connect → PAKE → **activation transaction** → set a
6-digit Device Passcode (step 4, optional but recommended).

**Step 1 — PAIR_BEGIN (37 → 165).** Host sends `encodePairBegin(session[8], HOST_CAPABILITIES=0xD8030F0C)`.
Device replies `FT_PAIR_BEGIN_ACK` → `PairBeginAck { passwordRequired: bool, serialNumber, salt: [u8], iterations: u64, generation: u64, selectedCapabilities: u64 }`:
- Serial verified against the advertisement (constant-time) — MITM protection.
- If `passwordRequired`: `iterations` **must be 10000** (else session fails).
- Fresh device: `passwordRequired = false`.

**Step 2 — EC-JPAKE (38/39/40 → 166/167/168).** Three-round J-PAKE over an elliptic curve
(P-256 family; FFI `MobileEcJpakeSession(role=CLIENT|SERVER, secret)`):
1. Host `writeRoundOne()` → `FT_PASSWORD_ROUND_ONE (38)`; device ACKs (166); host `readRoundOne`.
2. **Secret selection** (in `sendRoundTwoIfReady`):
   - Device has a passcode → `secret = PBKDF2-SHA256(passcode, salt, 10000)` (32 bytes);
   - Fresh device → `secret = physicalPairingKey(session[8])` (FFI, domain
     `onemira-physical-pair-v1`) — i.e. **possession of the pairing window/advertisement is the
     password** for first-time setup.
   `ecJpakeSession.setSecret(secret)` → `writeRoundTwo()` → `FT_PASSWORD_ROUND_TWO (39)`; ACK 167 →
   `readRoundTwo()` → `deriveSecret()` **must be 32 bytes** → becomes `sessionKey`.
   Wrong/absent passcode surfaces as device-side J-PAKE proof failure (round errors) or later as
   error 20/21 (see §5.5).
3. Host sends `FT_PASSWORD_CONFIRM (40)`:
   `HMAC(sessionKey, "onemira-pair-host-v2", session[8], u32LE(selectedCapabilities))`.
   Device ACKs (168) with the mirror proof under `"onemira-pair-device-v2"`; host verifies
   constant-time. Mismatch on a passcode device → restart pairing asking for the passcode again;
   mismatch on a fresh device → hard fail ("Physical pairing confirmation mismatch").

**Step 3 — Activation transaction (key registration) (41/42/43 → 169/170/171).** Every successful
pairing registers a **new host credential**; all payloads are AES-GCM "secure envelopes" under the
PAKE `sessionKey` (frames marked `secure=true`):

```
Host                                                          Device
 │ 1. candidateTxId       = randomBytes(16)
 │    candidateCredential = randomBytes(32)     ← the long-term key
 │    candidateGeneration = pairAck.generation + 1
 │ FT_ACTIVATION_PREPARE (41) [secure]:
 │    txId[16] || credential[32] || generation u32LE   (52 B)
 │ ────────────────────────────────────────────────────► │ device stores credential
 │ FT_ACTIVATION_PREPARE_ACK (169): 1 status byte (0..2)  │   for a new host_id
 │ FT_ACTIVATION_COMMIT (42) [secure]: txId[16]           │
 │ ────────────────────────────────────────────────────► │
 │ FT_ACTIVATION_COMMIT_ACK (170):                        │
 │    u32LE(generation) ||                                │
 │    HMAC(credential, "onemira-activation-commit-v1",    │ ← device proves it holds
 │         txId, u32LE(generation))                       │   the new credential
 │ ◄──────────────────────────────────────────────────── │
 │ 2. activationChallenge = randomBytes(16)
 │ FT_ACTIVATION_VERIFY (43) [secure]:                    │
 │    challenge[16] ||                                    │
 │    HMAC(credential, "onemira-activation-host-v2",      │ ← host proves identity
 │         txId, challenge, u32LE(gen), u32LE(caps))      │
 │ ────────────────────────────────────────────────────► │
 │ FT_ACTIVATION_VERIFY_ACK (171):                        │
 │    HMAC(credential, "onemira-activation-device-v2",    │ ← device proves identity,
 │         txId, challenge, u32LE(gen), u32LE(caps))      │   binds gen + caps
 │ ◄──────────────────────────────────────────────────── │
 │ 3. isAuthenticated = true; passcode wiped;
 │    SavedCredential(serial, hex(credential), generation,
 │                    hostIdHex = hex(randomBytes(16)))   ← host_id born here
 │    → event Activated(credential) → persisted (§5.7)
 │    → heartbeat PING/PONG ("first_pong") proves the live session
```

Handshake stage machine (UI progress + per-stage timeouts):
`pair_begin 10s → pake_round_1 15s → pake_round_2 15s → pake_confirm 10s → activation_prepare 10s
→ activation_commit 10s → activation_verify 10s → first_pong 10s`.

**Step 4 — set Device Passcode** (docs, optional): authenticated host sends the passcode-update
operation (§5.5) so *future* pairings require it. Until then the device accepts physical-window
pairing by anyone in range — this is why the docs emphasize the passcode "protecting your hardware
against unauthorized pairing".

### 5.3 Re-pairing a provisioned device **[observed]**

Identical to §5.2 except `passwordRequired = true`: the UI shows a 6-digit entry
(`C1PairingPasscodeScreen`, digits sanitized to ASCII 0-9); the passcode becomes the PBKDF2 input.
Wrong passcode → device error **20** (`ERR_WRONG_PASSCODE`) or **21** (locked/cooldown, "Wait 30
seconds"); host resets handshake state and re-sends PAIR_BEGIN (fresh advertisement required for
lockout). Repeated failures can burn the pairing window. `PasscodeRejected(isLockedOut, code)`
drives the UI.

**Ownership consequence:** activation always bumps `generation` (`device + 1`). A previously
activated host's saved generation goes stale, so its reconnects fail (§5.4) until it re-pairs with
the passcode. The device also reports `last_sync_host_id` and session-owner status
(`isOwnedByOtherHost`, `localHostHash`, `OWNER_STATUS_*`) so hosts can detect they've been
superseded. (Docs claim a second paired host "connects automatically once the first disconnects";
the code shows generation-based invalidation — whether the firmware retains multiple per-host
credentials is a device-side question, §11.)

### 5.4 Reconnect (returning paired host) **[observed]**

```
Host                                                          Device
 │ FT_RECONNECT_BEGIN (44): host_id[16] || hostNonce[16] || caps
 │ ────────────────────────────────────────────────────► │ looks up host_id
 │ FT_RECONNECT_BEGIN_ACK (172):                         │
 │    deviceNonce || generation || selectedCapabilities  │
 │ ◄──────────────────────────────────────────────────── │
 │ check generation == savedCredential.generation        │ ← else: re-pair required
 │ sessionKey = reconnectProof(cred, "onemira-reconnect-session-v2",
 │                host_id, hostNonce, deviceNonce, generation, caps)
 │ proof      = reconnectProof(cred, "onemira-reconnect-host-v2",  …same…)
 │ FT_RECONNECT_PROVE (45): proof                        │
 │ ────────────────────────────────────────────────────► │
 │ FT_RECONNECT_PROVE_ACK (173):                         │
 │    reconnectProof(cred, "onemira-reconnect-device-v2", …)
 │ ◄──────────────────────────────────────────────────── │
 │ isAuthenticated = true → Reconnected(serial, generation)
 │ → heartbeat PING/PONG ("first_pong", 10s timeout)
```

`reconnectProof` is an FFI function (HMAC-SHA256 over the domain + transcript, exact encoding in
Rust). Device-side validation rejects all-zero device nonces and missing credential capabilities
("reconnect-begin ack device nonce is all zer0s", "required credential capabilities missing").
After auth, `requireFreshStateReport` forces a fresh `StateReportV3` before sync proceeds.

### 5.5 Passcode lifecycle (Settings → Device) **[observed]**

Operations run **inside an authenticated session**, frames sealed with the session key:

1. `FT_PASSWORD_UPDATE_BEGIN (47)` → ACK (175): fresh `salt[16] || iterations u32` (must be 10000).
2. Host builds with the device-provided salt:
   - **Set** (enable): `encodePasswordUpdateSet(newPasscode, newSalt, iterations)`
   - **Clear** (disable): `encodePasswordUpdateClear(currentPasscode, newSalt, iterations)`
   - **Change**: `encodePasswordUpdateChange(current, currentSalt, new, newSalt, iterations)`
   → `FT_PASSWORD_UPDATE (46)` [secure].
3. ACK (174): 1 byte echoing the requested boolean → `PasswordUpdated` event; fresh state report
   required afterwards.

Lockout semantics: errors 20/21 with a **30-second** cooldown message; `ERR_PASSCODE_LOCKED` /
`ERR_PASSCODE_COOLDOWN` both map to 21. Passcode must be exactly 6 ASCII digits
(`sanitizeSixDigitPin`; factory-reset passcode "must be exactly 6 ASCII digits").

### 5.6 Factory reset **[observed]**

`FT_FACTORY_RESET_BEGIN (48)` → `FT_FACTORY_RESET_BEGIN_ACK (176)` challenge:
`FactoryResetChallenge { passwordRequired, nonce[16], serialNumber, passwordSalt }` (serial must
match the connected device — `FACTORY_RESET_CHALLENGE_IDENTITY_MISMATCH`). If the device has a
passcode, the reset **requires the current passcode** ("This C1 requires your 6-digit device
passcode to reset"); host then sends
`encodeFactoryResetCommit(nonce16, serialNumber, passcode, salt16, iterations)` →
`FT_FACTORY_RESET_COMMIT (49)` → ACK (177). Failure modes: 9 → storage error ("pairing was kept
intact"), 20 → wrong passcode, 21 → locked (30 s). After reset, `reset_counter` changes and all
old credentials/generations are dead → every host must re-pair.

### 5.7 Host-side credential storage **[observed, Android]**

`SavedCredential { serialNumber, credentialHex, generation, hostIdHex }` is persisted in prefs
`onemira_c1_secure_credentials` (blob `saved_credential_v2_gcm`) **encrypted with an AES-256-GCM
key held in the Android KeyStore** (alias `com.onemira.c1.credential.aes256gcm.v1`, 12-byte IV,
128-bit tag). Companion flags: `credential_invalidated_v1` (device reported invalidation → force
re-pair UI), `last_connected_ble_address_v1` (fast reconnect). macOS equivalent: `HostIdentityStorage`
protocol + Keychain (Swift symbols observed). An Obsidian plugin should mirror this: OS-keystore-
wrapped key encrypting the credential blob; never store the 32-byte credential in plaintext.

### 5.8 Post-authentication session hygiene **[observed]**

- Heartbeat `FT_PING(epochSeconds u64, nonce8)` / `FT_PONG`, 10 s pong timeout; first pong proves
  the authenticated link is live ("first_pong" stage).
- `FT_GET_LAST_SYNC_HOST_ID (17→145)` + session-owner reports detect multi-host violations;
  `unbindHost(hostId)` removes a host.
- Credential-invalidation error codes clear `sessionKey` and force re-pair; transient busy errors
  retry with backoff (§8.2).

---

## 6. Data plane A — recording (audio) transfer

### 6.1 Inventory **[observed]**

`FT_LIST_SESSIONS(cursor: u32, limit: u16 ≤ 48)` → `FT_SESSION_LIST` of
`MobileRecordingSessionEntry`:

```text
session_seq: u32          // monotonic session number on device
started_at_ms: u64
duration_ms: u32
chunk_count: u32
file_size: u32
recording_id: [u8; 16]
manifest_revision: u32
credential_generation: u32
content_digest: [u8; 32]  // SHA-256 of recording content
first_chunk_seq: u32
```

Host accumulates up to 4096 entries (`MAX_ACCUMULATED_SESSIONS`), list timeout 8 s, inventory
backoff `[settle, 4 s, 8 s, 16 s, 32 s]`, up to 30 spool polls. "Spool" = device-side pending
queue of unsynced recordings (offline-recording recovery).

### 6.2 Backfill (download one recording) **[observed]**

```
Host                                            Device
 │ FT_REQUEST_BACKFILL(entry, transfer_id[16],   │
 │        startChunkSeq?  ← resume point)        │
 │ ────────────────────────────────────────────► │
 │            FT_CHUNK_BATCH ×N                  │
 │  (88-byte header + MOP1 payload chunks)       │
 │ ◄──────────────────────────────────────────── │
 │ FT_TRANSFER_BATCH_ACK(next_chunk_seq)  ×N     │
 │ ────────────────────────────────────────────► │
 |            FT_TRANSFER_DONE                   │
 │ ◄──────────────────────────────────────────── │
```

- Each batch is ACKed with the **next expected chunk seq** → per-chunk resume. Host tracks
  `activeBackfillExpectedNextSeq`, `activeBackfillReceivedChunks`, buffers up to 64 MiB
  (`MAX_BACKFILL_BUFFER_BYTES`); can buffer in memory or stream to disk (`bufferInMemory` flag).
- Watchdogs: batch stall 10 s (`BACKFILL_BATCH_WATCHDOG_MS`); resume-seek watchdog scales
  30–120 s. On stall/timeout the host re-requests with `startChunkSeq` = last acked seq —
  this is exactly the docs' "Pick Up Where You Left Off" and the USB→BLE handoff behavior.
- `transfer_id[16]` is chosen by the host per backfill run; device echoes it in every batch/done
  so interleaved/concurrent transfers can be discriminated.

### 6.3 Audio containers **[observed]**

- Device audio is stored as **MOP1**: raw concatenated frames
  `[4B "MOP1"][flags: u8][len: u16 LE][payload]`; chunked variant `mop1_chunks` has its own chunk
  header ("read MOP1 chunk header/payload"). Legacy/alternative: `c1opus` (Opus-in-container,
  frame header+payload), detected as `c1opus | mop1_chunks | mop1_raw | empty`.
- FFI: `unpack_c1_mop1_file/bytes` ("Domain 8 offline C1 .mop1"), `unpackC1LiveOpusFile`,
  constant-memory streaming reader, WAV writer (`writePcm16WavFile`), `C1AudioStreamReader`
  (offset seek, resume timeline). Retained recordings on host are **stereo WAV** (docs) or opus
  containers; raw `.c1opus`/`.mop1` can be retained alongside.
- Session metadata sidecar: `asr-checkpoint.json` (completed_through_ms/samples, segments,
  status) for resumable transcription; waveform peaks stored in session frontmatter.

### 6.4 Release (host tells device to drop a recording) **[observed]**

After the host has durably imported a recording, it sends `FT_RELEASE_RECORDING` with a
**release proof**: `{ device_sn, credential_generation, recording_id[16], manifest_revision,
content_digest[32], transfer_id[16], release_transaction_id[16] }` → `FT_RELEASE_COMMITTED` echoes
the proof. This is the device-side storage housekeeping ("C1 removes eligible temporary files…")
and binds deletion to the exact transferred content (no TOCTOU).

---

## 7. Data plane B — document/file sync (the Obsidian-relevant plane)

### 7.1 Device-side store **[observed]**

The C1 exposes a **virtual object store** with a manifest:
`FT_REQUEST_DIR_SUMMARY(sync_id)` → `MobileDirSummary { manifest_exists, manifest_size,
object_count, tmp_count, unknown_count }`. Objects are content-addressed (git-blob-style OIDs —
the host core computes `computeGitBlobOid`); `tmp_*` are in-flight writes, `unknown_*` are objects
not covered by the current manifest (quarantine/replan candidates). Files are addressed by
**relative path** (`context/…`, `wiki/…`, audio attachments); `shouldSkipSyncPath(path)` filters
non-syncable paths; `syncMaxPathsPerTransaction` caps paths per file transaction.

### 7.2 Host-side catalog **[observed]**

The host keeps, per device ("sync/default"):

- `sync/default/manifest.json` (+ `.bak`) — the sync catalog: for each relative path a
  `MobileSyncBaseEntry { relativePath, baseBlobOid, deleted, syncedAt }` (the **base** version
  both sides saw) — this is the three-way-merge anchor.
- Local snapshots: `MobileLocalSyncFileSnapshot { relativePath, entityId, kind, title,
  modifiedAtMs, sizeBytes, exists, utf8Text, blobOid }`.
- SQLite tables: `device_sync_state`, `device_sync_meta`
  (`deviceId, protocolVersion, bindingEpoch, factoryResetCounter, flags, lastSyncHost, lastSeenAt,
  maxSessionSeq, updatedAt`), `device_backfill_state`, `device_sync_lifecycle_history`.
- Conflicts parked in `sync_pending_conflicts.json` until resolved.
- The workspace itself is plain Markdown under `~/.onemira/context` and `~/.onemira/wiki`
  (docs-observed) with git-backed version history ("Git Active", "Version History" in docs).

### 7.3 Sync session lifecycle **[observed]**

```
Host                                              Device
 │ FT_GET_SYNC_STATUS                              │
 │ ──────────────────────────────────────────────► │  (device_id, binding_epoch, reset_counter,
 │ FT_SYNC_STATUS                                  │   last_sync_host_id, current_session_seq,
 │ ◄────────────────────────────────────────────── │   capabilities, storage_ready, storage_state)
 │ FT_BEGIN_SYNC(host_id)                          │
 │ ──────────────────────────────────────────────► │
 │ FT_BEGIN_SYNC_ACK(sync_id: u32)                 │
 │ ◄────────────────────────────────────────────── │
 │ FT_REQUEST_DIR_SUMMARY(sync_id)                 │
 │ ──────────────────────────────────────────────► │
 │ FT_DIR_SUMMARY_UP(manifest…)                    │
 │ ◄────────────────────────────────────────────── │
 │   … plan: diff base vs local vs device …        │
 │ FT_REFRESH_SYNC_LEASE(sync_id)  (periodic)      │
 │ FT_REFRESH_SYNC_LEASE_ACK                       │
 │ FT_FILE_TX_BEGIN(sync_id)                       │
 │ ──────────────────────────────────────────────► │
 │ FT_FILE_TX_BEGIN_ACK(ok, outcome_unknown)       │
 │ ◄────────────────────────────────────────────── │
 │   downloads: FT_REQUEST_FILE_READ(sync_id, offset u64, max_len, path)
 │              → FT_FILE_CHUNK_UP(chunk_offset u64, data) …
 │              → FT_FILE_READ_COMPLETE(crc32, total_read)
 │   uploads:   FT_REQUEST_FILE_WRITE(path, data)
 │              → FT_FILE_WRITE_READY(ok, max_chunk_size)
 │              FT_FILE_CHUNK_DOWN(offset, data) ×window
 │              → FT_FILE_CHUNK_ACK(ok, ack_offset) ×window
 │              FT_FILE_WRITE_FINALIZE(expected_crc32)
 │              → FT_FILE_WRITE_VERIFY → FT_FILE_WRITE_COMPLETE(ok, actual_crc32)
 │   deletes:   FT_DELETE_FILE(path) → FT_DELETE_FILE_ACK(ok)
 │ FT_FILE_TX_COMMIT(sync_id)  |  FT_FILE_TX_ABORT(sync_id)
 │ → FT_FILE_TX_COMMIT_ACK / FT_FILE_TX_ABORT_ACK (ok, outcome_unknown)
 │ FT_END_SYNC(sync_id)                            │
 │ ──────────────────────────────────────────────► │
 │ FT_END_SYNC_ACK(status u8, sync_session_id, proves_standby)
 │ ◄────────────────────────────────────────────── │
```

- **Lease:** `REFRESH_SYNC_LEASE` keeps the device sync session alive (host must keep refreshing
  during long syncs; a dedicated `recoveryLeaseExecutor` exists client-side).
- **Transactions:** a batch of file ops is wrapped in TX_BEGIN/COMMIT/ABORT so the device store
  stays consistent; `outcome_unknown` in the ack tells the host the commit outcome is uncertain →
  recovery phase kicks in (§8.1) instead of blind retry.
- **Read-only sync** (e.g. pulling only): `finishReadOnlySync(syncSessionId)`.

### 7.4 Flow control & compression **[observed]**

`MobileFastFileSyncConfig { version, read_chunk_bytes, read_window, write_chunk_bytes,
write_window, write_ack_every, compressed_write_chunk_bytes, compressed_write_ack_every,
lz4_blocks_enabled }` — windowed ACK protocol (ack every *N* chunks), and **LZ4 block compression**
for writes when negotiated. `fileWriteDefaultChunkSize` and `file_read_chunk_size(maxPdu)` size the
chunks; default read maxLen = 3892 B on BLE (PDU-derived), file read buffer cap 8 MiB.

### 7.5 Diffing & conflict model **[observed]**

- Comparison uses blob OIDs + the base entry: if device blob == base → no device change; if local
  blob == base → no local change; else both-modified/both-created/delete-edit conflicts:
  `SyncConflictKind { BOTH_MODIFIED, BOTH_CREATED, DELETED_ON_DEVICE_EDITED_LOCALLY,
  DELETED_LOCALLY_EDITED_ON_DEVICE }`, doc kinds `SESSION | WIKI | TASKS | OTHER`, sides
  `SyncVersionSide { LOCAL, DEVICE }`.
- Resolutions: `MobileSyncConflictResolution { KEEP_LOCAL, KEEP_DEVICE, KEEP_BOTH }`.
  `KEEP_BOTH` produces a **sibling copy** (`siblingCopyRelativePath`, `siblingCopyEntityId`,
  `needsUploadSync=true`) — non-destructive, matches the docs' "ask whether to keep its local
  version or the snapshot carried by C1".
- UI support data: `MobileSyncDiffSnippet { sectionTitle, localText, localHighlights,
  deviceText, deviceHighlights }` via `computeSyncConflictDiff`; `MobileSyncResult` is
  `Success { syncedCount, plannedTotal, morePending } | PartialFailure { failures[], skippedPaths[] }
  | BatchConflict { conflicts[], failureReason }` — batch conflicts **pause** the run
  (`SyncPhase.NEEDS_CONFLICT_RESOLUTION`) and non-conflicting files continue (docs).
- Initial sync (first pairing with an existing workspace): `MobileInitialSyncStrategy { KEEP_DEVICE,
  KEEP_LOCAL }`.
- Editing protection: `markEditingPath/Session/WikiPage` defers syncing of files the user is
  actively editing; explicit local deletions recorded (`recordExplicitLocalSessionDeletion`,
  `recordExplicitLocalWikiDeletion`) so they sync as deletes rather than resurrections; undo toast
  (`SyncUndoToast`) for conflict resolutions.
- Docs-level behavior (same model): "C1 carries encrypted text snapshots between computers; edits
  happen on the computers" — i.e. the device is a **transport for encrypted snapshots**, not an
  editing target; conflicts are resolved on the host.

### 7.6 Sync state machine (host view) **[observed]**

`SyncPhase { IDLE, CHECKING, SYNCING, VERIFYING, PAUSED_FOR_RECORDING, PAUSED_FOR_AUDIO_BACKFILL,
NEEDS_CONFLICT_RESOLUTION, OFFLINE, ERROR }` (`isActivelyRunning = CHECKING|SYNCING|VERIFYING`).
Triggers: connect, local-edit debounce (`scheduleDebouncedSyncAfterLocalEdit`), manual;
preemptions: live recording start (`preemptForLiveRecording`) and audio backfill
(`preemptForAudioBackfill`), resumed after preemption ends. Progress reported as
`SyncDirectionProgress { phase, completedFiles, totalFiles, statusDetail, lastSyncedAtEpochMs }`.

---

## 8. Recovery & failure handling

### 8.1 File-sync recovery phases **[observed]** (`OneMiraFileSyncRecovery$Phase`)

`NONE → VERSION → MANIFEST → ACTIVE → { REPAIRING → REPAIRED | REPLAN → QUARANTINED_REPLAN } →
VERIFIED → ACKNOWLEDGED`, with `ABORTED`/`UNKNOWN` terminal-ish states. In words: on reconnect
after an interrupted sync the host re-validates protocol version, the sync manifest (with `.bak`
fallback), repairs or quarantines-and-replans inconsistent device objects, verifies, and only then
acknowledges — this is the docs' "Power-Loss Protection: the app uses its last saved state to
recover". Digest helpers (`OneMiraFileSyncRecovery$Digest`, `$Receipt`, `$Outcome`) gate each
transition.

### 8.2 Transient errors & retries **[observed]**

- `isTransientBusySyncError(message)` + `transientRetryDelayMs(message, attempt)` → exponential-ish
  backoff for `ERR_BUSY*`, `ERR_STORAGE_NOT_READY`, etc.
- Inventory backoff ladder `[settle, 4 s, 8 s, 16 s, 32 s]`; heartbeat pong timeout 10 s with
  `retryFileSyncHeartbeat`; handshake stage timeouts 10 s (15 s during PAKE rounds).
- Device-side: `ERR_STORAGE_FULL` → stops accepting new captures and reports the condition (docs);
  `ERR_LOW_POWER`/`ERR_OVER_TEMP` pause transfers (macOS: "Battery low; update paused. Charge or
  connect USB-C and retry.").
- Transport disconnects: `onDisconnected()` parks state; reconnect scan uses `C1ReconnectPolicy`
  (settle delay first), reconnect via credential-matched advertisement.

---

## 9. Host-side data model — what Obsidian would consume

**[observed from docs + app strings]** After OneMira Desktop syncs:

- `~/.onemira/context/` — session Markdown (`context/.folders.json` holds folder classifications;
  sessions are folders/files with YAML frontmatter: `session_id, recording_id, device_session_fp,
  started_at_ms, duration_ms, sample_rate, codec, tracks, transcription{...}, title, aliases,
  is_pinned, is_starred, waveform peaks, …`), transcript segments with word timings
  (`byte_offset, byte_length, end_ms`), backlinks, tags.
- `~/.onemira/wiki/` — wiki pages (Markdown, canonical IDs = path minus `wiki/` prefix and `.md`).
- SQLite DB (FTS5: `segments_fts`, `wiki_fts`) mirroring the Markdown; git repo for version
  history ("Git Active").
- Retained audio as stereo WAV (user choice) + raw containers.
- `mira` CLI: `mira session list|show`, `mira search`, `mira mcp configure <client>`, `mira
  doctor`, backup/restore (`.onemira.zip`), config, status, init. The CLI/MCP server exposes the
  same local data to third parties (docs: "bridge between your local OneMira C1 recordings and
  your computer").

---

## 10. Obsidian plugin integration

### 10.1 Options

| Option | What it does | Effort | Fidelity |
|---|---|---|---|
| **A. Folder watch** | User points Obsidian (or a synced folder) at OneMira Desktop's `~/.onemira/context` + `wiki/` (or a vault subfolder OneMira writes into). Plugin adds C1-aware UX: session notes, audio embeds, status bar, conflict hints. | Low | High (uses official pipeline) |
| **B. CLI/MCP bridge** | Plugin shells out to `mira` (session export, search) or speaks its MCP server for on-demand pulls; still needs OneMira Desktop installed for device sync. | Low–Med | High |
| **C. Direct C1 protocol** | Plugin implements the host side of §3–§8 itself (BLE via `noble`, USB via vendor-bulk/serialport). Works **without** OneMira Desktop. | High | Full, but you own crypto + recovery correctness |
| **D. C via reused Rust core** | Build `mira_mobile_ffi` (or the desktop `mira` core crate) as a Node native addon / sidecar binary; plugin implements only `MobileSyncDeviceAdapter` + a transport. | Med–High | Full, minimal reimplementation |

**Recommendation:** ship **A first** (it's what the vendor intends — docs explicitly cover Obsidian
conflict protection), add **B** as an enhancement, and pursue **D** if/when direct-device support
is required. A working **WebUSB prototype** of the direct path (option C, USB serial variant) lives
in [`prototype/c1-webusb-proto.html`](prototype/c1-webusb-proto.html) — MBC1 framing + probes +
CDC init, no dependencies. Note the exclusivity constraint: **C1 pairs to one host at a time** — a direct plugin
connection will disconnect OneMira Desktop/phone (docs: second device connects automatically once
the first disconnects). That's acceptable for a "C1 → Obsidian only" workflow but should be
surfaced in settings.

### 10.2 If implementing direct protocol (Option C/D) — component sketch

```
obsidian-onemira-c1/
├─ main.ts                     // plugin lifecycle, settings, status bar
├─ sync/
│  ├─ transport-ble.ts         // noble: scan FE01, connect, MTU, frag writes, FE06 rx
│  ├─ transport-usb.ts         // serialport/vendor-bulk: VID/PID match, MBC1 pipe
│  ├─ mbc1.ts                  // frame encode/decode (§4.1), stream decoder, seq mgmt
│  ├─ crypto.ts                // EC-JPAKE (P-256), PBKDF2, AES-GCM envelopes, HMAC domains
│  ├─ adapter.ts               // MobileSyncDeviceAdapter equivalent (13 ops)
│  ├─ catalog.ts               // base entries + blob OIDs + manifest.json (sync/default)
│  ├─ conflicts.ts             // 3-way diff, KEEP_LOCAL/DEVICE/BOTH, sibling copies
│  ├─ recovery.ts              // phases §8.1, lease refresh, outcome_unknown handling
│  └─ backfill.ts              // recording plane §6 (transfer_id, resume, release proof)
└─ notes/                      // vault-side rendering: session notes, audio embeds
```

Hard requirements if going direct:
1. **Reuse the Rust core if possible** (Option D) — re-implementing EC-JPAKE + envelope crypto +
   recovery semantics in TS is the riskiest part; the core is already UniFFI-shaped and
   transport-agnostic by design.
2. Persist `host_id` + credential generation per device; treat `ERR_AUTH_FAILED`/credential
   invalidation errors as "force re-pair".
3. Always keep a `.bak` of the sync manifest and honor `outcome_unknown` (verify, don't replay).
4. Respect device storage states (`storage_ready`, `ERR_STORAGE_FULL`) and battery/thermal pauses.
5. BLE fragmentation: implement FE06 fragment-continuation writes and PDU-sized reads
   (`file_read_chunk_size`), windowed write ACKs per `MobileFastFileSyncConfig`.
6. USB VID/PID + interface class must be captured from a live device (§11).

### 10.3 Settings sketch

- Connection: auto (BLE) / USB-C / off; pairing (6-digit passcode entry); device serial display.
- Sync: auto-sync on connect (debounced), manual "Sync now", conflict policy (ask / keep local /
  keep device / keep both), path filters (`shouldSkipSyncPath` equivalent), audio retention.
- Vault: target folder for context/wiki imports, frontmatter/embed options.

---

## 11. Verification checklist (against live hardware)

- [ ] USB VID/PID + interface class/subclass/protocol of C1 in USB mode (IOKit/lsusb).
- [ ] Confirm MBC1 header byte order & flags semantics with a capture (header layout inferred).
- [ ] Confirm EC-JPAKE curve (P-256 assumed from P256 certs/ECDSA P-256 presence) and round payloads.
- [ ] `HOST_CAPABILITIES = 0xD8030F0C` bit meanings (advertise matching bits or device may reject).
- [ ] F000FFC0/FFC1 roles (OTA control vs progress).
- [ ] Chunk-batch 88-byte header field layout (parse via FFI on device data).
- [ ] `syncMaxPathsPerTransaction` value and `shouldSkipSyncPath` rules (probe via FFI tests).
- [ ] Whether desktop-only features (`.md` snapshot Desktop-to-Desktop sync) change device behavior.
- [ ] BLE long-write vs app-layer fragmentation behavior at negotiated MTU 517.
- [ ] Multi-host credential retention: does firmware keep several `host_id → (credential, generation)`
      entries (docs suggest automatic handoff between paired hosts) or strictly invalidate the
      previous host on each activation (generation bump)? Probe with two paired hosts.
- [ ] Exact `reconnectProof` / `physicalPairingKey` input encoding (Rust-side; matters only if
      reimplementing crypto without the core library).
- [ ] EC-JPAKE curve confirmation (P-256 assumed from ECDSA-P256/HKDF-SHA256 presence).

---

## Appendix A — Key constants **[observed]**

| Constant | Value |
|---|---|
| `MBC1_VERSION` | 2 |
| `MAX_PAYLOAD_LENGTH` | 16 384 B |
| `HOST_CAPABILITIES` | `0xD8030F0C` |
| `CHUNK_BATCH_HEADER_BYTES` | 88 |
| `DEFAULT_FILE_READ_MAX_LEN` | 3 892 B |
| `MAX_FILE_READ_BUFFER_BYTES` | 8 MiB |
| `MAX_BACKFILL_BUFFER_BYTES` | 64 MiB |
| `MAX_ACCUMULATED_SESSIONS` | 4 096 |
| `MAX_SPOOL_POLLS` | 30 |
| `LIST_TIMEOUT_MS` | 8 000 |
| `HEARTBEAT_PONG_TIMEOUT_MS` | 10 000 |
| `HANDSHAKE_STAGE_TIMEOUT_DEFAULT_MS` | 10 000 |
| `HANDSHAKE_STAGE_TIMEOUT_PAKE_ROUND_MS` | 15 000 |
| `BACKFILL_BATCH_WATCHDOG_MS` | 10 000 |
| `BACKFILL_RESUME_SEEK_*_WATCHDOG_MS` | 30 000 – 120 000 |
| `REQUIRED_PBKDF2_ITERATIONS` | 10 000 |
| Session-list page size | ≤ 48 |
| Inventory backoff | [settle, 4 s, 8 s, 16 s, 32 s] |

## Appendix B — BLE channel summary

| Channel | UUID | Direction | Content |
|---|---|---|---|
| Service | `0000FE01-0000-1000-8000-00805F9B34FB` | — | scan filter |
| Signal | `…FE02…` | notify | MBC1 frames (alt path) |
| Audio | `…FE03…` | notify | live Opus audio |
| ACK | `…FE04…` | write/notify | acks |
| State | `…FE05…` | write (host) / notify | state queries, `StateReportV3`, battery, owner |
| MBC1 | `…FE06…` | write + notify | **primary protocol channel** |
| OTA tx | `F000FFC2-0451-4000-B000-000000000000` | write | BLE OTA packets (out of scope) |

## Appendix C — Glossary

- **MBC1** — Mira Bluetooth/C1 wire protocol (v2), framed, sequence-numbered.
- **MOP1** — device recording container (`"MOP1"` frames; raw/chunked variants); `c1opus` is the
  Opus-container variant.
- **Backfill** — downloading a finished recording's audio after the fact (incl. offline segments).
- **Spool** — device-side queue of recordings not yet transferred.
- **Host ID** — per-installation identity bound at pairing; device remembers last sync host.
- **Credential generation / reset counter / binding epoch** — anti-rollback counters surviving
  factory resets.
- **Base blob OID** — git-blob-style OID of the last-synced content; anchor for 3-way diffing.
- **Lease** — time-limited device sync session the host must renew.
```
