# OneMira C1 — WebUSB MBC1 Protocol Prototype

A single self-contained HTML page (no build step, no dependencies) that talks the reverse-engineered
**MBC1 v2** wire protocol to an OneMira C1 recorder over **WebUSB** — bypassing OneMira Desktop
entirely. Companion doc: [`../SPEC-c1-file-transfer.md`](../SPEC-c1-file-transfer.md).

## What it does

- **Device picker** (optional VID/PID filter) → opens the device, lists interfaces with
  class/subclass/protocol + endpoints, auto-recommends the **CDC-ACM data interface**
  (class `0x0A/0x00`) or a vendor bulk interface.
- **CDC init** replicating the OneMira macOS app's serial setup: `SET_LINE_CODING`
  (115200 8N1) + `SET_CONTROL_LINE_STATE` (DTR asserted) on the CDC control interface.
- **MBC1 encoder/decoder**: 16-byte header (`"MBC1"` magic, version 2, type, flags u16,
  sequence u32, length u32, payload ≤ 16384), stream reassembly across arbitrary USB read
  boundaries, garbage resync, version rejection. Unit-tested in Node (round-trip, fragmentation,
  resync, max-payload).
- **Probe buttons** for unauthenticated/gated commands: `GET_DEVICE_INFO`, `GET_SYNC_STATUS`,
  `GET_LAST_SYNC_HOST_ID`, `PING`, `LIST_SESSIONS`, `PAIR_BEGIN`, `BEGIN_SYNC`,
  `DIR_SUMMARY`, `RECONNECT_BEGIN`, `RECONNECT_PROVE` (best-guess HMAC), `END_SYNC`, plus a
  **custom frame sender** (any type + hex payload).
- **Live frame log** with decoded annotations — notably `FT_ERROR` replies are decoded against the
  full error table (a structured `ERR_AUTH_FAILED` still proves the link works end-to-end),
  `BEGIN_SYNC_ACK` captures the `sync_id` for follow-up probes, `PAIR_BEGIN_ACK`/`RECONNECT_BEGIN_ACK`
  are hex-dumped with field hints.
- **Capture export** to `.ndjson` for later protocol analysis.
- Built-in **protocol reference** (frame types, error codes, observed-vs-guessed list).

## Run it

```bash
cd prototype
python3 -m http.server 8421
# then open http://localhost:8421/c1-webusb-proto.html in Chrome or Edge
```

WebUSB requires a secure context (`localhost` counts; `file://` does not). **Quit OneMira Desktop
first** — it holds the USB link exclusively.

## Platform notes

| OS | Status |
|---|---|
| macOS | Should work out of the box (Chrome claims the CDC interface via IOKit). |
| Linux | Unbind `cdc_acm` from the interface + udev MODE rule (commands on the page). |
| Windows | CDC interfaces owned by `usbser.sys` usually can't be claimed unless the device has a WCID/WinUSB compatible ID; otherwise swap the driver with Zadig (reversible). |

## Observed vs guessed

**Observed** (from the Android APK + macOS app): framing, all frame types, error table, constants
(`HOST_CAPABILITIES=0xD8030F0C`, PBKDF2 10000 iters), handshake sequencing, HMAC domain names,
CDC serial config (115200 + DTR).

**Guessed** (byte layouts inside multi-field payloads — the Rust FFI owns the exact encodings):
`BEGIN_SYNC`=hostId[16]; `PAIR_BEGIN`=session[8]+caps u32; `RECONNECT_BEGIN`=hostId[16]+nonce[16]+caps u32;
`PING`=epoch u64+nonce[8]; `LIST_SESSIONS`=cursor u32+limit u16; `RECONNECT_PROVE`=
`HMAC-SHA256(credential, domain‖hostId‖hostNonce‖deviceNonce‖gen u32‖caps u32)`.
Wrong guesses surface as `FT_ERROR` or silence — both are informative.

**Not implemented:** EC-JPAKE pairing rounds (wire format lives in the Rust FFI — next RE target),
secure-envelope sealing of post-auth frames, and the backfill/file-sync data planes.

## Next steps

1. Capture VID/PID + interface layout with a real C1 (fills the spec §11 checklist).
2. Send unauthenticated probes; record which return structured errors vs silence.
3. Extract the J-PAKE + `reconnectProof` encodings from `libmira_mobile_ffi` (disassembly) to
   implement full pairing/reconnect in the page.
4. Once auth works: `BEGIN_SYNC` → `DIR_SUMMARY` → `REQUEST_FILE_READ` to pull device Markdown
   straight into the browser.
