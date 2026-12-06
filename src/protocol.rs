// GNet protocol and HID transport for the Genelec GLM USB adapter.
//
// Framing follows the on-wire protocol (see the qlm protocol notes); nothing
// here is a port of another implementation's source.
use anyhow::{Context, Result};
use hidapi::{HidApi, HidDevice};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const VID: u16 = 0x1781;
const PID: u16 = 0x0E39;
const GNET_BROADCAST: u8 = 0xFF;
const CID_VOLUME_GLM: u8 = 0x1F;
// Captured but not driven by any path yet: `0x21` starts a volume interface and
// `0x1D` is its own controller; the volume commands all go through the GLM
// broadcast above. Kept as part of the reverse-engineered CID map.
#[allow(dead_code)]
const CID_START_VOLUME: u8 = 0x21;
#[allow(dead_code)]
const CID_VOLUME_IF: u8 = 0x1D;
const CID_WAKEUP: u8 = 0x3A;
/// Adapter identity string: `GLM Adapter 0 0000 0103 05053`.
const CID_SOFTWARE: u8 = 0x22;
/// Serial/hardware code: `H99999F000`, answered only when the request carries `01`.
const CID_HARDWARE: u8 = 0x19;
/// System info: model, version, hardware revision and build date, as one bar code.
const CID_BAR_CODE: u8 = 0x39;

// The identity CIDs were first named from reads that came back one request behind, so
// each name sat one step off its CID (2026-12-06): `0x22` answered the version string,
// `0x39` the bar code and `0x19` the serial. The lag made the labels look right, and
// the garbage appeared once the stream lined up again.
const GNET_TERM: u8 = 0x7E;
/// How long one reply may take before a read reports "nothing came". A monitor
/// answers in ~7 ms, so this is a lost-reply threshold, not a latency budget.
const REPORT_TIMEOUT: Duration = Duration::from_millis(500);
/// How long one read waits before the exchange repeats its request. The adapter only
/// releases a queued answer on the next write (measured 2026-12-06), so the read window
/// stays short and the repeat is what waits.
const REPLY_WINDOW: Duration = Duration::from_millis(80);
/// Cap on repeats inside one exchange: a frame the bus never answers must not turn the
/// 400 ms lease deadline into an unbounded write loop.
const MAX_REPEATS: usize = 16;

/// The HID operations the transport needs, behind a trait so the reply-handling rules
/// can be tested without an adapter. `hidapi::HidDevice` is the only real one.
pub trait ReportDevice {
    fn write(&self, data: &[u8]) -> Result<usize>;
    fn read_timeout(&self, buf: &mut [u8], timeout_ms: i32) -> Result<usize>;
}

impl ReportDevice for HidDevice {
    fn write(&self, data: &[u8]) -> Result<usize> {
        HidDevice::write(self, data).map_err(Into::into)
    }

    fn read_timeout(&self, buf: &mut [u8], timeout_ms: i32) -> Result<usize> {
        HidDevice::read_timeout(self, buf, timeout_ms).map_err(Into::into)
    }
}

pub struct HidTransport<D: ReportDevice = HidDevice> {
    device: D,
    /// Reports actually read since the handle was opened. The daemon compares it
    /// between cycles to tell a quiet bus from a wedged adapter.
    reads: AtomicU64,
}

impl HidTransport<HidDevice> {
    pub fn open() -> Result<Self> {
        let api = HidApi::new().context("Failed to initialize HID API")?;
        let device = api
            .open(VID, PID)
            .context("GLM USB adapter not found (VID:0x1781 PID:0x0E39)")?;
        Ok(Self {
            device,
            reads: AtomicU64::new(0),
        })
    }
}

impl<D: ReportDevice> HidTransport<D> {
    /// A transport over an already-open device. Tests use it; a real run goes through
    /// `open`, which picks the adapter by VID/PID.
    #[cfg(test)]
    pub fn from_device(device: D) -> Self {
        Self {
            device,
            reads: AtomicU64::new(0),
        }
    }

    /// Successful report reads since the handle was opened.
    pub fn reads(&self) -> u64 {
        self.reads.load(Ordering::Relaxed)
    }

    /// One 64-byte report, or `None` when the adapter stayed quiet for `timeout_ms`.
    ///
    /// hidapi reports a read timeout as a zero-length read. That is a quiet bus, not a
    /// dead handle: a reply can be lost, and only the caller knows whether to retry.
    fn read_report(&self, timeout_ms: i32) -> Result<Option<Vec<u8>>> {
        let mut buf = vec![0u8; 64];
        let n = self.device.read_timeout(&mut buf, timeout_ms)?;
        if n == 0 {
            return Ok(None);
        }
        if n != 64 {
            anyhow::bail!("HID report is {n} bytes, expected 64");
        }
        self.reads.fetch_add(1, Ordering::Relaxed);
        Ok(Some(buf))
    }

    /// Apply PPP byte stuffing (escape 0x7D and 0x7E)
    fn ppp_escape(data: &[u8]) -> Vec<u8> {
        // Stuff everything except the terminator
        let body = &data[..data.len() - 1];
        let term = data[data.len() - 1];
        let mut out = Vec::with_capacity(data.len() + 4);
        for &b in body {
            match b {
                0x7D => out.extend_from_slice(&[0x7D, 0x5D]),
                0x7E => out.extend_from_slice(&[0x7D, 0x5E]),
                _ => out.push(b),
            }
        }
        out.push(term);
        out
    }

    /// Send a GNet message as one HID report.
    /// Format: [0x00] [0x80+len] [PPP-stuffed message]
    pub fn send(&self, msg: &GNetMessage) -> Result<()> {
        if let Some(why) = forbidden_reason(msg.address, &msg.payload()) {
            anyhow::bail!("refusing to send {why} ({:#04X})", msg.command);
        }
        let raw = msg.encode();
        let stuffed = Self::ppp_escape(&raw);

        let mut payload = vec![0x00, 0x80 + stuffed.len() as u8];
        payload.extend_from_slice(&stuffed);

        self.device.write(&payload)?;
        Ok(())
    }

    /// Reassemble one GNet reply from 64-byte reports: each report starts with its
    /// payload length (63), the join drops that byte, and the trailing padding is
    /// stripped before PPP destuffing.
    ///
    /// `Ok(None)` means no report arrived within the read timeout: a lost reply on a
    /// live bus. Only a device error is a transport failure.
    pub fn receive(&self) -> Result<Option<Vec<u8>>> {
        self.receive_within(REPORT_TIMEOUT)
    }

    pub fn receive_within(&self, timeout: Duration) -> Result<Option<Vec<u8>>> {
        let timeout_ms = timeout.as_millis().clamp(1, i32::MAX as u128) as i32;
        let mut segments: Vec<Vec<u8>> = Vec::new();
        loop {
            if segments.len() >= 3 {
                anyhow::bail!("Max response segments (3) exceeded");
            }
            let Some(buf) = self.read_report(timeout_ms)? else {
                return Ok(None);
            };
            // First byte = remaining payload len in this packet (always 63)
            if buf[0] != 63 {
                anyhow::bail!("Unexpected segment header: {} (expected 63)", buf[0]);
            }
            // Join segments (skip first byte of each)
            let mut joined = Vec::new();
            for seg in &segments {
                joined.extend_from_slice(&seg[1..]);
            }
            joined.extend_from_slice(&buf[1..]);
            // Strip trailing nulls
            while joined.last() == Some(&0) {
                joined.pop();
            }
            // Check for terminator
            if joined.last() == Some(&GNET_TERM) {
                // PPP destuff
                let mut destuffed = Vec::new();
                let mut i = 0;
                while i < joined.len() {
                    if joined[i] == 0x7D && i + 1 < joined.len() {
                        match joined[i + 1] {
                            0x5E => destuffed.push(0x7E),
                            0x5D => destuffed.push(0x7D),
                            _ => anyhow::bail!("Invalid PPP escape: 0x7D 0x{:02X}", joined[i + 1]),
                        }
                        i += 2;
                    } else {
                        destuffed.push(joined[i]);
                        i += 1;
                    }
                }
                return Ok(Some(destuffed));
            }
            segments.push(buf);
        }
    }
}

pub struct GNetMessage {
    address: u8,
    command: u8,
    data: Vec<u8>,
}

impl GNetMessage {
    pub fn new(address: u8, command: u8) -> Self {
        Self {
            address,
            command,
            data: vec![],
        }
    }

    pub fn with_data(mut self, data: Vec<u8>) -> Self {
        self.data = data;
        self
    }

    pub fn set_sint24(&mut self, value: i32) {
        let bytes = value.to_be_bytes();
        self.data = bytes[1..].to_vec();
    }

    /// Opcode plus data: what the bus calls the payload, and what the CRC covers
    /// (together with the address).
    fn payload(&self) -> Vec<u8> {
        let mut payload = vec![self.command];
        payload.extend(&self.data);
        payload
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut msg = vec![self.address, self.command];
        msg.extend(&self.data);
        let crc = gsm16(&msg);
        msg.extend_from_slice(&crc.to_be_bytes());
        msg.push(GNET_TERM);
        msg
    }
}

/// Frames the GLM bus must never carry. Each one appears in no GLM capture, and
/// the ones qlm ever considered are refused by its own allowlist; `05 04` is the
/// generator stop and `15` the flash commit, so a wrong payload there is not a
/// cosmetic mistake. `HidTransport::send` is the only place a frame leaves this
/// crate, so one call to this function there cannot be bypassed by a new caller. Source: qlm docs/protocol.md, "Opcodes" (see
/// .agent/plans/2026-11-02-glm5-linux-port.md and /tmp/glm5-port/spec/cid-map.json).
fn forbidden_reason(address: u8, payload: &[u8]) -> Option<&'static str> {
    match payload {
        [0x05, 0x04, ..] => Some("05 04 is the generator stop"),
        [0x15, ..] => Some("15 is the flash commit"),
        [0x3A, 0x01, ..] | [0x3A, 0x02, ..] | [0x3A, 0x06, ..] => {
            Some("3A 01/02/06 are standalone settings")
        }
        [0x10, 0x01, 0x05, ..] => Some("10 01 05 belongs to hlm's store sequence"),
        [0x03, ..] if address == GNET_BROADCAST => {
            Some("a broadcast 03 drops every monitor's lease")
        }
        _ => None,
    }
}

/// `17 01`: the frame GLM sends first in every settings block. Its meaning is
/// unknown (qlm lists it as unconfirmed); it is reproduced only because a faithful
/// block replay needs the same opener.
pub fn block_opener(address: u8) -> GNetMessage {
    GNetMessage::new(address, 0x17).with_data(vec![0x01])
}

/// `10 01 09 00 00 00`: the fixed companion GLM sends right after a level write.
pub fn level_companion(address: u8) -> GNetMessage {
    GNetMessage::new(address, 0x10).with_data(vec![0x01, 0x09, 0x00, 0x00, 0x00])
}

/// `3D 00 00`: an unknown frame GLM sends after the crossover in every block.
pub fn block_middle(address: u8) -> GNetMessage {
    GNetMessage::new(address, 0x3D).with_data(vec![0x00, 0x00])
}

/// `10 0E`: one parametric-EQ band. The five coefficients are little-endian f32 in
/// the order b0, b1, b2, a1, a2, with a1/a2 already divided by a0 and sign-inverted;
/// the trailing byte is `00` for a custom filter. Slots run 0x00-0x13: a two-way
/// monitor keeps 0x00-0x01 for its low shelf and 0x02-0x03 for the high shelf, a
/// subwoofer uses all twenty as peaking bands. A bypassed band is the shortcut
/// b0 = 1.0 with four zeros (hlm protocol.md §5), not an omitted frame: GLM sends
/// every slot of every monitor in each block whether it is flat or not.
pub fn peq_message(address: u8, slot: u8, coeffs: [f32; 5]) -> GNetMessage {
    let mut data = Vec::with_capacity(22);
    data.push(0x0E);
    data.push(slot);
    for c in coeffs {
        data.extend_from_slice(&c.to_le_bytes());
    }
    data.push(0x00);
    GNetMessage::new(address, 0x10).with_data(data)
}

/// The flat/bypass band: b0 = 1.0, everything else zero.
pub fn peq_flat(address: u8, slot: u8) -> GNetMessage {
    peq_message(address, slot, [1.0, 0.0, 0.0, 0.0, 0.0])
}

/// `10 02`: alignment delay, a 32-bit count of 48 kHz samples on every device class
/// (`00 00 01 1A` = 282 samples as captured on a subwoofer).
pub fn delay_message(address: u8, samples: u32) -> GNetMessage {
    let mut data = vec![0x02];
    data.extend_from_slice(&samples.to_be_bytes());
    GNetMessage::new(address, 0x10).with_data(data)
}

/// `10 01 00`: a monitor's level, the same 24-bit linear gain as `1F` but per
/// speaker (`00 6A B6 0F` as captured).
pub fn level_message(address: u8, gain: i32) -> GNetMessage {
    let mut msg = GNetMessage::new(address, 0x10).with_data(vec![0x01, 0x00]);
    let bytes = gain.to_be_bytes();
    msg.data.extend_from_slice(&bytes[1..]);
    msg
}

/// `3B`: bass-management crossover in Hz, big-endian (`00 55` = 85 Hz as captured).
pub fn crossover_message(address: u8, hz: u16) -> GNetMessage {
    GNetMessage::new(address, 0x3B).with_data(hz.to_be_bytes().to_vec())
}

/// `40`: input routing — input index, source, pair selector, AES3 channel
/// (`01` = A, `02` = B, `03` = both). `40 00 02 00 01` and `40 01 02 00 00` both
/// appear in the captured group switch.
pub fn routing_message(address: u8, input: u8, source: u8, pair: u8, channel: u8) -> GNetMessage {
    GNetMessage::new(address, 0x40).with_data(vec![input, source, pair, channel])
}

/// A session this host has leased to a monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub hardware_id: [u8; 3],
    pub session: u8,
}

/// Session ids run from `02` upward; `7D`, `7E` and `F0` are never leasable (they are
/// the escape byte, the frame flag and the adapter's multicast).
pub fn next_session(current: u8) -> Result<u8> {
    let mut next = current.checked_add(1).unwrap_or(0x02);
    loop {
        match next {
            0x7D | 0x7E | 0xF0 => next += 1,
            0x00 | 0x01 | 0xFF => next = 0x02,
            _ => return Ok(next),
        }
    }
}

/// The probe: a broadcast `FE`, the frame GLM sends twice a second to find monitors
/// that hold no lease. Safe to send at any time — it changes nothing, it only asks
/// who is out there.
pub fn probe_message() -> GNetMessage {
    GNetMessage::new(GNET_BROADCAST, 0xFE)
}

/// A lease offer: the adapter's multicast address `F0`, opcode `02`, the monitor's
/// 3-byte hardware id, then the session it should answer on. Not wired into the CLI
/// yet — writing leases takes sessions away from whichever host holds them, and the
/// spec's lease trap makes that a deliberate operation, not a side effect.
pub fn lease_message(hardware_id: [u8; 3], session: u8) -> GNetMessage {
    let mut data = hardware_id.to_vec();
    data.push(session);
    GNetMessage::new(0xF0, 0x02).with_data(data)
}

/// Read a probe answer: `09` followed by the monitor's 3-byte hardware id. The
/// adapter itself answers `01 7E` when no unleased monitor replied, which is `None`
/// here — that is the "everyone is leased" case, not an error.
pub fn parse_probe_answer(frame: &Frame) -> Result<Option<[u8; 3]>> {
    if frame.address != 0x01 {
        anyhow::bail!(
            "probe answers come from the adapter (01), got {:02X}",
            frame.address
        );
    }
    if frame.opcode == 0x7E {
        return Ok(None);
    }
    if frame.opcode != 0x09 {
        anyhow::bail!("expected 09 or 7E, got {:02X}", frame.opcode);
    }
    match frame.data.len() {
        0 => Ok(None),
        3 => Ok(Some([frame.data[0], frame.data[1], frame.data[2]])),
        other => anyhow::bail!("a probe answer carries 3 hardware-id bytes, got {other}"),
    }
}

/// One field of a `09` reply: a tag and its value (0, 1, 2 or 4 bytes, big-endian).
/// The adapter's status and a monitor's telemetry share this encoding — after `09`
/// come tag-value fields with no length byte, and the top two bits of the tag give
/// the value's length: `00` none, `01` one byte, `10` two, `11` four. That rule is
/// qlm's inference over 73k replies (adapter-status.md, telemetry.md) and it fits
/// every frame this host captured too.
pub fn parse_tags(payload: &[u8]) -> Result<Vec<(u8, u32)>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < payload.len() {
        let tag = payload[i];
        let len = match tag >> 6 {
            0b00 => 0,
            0b01 => 1,
            0b10 => 2,
            _ => 4,
        };
        i += 1;
        if i + len > payload.len() {
            anyhow::bail!(
                "tag {tag:02X} wants {len} value bytes, {} left",
                payload.len() - i
            );
        }
        let mut value = 0u32;
        for &b in &payload[i..i + len] {
            value = (value << 8) | u32::from(b);
        }
        out.push((tag, value));
        i += len;
    }
    Ok(out)
}

/// A signed 32-bit view of a tag's value — `DF` (the knob) is the one field that
/// needs it: tenths of a dB, negative below the top stop.
pub fn tag_value_signed(value: u32) -> i32 {
    value as i32
}

/// One identity field for `genlc diagnose`.
///
/// Every field is ASCII padded with a trailing NUL or spaces, and the padding is part
/// of the payload, so trim it first: with the NUL in place every field looked binary.
/// A payload that is not text after all is printed as hex — rendering it through
/// `from_utf8_lossy` is what once put control characters into the `hardware:` line.
fn describe_payload(data: &[u8]) -> String {
    let end = data
        .iter()
        .rposition(|b| *b != b' ' && *b != 0)
        .map_or(0, |last| last + 1);
    let body = &data[..end];
    if body.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        return String::from_utf8_lossy(body).to_string();
    }
    body.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Undo the PPP byte stuffing that the adapter and the host apply to payloads and
/// CRCs (0x7E -> 0x7D 0x5E, 0x7D -> 0x7D 0x5D). The 0x7E flag itself is never escaped.
pub fn destuff(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x7D {
            let next = *bytes
                .get(i + 1)
                .ok_or_else(|| anyhow::anyhow!("truncated escape at the end of a frame"))?;
            out.push(match next {
                0x5E => 0x7E,
                0x5D => 0x7D,
                other => anyhow::bail!("invalid PPP escape 0x7D 0x{:02X}", other),
            });
            i += 2;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// One frame off the wire, as the decoder sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub address: u8,
    pub opcode: u8,
    pub data: Vec<u8>,
}

impl Frame {
    /// The opcode plus its data — what the bus calls the payload.
    pub fn payload(&self) -> Vec<u8> {
        let mut payload = vec![self.opcode];
        payload.extend(&self.data);
        payload
    }
}

/// Parse and verify one frame: `[address][opcode][data...][crc:2][0x7E]`, with the
/// CRC still stuffed. Rejects a frame whose flag is missing or whose CRC does not
/// match, so a decoder can trust what it prints.
pub fn decode_frame(stuffed: &[u8]) -> Result<Frame> {
    let frame = destuff(stuffed)?;
    if frame.len() < 5 {
        anyhow::bail!("frame too short: {} bytes", frame.len());
    }
    if frame.last() != Some(&GNET_TERM) {
        anyhow::bail!("frame does not end with the 0x7E flag");
    }
    let body = &frame[..frame.len() - 3];
    let crc = u16::from_be_bytes([frame[frame.len() - 3], frame[frame.len() - 2]]);
    let expected = gsm16(body);
    if crc != expected {
        anyhow::bail!("CRC mismatch: frame says 0x{crc:04X}, computed 0x{expected:04X}");
    }
    Ok(Frame {
        address: body[0],
        opcode: body[1],
        data: body[2..].to_vec(),
    })
}

/// Human-readable name for an opcode, from the confirmed part of the CID map
/// (/tmp/glm5-port/spec/cid-map.json, built from qlm's protocol document). Unknown
/// opcodes come back as "unknown" — the decoder prints the bytes either way.
pub fn opcode_name(address: u8, opcode: u8, data: &[u8]) -> &'static str {
    match (opcode, data.first().copied()) {
        (0xFE, _) => "probe",
        (0x7E, _) if address == 0x01 => "no-answer",
        (0x02, _) => "lease",
        (0x03, _) if address == GNET_BROADCAST => "drop-all-leases",
        (0x04, _) => "keep-alive",
        (0x05, Some(0x04)) => "generator-stop FORBIDDEN",
        (0x08, _) if address == 0x01 => "adapter-status-poll",
        (0x08, _) => "poll",
        (0x10, Some(0x01)) => "level",
        (0x10, Some(0x02)) => "delay",
        (0x10, Some(0x0E)) => "peq-band",
        (0x15, _) => "flash-commit FORBIDDEN",
        (0x19, _) => "serial",
        (0x1F, _) => "volume",
        (0x22, _) => "adapter-identity",
        (0x2B, _) if address == 0x01 => "mute-all",
        (0x2B, _) => "mute-led",
        (0x39, _) => "system-info",
        (0x3A, Some(0x03)) => "power",
        (0x3B, _) => "crossover",
        (0x40, _) => "routing",
        _ => "unknown",
    }
}

fn gsm16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc ^ 0xFFFF
}

/// dB -> the 24-bit linear gain GLM puts on the bus.
///
/// Truncation is right, and this was checked against GLM itself: a capture of GLM 5.2
/// (2026-11-02, usbmon bus 5 device 2) holds -57 dB as `00 2E 49`, -56 dB as
/// `00 33 EF` and -53 dB as `00 49 5B`. Scaling to 2^23-1 and truncating reproduces
/// all three (11849.222, 13295.046 and 18779.752 floored); rounding reproduces only
/// the first two. qlm's doc still warns that `floor(10^(dB/20) x 7FFFFF)` misses four
/// of GLM's 200 steps by one count, so equality is not global — a full sweep capture
/// would be needed to pin the exceptions, and until then this stays within a count.
fn db_to_sint24(db: f64) -> i32 {
    let ratio = 10_f64.powf(db / 20.0);
    (ratio * 8_388_607.0) as i32
}

pub struct SamGroup<D: ReportDevice = HidDevice> {
    transport: HidTransport<D>,
}

impl<D: ReportDevice> SamGroup<D> {
    pub fn new(transport: HidTransport<D>) -> Self {
        Self { transport }
    }

    /// Successful report reads since the handle was opened.
    pub fn reads(&self) -> u64 {
        self.transport.reads()
    }

    /// Read one reply if one is already waiting, without failing when it is not.
    /// Used while pacing a settings block: a monitor answers within ~7 ms, so a short
    /// timeout between frames is enough to collect the acknowledgements.
    pub fn try_receive(&self) -> Option<Vec<u8>> {
        self.transport.receive().ok().flatten()
    }

    /// `try_receive` with an explicit wait, for draining acknowledgements.
    pub fn try_receive_within(&self, timeout: Duration) -> Option<Vec<u8>> {
        self.transport.receive_within(timeout).ok().flatten()
    }

    /// Discard up to `max` pending replies, stopping at the first quiet read.
    ///
    /// A broadcast mute makes every leased session answer, and those answers belong to
    /// no request that will follow them. Left queued they shift every later answer onto
    /// the wrong request: on 2026-11-29 an unmute round was followed by a lease probe
    /// that read nothing, the daemon called that a dead handle, and a monitor kept the
    /// mute it had just been sent — the silent right speaker this drain prevents.
    pub fn drain(&self, max: usize, timeout: Duration) -> usize {
        let mut drained = 0;
        while drained < max && self.try_receive_within(timeout).is_some() {
            drained += 1;
        }
        drained
    }

    /// Send one frame and read exactly one reply.
    ///
    /// The adapter answers every probe and every unicast with exactly one frame, so a
    /// strict one-in-one-out discipline keeps the stream aligned. `try_receive` used to
    /// be used for both sides of the cycle, and when a reply arrived late the next
    /// request consumed it: the 2026-11-02 capture shows a probe answered by the
    /// adapter's status frame and a status poll answered by a monitor's hardware id —
    /// every reply one request behind.
    pub fn send_and_receive(&self, msg: &GNetMessage) -> Result<Frame> {
        self.transport.send(msg)?;
        let Some(raw) = self.transport.receive()? else {
            anyhow::bail!("no reply within {:?}", REPORT_TIMEOUT);
        };
        decode_frame(&raw)
    }

    /// Send one frame and read until a reply of the expected shape arrives.
    ///
    /// Positional pairing is not enough on this bus: while a host is connected the
    /// adapter also broadcasts `F0 1F 00 00 00` about every 610 ms on its own, and a late
    /// answer is otherwise consumed by the next request (measured 2026-11-02: a probe
    /// read the adapter's 13-byte status frame, then the stream desynced into a bogus
    /// PPP escape). So match by content, bounded by a deadline, and drop what does not fit.
    pub fn send_and_match(
        &self,
        msg: &GNetMessage,
        deadline: std::time::Duration,
        mut accept: impl FnMut(&Frame) -> bool,
    ) -> Result<Frame> {
        self.transport.send(msg)?;
        let start = std::time::Instant::now();
        let mut repeats = 0usize;
        loop {
            if let Some(raw) = self.transport.receive_within(REPLY_WINDOW)?
                && let Ok(frame) = decode_frame(&raw)
                && accept(&frame)
            {
                return Ok(frame);
            }
            // The adapter releases a queued answer only on the next write: measured
            // 2026-12-06, a probe was answered by the following lease offer and a lease
            // by the next mute. A quiet read therefore means "ask again", not "wait
            // longer" — waiting was why every lease cycle died on its 400 ms deadline
            // while the monitors were answering. The repeat is the same frame, which the
            // bus treats as idempotent, and the cap plus the deadline bound it.
            repeats += 1;
            if repeats > MAX_REPEATS || start.elapsed() > deadline {
                anyhow::bail!("no matching reply within {deadline:?}");
            }
            self.transport.send(msg)?;
        }
    }

    /// Send one already-built frame. The single way `genlc apply` puts a plan on the
    /// bus; it goes through `HidTransport::send`, so the forbidden-frame guard still
    /// applies.
    pub fn send(&self, msg: &GNetMessage) -> Result<()> {
        self.transport.send(msg)
    }

    pub fn set_volume(&self, db: f64) -> Result<()> {
        let sint24 = db_to_sint24(db);
        let mut msg = GNetMessage::new(GNET_BROADCAST, CID_VOLUME_GLM);
        msg.set_sint24(sint24);
        self.transport.send(&msg)?;
        Ok(())
    }

    /// Mute the whole system the way GLM does it: `2B` to the adapter, `01` muted
    /// and `00` unmuted, answered by `09`.
    ///
    /// This used to send `FF 08 01/00` — the poll opcode on the broadcast address.
    /// A capture of GLM 5.2 idling (2026-11-02, usbmon bus 5 device 2) holds no
    /// broadcast `08` at all: GLM's broadcasts are only `FE` probes and `1F` volumes,
    /// and its `08` polls go to the adapter (`01`) or to a leased session. So the old
    /// frame was almost certainly a no-op, and every mute that appeared to work came
    /// from GLM in the Windows VM. **Not yet confirmed on hardware**: the next capture
    /// taken while toggling mute settles it (a `01 2B 01` and a `09` reply should
    /// appear).
    fn set_muted(&self, muted: bool) -> Result<()> {
        let msg = GNetMessage::new(0x01, 0x2B).with_data(vec![u8::from(muted)]);
        self.transport.send(&msg)?;
        Ok(())
    }

    pub fn mute(&self) -> Result<()> {
        self.set_muted(true)
    }

    pub fn unmute(&self) -> Result<()> {
        self.set_muted(false)
    }

    pub fn toggle_mute(&self) -> Result<()> {
        self.mute()
    }

    pub fn wakeup(&self) -> Result<()> {
        for data in [vec![3, 0x7F], vec![3, 1]] {
            let msg = GNetMessage::new(GNET_BROADCAST, CID_WAKEUP).with_data(data.clone());
            self.transport.send(&msg)?;
            self.transport.send(&msg)?;
        }
        Ok(())
    }

    pub fn shutdown(&self) -> Result<()> {
        for data in [vec![3, 2], vec![3, 0]] {
            let msg = GNetMessage::new(GNET_BROADCAST, CID_WAKEUP).with_data(data.clone());
            self.transport.send(&msg)?;
            self.transport.send(&msg)?;
        }
        Ok(())
    }

    /// Lease every monitor that holds no lease, one at a time, and report the result.
    ///
    /// This is safe by construction: a monitor that still holds a lease from another
    /// host does not answer the probe, so a running GLM never loses its monitors to
    /// this call — it only picks up speakers nobody is controlling. It does change
    /// bus state (the monitors answer on the new sessions from now on), which is why
    /// the CLI requires an explicit `--take`.
    ///
    /// `last_session` is the last session this host already handed out (`02` when it
    /// holds none); the first monitor leased here starts after it. Starting at `02` on
    /// every call gave all three monitors session `03` (2026-12-06): the leases were
    /// real, but their telemetry collapsed into a single key and every session poll woke
    /// whichever monitor answered first.
    pub fn take_leases(&self, last_session: u8) -> Result<Vec<Lease>> {
        let mut leased: Vec<Lease> = Vec::new();
        let mut session = last_session;
        // Only the socket-owning daemon runs this, and it keeps the stream aligned with
        // one reply per request, so the buffer should be empty. Anything left over means
        // an earlier request went unanswered; clear it once here rather than letting it
        // be read as a probe answer (a 10-byte telemetry frame used to be).
        self.drain(8, Duration::from_millis(40));
        // A bus holds at most a few dozen monitors; more probes than that means the
        // adapter keeps answering with hardware ids we cannot lease (a stuck monitor),
        // and looping forever would be worse than reporting it.
        for _ in 0..64 {
            // A probe answer is the adapter echoing a monitor's hardware id (`09` + 3
            // bytes) or its own "nobody unleased" frame; anything else on the bus is
            // skipped rather than mistaken for the answer.
            let frame = self.send_and_match(
                &probe_message(),
                std::time::Duration::from_millis(400),
                |f| {
                    f.address == 0x01
                        && (f.opcode == 0x7E || (f.opcode == 0x09 && f.data.len() == 3))
                },
            )?;
            let Some(hardware_id) = parse_probe_answer(&frame)? else {
                return Ok(leased); // nobody unleased is left
            };
            // Skip a session this host already handed out (a monitor may answer twice
            // if its ack was lost).
            if leased.iter().any(|l| l.hardware_id == hardware_id) {
                anyhow::bail!(
                    "monitor {:02X?} answered the probe after being leased — the ack was lost",
                    hardware_id
                );
            }
            session = next_session(session)?;
            let ack = self.send_and_match(
                &lease_message(hardware_id, session),
                std::time::Duration::from_millis(400),
                // The ack carries the session, not the hardware id — accepting any `09`
                // here matched a second probe answer and looked like a failed lease.
                |f| f.address == 0x01 && f.opcode == 0x09 && f.data == [session],
            )?;
            let ok = ack.opcode == 0x09 && ack.data.first() == Some(&session);
            if !ok {
                anyhow::bail!(
                    "lease of {:02X?} on session {session:02X} not acknowledged ({:02X} {:02X?})",
                    hardware_id,
                    ack.opcode,
                    ack.data
                );
            }
            leased.push(Lease {
                hardware_id,
                session,
            });
        }
        anyhow::bail!("lease loop did not settle after 64 probes")
    }

    /// Probe the bus once and report which monitor answered. Only the monitors that
    /// hold no lease answer, so `None` means "every monitor is leased by some host"
    /// (GLM in the Windows VM, usually) — not that the bus is empty.
    pub fn probe(&self) -> Result<Option<[u8; 3]>> {
        self.transport.send(&probe_message())?;
        let Some(raw) = self.transport.receive()? else {
            anyhow::bail!("no probe answer within {:?}", REPORT_TIMEOUT);
        };
        let frame = decode_frame(&raw)?;
        parse_probe_answer(&frame)
    }

    /// One identity field, asked twice.
    ///
    /// The adapter answers one exchange behind: a write releases whatever the previous
    /// request queued (the daemon's last poll, the previous field, or half of a long
    /// answer), so a single read here labelled the wrong bytes as this field — that is
    /// how half a bar code ended up on the `hardware:` line (2026-12-06). The first
    /// write flushes the queue and its answer is dropped; the second one is answered by
    /// this query. A frame that fails its CRC is never printed either way.
    fn identity_field(&self, cid: u8) -> Result<String> {
        let msg = GNetMessage::new(1, cid).with_data(if cid == CID_HARDWARE {
            vec![0x01]
        } else {
            vec![]
        });
        self.transport.send(&msg)?;
        let _ = self.transport.receive_within(Duration::from_millis(120));
        let frame = self.send_and_match(&msg, REPORT_TIMEOUT, |f| {
            f.address == 0x01 && f.opcode == 0x09
        })?;
        Ok(describe_payload(&frame.data))
    }

    pub fn discover(&self) -> Result<()> {
        // Query adapter
        println!("[1] GLM Adapter");
        for (cid, label) in [
            (CID_HARDWARE, "hardware"),
            (CID_SOFTWARE, "software"),
            (CID_BAR_CODE, "bar code"),
        ] {
            match self.identity_field(cid) {
                Ok(value) => println!("\t{label}: {value}"),
                Err(error) => eprintln!("\t{label}: error ({error})"),
            }
        }
        Ok(())
    }

    pub fn poll(&self, addr: u8) -> Result<()> {
        let msg = GNetMessage::new(addr, 0x08);
        self.transport.send(&msg)?;
        match self.transport.receive() {
            Ok(Some(raw)) => {
                if raw.len() < 2 {
                    anyhow::bail!("Short response");
                }
                println!("[{}] {} bytes: {:02x?}", raw[0], raw.len(), &raw);
            }
            Ok(None) => eprintln!("no response within {REPORT_TIMEOUT:?}"),
            Err(e) => eprintln!("no response: {e}"),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;

    /// What the fake device returns on one read.
    enum Step {
        Report(Vec<u8>),
        Silent,
        Fail,
    }

    struct ScriptedDevice {
        steps: RefCell<VecDeque<Step>>,
        writes: Rc<Cell<usize>>,
    }

    impl ScriptedDevice {
        fn new(steps: Vec<Step>) -> Self {
            let (device, _) = Self::with_counter(steps);
            device
        }

        /// The device plus a handle on its write count, for the tests that care whether
        /// an exchange repeated its request.
        fn with_counter(steps: Vec<Step>) -> (Self, Rc<Cell<usize>>) {
            let writes = Rc::new(Cell::new(0));
            (
                Self {
                    steps: RefCell::new(steps.into()),
                    writes: Rc::clone(&writes),
                },
                writes,
            )
        }
    }

    impl ReportDevice for ScriptedDevice {
        fn write(&self, _data: &[u8]) -> Result<usize> {
            self.writes.set(self.writes.get() + 1);
            Ok(64)
        }

        fn read_timeout(&self, buf: &mut [u8], _timeout_ms: i32) -> Result<usize> {
            match self.steps.borrow_mut().pop_front() {
                Some(Step::Report(bytes)) => {
                    buf[..bytes.len()].copy_from_slice(&bytes);
                    Ok(bytes.len())
                }
                Some(Step::Fail) => Err(hidapi::HidError::HidApiError {
                    message: "device gone".into(),
                }
                .into()),
                Some(Step::Silent) | None => Ok(0),
            }
        }
    }

    /// One 64-byte report carrying `msg`, as the adapter would send it.
    fn report(msg: &GNetMessage) -> Vec<u8> {
        let mut report = vec![63u8];
        report.extend_from_slice(&HidTransport::<ScriptedDevice>::ppp_escape(&msg.encode()));
        report.resize(64, 0);
        report
    }

    fn probe_answer() -> Vec<u8> {
        report(&GNetMessage::new(0x01, 0x09).with_data(vec![0x12, 0x20, 0x08]))
    }

    fn is_probe_answer(frame: &Frame) -> bool {
        frame.address == 0x01
            && (frame.opcode == 0x7E || (frame.opcode == 0x09 && frame.data.len() == 3))
    }

    fn group(steps: Vec<Step>) -> SamGroup<ScriptedDevice> {
        SamGroup::new(HidTransport::from_device(ScriptedDevice::new(steps)))
    }

    #[test]
    fn a_silent_read_before_the_answer_is_not_a_failure() {
        // Regression for 2026-11-29: one quiet read was `Short HID read`, which the
        // daemon classified as a dead handle and answered by clearing every lease.
        let g = group(vec![Step::Silent, Step::Report(probe_answer())]);
        let frame = g
            .send_and_match(&probe_message(), Duration::from_secs(5), is_probe_answer)
            .expect("a probe answered after one quiet read is a normal bus");
        assert_eq!(frame.opcode, 0x09);
    }

    #[test]
    fn a_queued_frame_that_does_not_match_is_skipped() {
        let stale = report(&GNetMessage::new(0x02, 0x08).with_data(vec![0x01]));
        let g = group(vec![Step::Report(stale), Step::Report(probe_answer())]);
        let frame = g
            .send_and_match(&probe_message(), Duration::from_secs(5), is_probe_answer)
            .unwrap();
        assert_eq!(frame.opcode, 0x09);
    }

    #[test]
    fn a_reply_that_never_comes_is_a_transient_error() {
        let g = group(vec![Step::Silent, Step::Silent]);
        let error = g
            .send_and_match(&probe_message(), Duration::ZERO, is_probe_answer)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("no matching reply"),
            "unexpected error: {error:#}"
        );
        assert!(
            error.downcast_ref::<hidapi::HidError>().is_none(),
            "a lost reply must not look like a device failure"
        );
    }

    #[test]
    fn a_device_error_stays_a_device_error() {
        let g = group(vec![Step::Fail]);
        let error = g
            .send_and_match(&probe_message(), Duration::from_secs(1), is_probe_answer)
            .unwrap_err();
        assert!(
            error.downcast_ref::<hidapi::HidError>().is_some(),
            "a USB failure must survive as a HidError: {error:#}"
        );
    }

    #[test]
    fn drain_consumes_pending_replies_and_stops_at_silence() {
        let transport = HidTransport::from_device(ScriptedDevice::new(vec![
            Step::Report(probe_answer()),
            Step::Report(probe_answer()),
            Step::Silent,
        ]));
        let g = SamGroup::new(transport);
        assert_eq!(g.drain(8, Duration::from_millis(1)), 2);
        assert_eq!(g.reads(), 2);
        assert!(g.try_receive().is_none());
    }

    #[test]
    fn drain_is_bounded() {
        let g = group(vec![
            Step::Report(probe_answer()),
            Step::Report(probe_answer()),
            Step::Report(probe_answer()),
        ]);
        assert_eq!(g.drain(2, Duration::from_millis(1)), 2);
    }

    #[test]
    fn a_silent_bus_makes_the_request_repeat() {
        // The adapter delivers a queued answer only after the next write, so a quiet read
        // has to be followed by the same request; waiting alone was the lease cycle's
        // dead end (2026-12-06: the monitors answered, the daemon still saw no reply).
        let (device, writes) = ScriptedDevice::with_counter(vec![
            Step::Silent,
            Step::Silent,
            Step::Report(probe_answer()),
        ]);
        let g = SamGroup::new(HidTransport::from_device(device));
        g.send_and_match(&probe_message(), Duration::from_secs(5), is_probe_answer)
            .unwrap();
        assert_eq!(writes.get(), 3, "one send plus one repeat per silent read");
    }

    #[test]
    fn a_lease_starts_after_the_last_session_in_use() {
        // Every cycle used to start at `02`, so all three monitors came back on session
        // `03`; the caller's last session decides where the next lease runs.
        let probe = report(&GNetMessage::new(0x01, 0x09).with_data(vec![0x12, 0x75, 0x29]));
        let ack = report(&GNetMessage::new(0x01, 0x09).with_data(vec![0x04]));
        let nobody = report(&GNetMessage::new(0x01, 0x7E));
        let g = group(vec![
            Step::Silent,
            Step::Report(probe),
            Step::Report(ack),
            Step::Report(nobody),
        ]);
        let leases = g.take_leases(0x03).unwrap();
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].session, 0x04, "the lease starts after 03");
    }

    #[test]
    fn a_short_report_is_a_protocol_error_not_silence() {
        let g = group(vec![Step::Report(vec![63u8; 63])]);
        let error = g
            .send_and_match(&probe_message(), Duration::from_millis(50), is_probe_answer)
            .unwrap_err();
        assert!(format!("{error:#}").contains("63 bytes"), "{error:#}");
        assert!(error.downcast_ref::<hidapi::HidError>().is_none());
    }

    #[test]
    fn identity_payloads_print_as_text_or_hex() {
        assert_eq!(
            describe_payload(b"GLM Adapter 0 0000 0103 05053 \0"),
            "GLM Adapter 0 0000 0103 05053"
        );
        let barcode = b"c-0;model-GLM Adapter;build-2022.11.10.modif  \0";
        assert_eq!(
            describe_payload(barcode),
            "c-0;model-GLM Adapter;build-2022.11.10.modif"
        );
        // Printing these three raw revision bytes through `from_utf8_lossy` is what
        // put control characters and stray glyphs into the old `hardware:` line.
        assert_eq!(describe_payload(&[0x12, 0x75, 0x29]), "12 75 29");
    }

    #[test]
    fn the_identity_answer_is_the_frame_that_validates() {
        // The adapter broadcasts on its own and answers one request late, so the value
        // must come from a frame addressed to `01` with a CRC that checks out.
        let stale = report(&GNetMessage::new(0xF0, 0x1F));
        let answer = report(
            &GNetMessage::new(0x01, 0x09).with_data(b"GLM Adapter 0 0000 0103 05053 \0".to_vec()),
        );
        let g = group(vec![
            Step::Report(stale),
            Step::Silent,
            Step::Report(answer),
        ]);
        assert_eq!(
            g.identity_field(CID_SOFTWARE).unwrap(),
            "GLM Adapter 0 0000 0103 05053"
        );
    }
}
