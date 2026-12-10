use smallvec::SmallVec;
use srtla_protocol::{SRTLA_KEEPALIVE_EXT_LEN, SRTLA_TYPE_REG1_LEN};

#[derive(Default)]
pub struct SrtlaIncoming {
    pub forward_to_client: SmallVec<SmallVec<u8, 64>, 1>,
    pub ack_numbers: SmallVec<u32, 4>,
    pub nak_numbers: SmallVec<u32, 8>,
    pub srtla_ack_numbers: SmallVec<u32, 16>,
    pub read_any: bool,
    /// REG1 to transmit on THIS connection's socket, produced when a REG_NGP
    /// arrived and the registration driver wants an immediate answer. The shell
    /// sends it after `process_packet` returns, keeping the receive path free of
    /// uplink I/O. Boxed so this rare field does not inflate every per-packet
    /// `SrtlaIncoming` stack frame by 258 bytes.
    pub reg1_send: Option<Box<[u8; SRTLA_TYPE_REG1_LEN]>>,
    /// The receiver answered a group check with REG_NGP. The shell takes
    /// every registered uplink out of the group that is gone.
    pub group_lost: bool,
    /// The receiver's REG2 was accepted on this connection. The shell
    /// broadcasts the group's REG2 on every uplink now.
    pub reg2_accepted: bool,
    /// TSBPD receive delay (ms) the far-end SRT listener declared in its
    /// handshake response, when one just crossed this link. Session-scoped
    /// rather than per-link: the shell stores it on the shared config, where the
    /// delay budget in `ConfigSnapshot` picks it up.
    pub negotiated_latency_ms: Option<u16>,
    /// Keepalive to transmit on THIS connection's socket at once: the link was
    /// held out after going silent and has just heard from the receiver again,
    /// so its echo is the quickest delivery proof (see
    /// `SrtlaConnection::wants_wake_keepalive`). Sent by the shell like
    /// `reg1_send`.
    pub keepalive_send: Option<[u8; SRTLA_KEEPALIVE_EXT_LEN]>,
}
