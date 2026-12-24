//! Contracts of the data sources. `controller-win` implements the Windows ones.

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LinkType {
    Ethernet,
    RawIp,
    Other(u32),
}

pub struct RawPacket {
    pub ts_us: u64,
    /// Length on the wire; `data` may be shorter if the capture had a limit.
    pub orig_len: u32,
    pub data: Vec<u8>,
}

#[derive(Debug)]
pub enum SourceError {
    BadFormat,
    Truncated,
    Io(std::io::Error),
}

pub trait PacketSource {
    fn link_type(&self) -> LinkType;
    /// `Ok(None)` is the end. After an error, reading must not continue.
    fn next_packet(&mut self) -> Result<Option<RawPacket>, SourceError>;
}
