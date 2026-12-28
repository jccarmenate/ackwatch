//! Contracts of the data sources. `controller-win` implements the Windows ones.

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LinkType {
    Ethernet,
    RawIp,
    Other(u32),
}

impl From<LinkType> for u32 {
    /// The numbers of the capture files.
    fn from(link: LinkType) -> Self {
        match link {
            LinkType::Ethernet => controller_dissect::ETHERNET,
            LinkType::RawIp => controller_dissect::RAW_IP,
            LinkType::Other(number) => number,
        }
    }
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
    /// Of the last packet: it may change from one to the next.
    fn link_type(&self) -> LinkType;
    /// `Ok(None)` is the end or, live, that none has come for a moment. After an error, reading must not continue.
    fn next_packet(&mut self) -> Result<Option<RawPacket>, SourceError>;
    /// How many were lost before they could be read.
    fn missed(&self) -> u64 {
        0
    }
}
