//! Contratos de las fuentes de datos. `vigia-win` implementa las de Windows.

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum LinkType {
    Ethernet,
    RawIp,
    Other(u32),
}

pub struct RawPacket {
    pub ts_us: u64,
    /// Longitud en la red; `data` puede ser más corta si la captura tenía límite.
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
    /// `Ok(None)` es el final. Tras un error no se debe seguir leyendo.
    fn next_packet(&mut self) -> Result<Option<RawPacket>, SourceError>;
}
