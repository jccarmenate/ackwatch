//! Reproducción de capturas guardadas (pcap y pcapng).

use std::{
    fs::File,
    io::{self, BufReader, Chain, Cursor, ErrorKind, Read},
    path::Path,
};

use pcap_file::{
    DataLink, PcapError, TsResolution,
    pcap::PcapReader,
    pcapng::{Block, PcapNgReader, blocks::interface_description::InterfaceDescriptionOption},
};

use crate::source::{LinkType, PacketSource, RawPacket, SourceError};

type Rewound<R> = Chain<Cursor<Vec<u8>>, R>;

enum Reader<R: Read> {
    Pcap(PcapReader<Rewound<R>>),
    PcapNg(PcapNgReader<Rewound<R>>),
}

pub struct PcapFileSource<R: Read> {
    reader: Reader<R>,
    link_type: LinkType,
}

impl PcapFileSource<BufReader<File>> {
    pub fn open(path: &Path) -> Result<Self, SourceError> {
        Self::from_reader(BufReader::new(File::open(path)?))
    }
}

impl<R: Read> PcapFileSource<R> {
    pub fn from_reader(mut reader: R) -> Result<Self, SourceError> {
        let mut magic = Vec::with_capacity(4);
        reader.by_ref().take(4).read_to_end(&mut magic)?;
        let is_pcapng = match magic[..] {
            [0x0a, 0x0d, 0x0d, 0x0a] => true,
            [0xa1, 0xb2, 0xc3, 0xd4]
            | [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d]
            | [0x4d, 0x3c, 0xb2, 0xa1] => false,
            _ => return Err(SourceError::BadFormat),
        };
        let reader = Cursor::new(magic).chain(reader);

        let (reader, link) = if is_pcapng {
            let mut reader = PcapNgReader::new(reader)?;
            // La interfaz va siempre antes que el primer paquete.
            while reader.interfaces().is_empty() {
                reader.next_block().ok_or(SourceError::BadFormat)??;
            }
            let link = reader.interfaces()[0].linktype;
            (Reader::PcapNg(reader), link)
        } else {
            let reader = PcapReader::new(reader)?;
            let link = reader.header().datalink;
            (Reader::Pcap(reader), link)
        };

        let link_type = match link {
            DataLink::ETHERNET => LinkType::Ethernet,
            DataLink::RAW => LinkType::RawIp,
            other => LinkType::Other(other.into()),
        };
        Ok(Self { reader, link_type })
    }
}

impl<R: Read> PacketSource for PcapFileSource<R> {
    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, SourceError> {
        match &mut self.reader {
            Reader::Pcap(reader) => next_pcap(reader),
            Reader::PcapNg(reader) => next_pcapng(reader),
        }
    }
}

fn next_pcap<R: Read>(reader: &mut PcapReader<R>) -> Result<Option<RawPacket>, SourceError> {
    let ticks_per_us = match reader.header().ts_resolution {
        TsResolution::MicroSecond => 1,
        TsResolution::NanoSecond => 1000,
    };
    // Lectura "raw": la validada rechaza los paquetes más largos que el snaplen.
    let Some(packet) = reader.next_raw_packet().transpose()? else {
        return Ok(None);
    };
    Ok(Some(RawPacket {
        ts_us: u64::from(packet.ts_sec) * 1_000_000 + u64::from(packet.ts_frac / ticks_per_us),
        orig_len: packet.orig_len,
        data: packet.data.into_owned(),
    }))
}

fn next_pcapng<R: Read>(reader: &mut PcapNgReader<R>) -> Result<Option<RawPacket>, SourceError> {
    while let Some(block) = reader.next_block().transpose()? {
        let packet = match block {
            Block::EnhancedPacket(packet) => packet,
            // shortcut: formatos de paquete obsoletos, se avisa en vez de omitirlos;
            // implementarlos si aparece una captura real que los use.
            Block::SimplePacket(_) | Block::Packet(_) => return Err(SourceError::BadFormat),
            _ => continue,
        };
        // pcap-file 2 guarda aquí los ticks sin convertir, sea cual sea la resolución.
        let ticks = packet.timestamp.as_nanos();
        let (interface_id, orig_len) = (packet.interface_id, packet.original_len);
        let data = packet.data.into_owned();

        let interface = reader
            .interfaces()
            .get(interface_id as usize)
            .ok_or(SourceError::BadFormat)?;
        let tsresol = interface.options.iter().find_map(|option| match option {
            InterfaceDescriptionOption::IfTsResol(value) => Some(*value),
            _ => None,
        });
        let ts_us = ticks_to_us(ticks, tsresol.unwrap_or(6)).ok_or(SourceError::BadFormat)?;
        return Ok(Some(RawPacket {
            ts_us,
            orig_len,
            data,
        }));
    }
    Ok(None)
}

/// `if_tsresol`: 10^-n, o 2^-n si el bit alto está activo.
fn ticks_to_us(ticks: u128, tsresol: u8) -> Option<u64> {
    let base: u128 = if tsresol & 0x80 == 0 { 10 } else { 2 };
    let ticks_per_sec = base.checked_pow((tsresol & 0x7f).into())?;
    u64::try_from(ticks * 1_000_000 / ticks_per_sec).ok()
}

impl From<io::Error> for SourceError {
    fn from(error: io::Error) -> Self {
        match error.kind() {
            ErrorKind::UnexpectedEof => Self::Truncated,
            _ => Self::Io(error),
        }
    }
}

impl From<PcapError> for SourceError {
    fn from(error: PcapError) -> Self {
        match error {
            PcapError::IoError(error) => error.into(),
            PcapError::IncompleteBuffer => Self::Truncated,
            _ => Self::BadFormat,
        }
    }
}
