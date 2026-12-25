//! Playback of saved captures (pcap and pcapng).

use std::{
    fs::File,
    io::{self, BufReader, Chain, Cursor, ErrorKind, Read},
    path::Path,
};

use pcap_file::{
    DataLink, PcapError, TsResolution,
    pcap::PcapReader,
    pcapng::{
        Block, PcapNgReader,
        blocks::{
            enhanced_packet::EnhancedPacketOption,
            interface_description::InterfaceDescriptionOption,
        },
    },
};

use crate::source::{LinkType, PacketSource, RawPacket, SourceError};

type Rewound<R> = Chain<Cursor<Vec<u8>>, R>;

enum Reader<R: Read> {
    Pcap(PcapReader<Rewound<R>>),
    PcapNg(PcapNgReader<Rewound<R>>),
}

pub struct PcapFileSource<R: Read> {
    reader: Reader<R>,
    /// Of the first interface.
    link_type: LinkType,
}

/// A packet, and what the file says about it.
pub struct Saved {
    pub raw: RawPacket,
    /// Of its own interface.
    pub link: u32,
    pub inbound: Option<bool>,
    pub comment: Option<String>,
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
            // The interface always comes before the first packet.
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

    pub fn next_saved(&mut self) -> Result<Option<Saved>, SourceError> {
        match &mut self.reader {
            Reader::Pcap(reader) => next_pcap(reader),
            Reader::PcapNg(reader) => next_pcapng(reader),
        }
    }
}

impl<R: Read> PacketSource for PcapFileSource<R> {
    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, SourceError> {
        Ok(self.next_saved()?.map(|saved| saved.raw))
    }
}

fn next_pcap<R: Read>(reader: &mut PcapReader<R>) -> Result<Option<Saved>, SourceError> {
    let link = reader.header().datalink.into();
    let ticks_per_us = match reader.header().ts_resolution {
        TsResolution::MicroSecond => 1,
        TsResolution::NanoSecond => 1000,
    };
    // "Raw" read: the validated one rejects packets longer than the snaplen.
    let Some(packet) = reader.next_raw_packet().transpose()? else {
        return Ok(None);
    };
    Ok(Some(Saved {
        raw: RawPacket {
            ts_us: u64::from(packet.ts_sec) * 1_000_000 + u64::from(packet.ts_frac / ticks_per_us),
            orig_len: packet.orig_len,
            data: packet.data.into_owned(),
        },
        link,
        inbound: None,
        comment: None,
    }))
}

fn next_pcapng<R: Read>(reader: &mut PcapNgReader<R>) -> Result<Option<Saved>, SourceError> {
    while let Some(block) = reader.next_block().transpose()? {
        let packet = match block {
            Block::EnhancedPacket(packet) => packet,
            // shortcut: obsolete packet formats, reported instead of skipped;
            // implement them if a real capture that uses them turns up.
            Block::SimplePacket(_) | Block::Packet(_) => return Err(SourceError::BadFormat),
            _ => continue,
        };
        // pcap-file 2 keeps the unconverted ticks here, whatever the resolution.
        let ticks = packet.timestamp.as_nanos();
        let (interface_id, orig_len) = (packet.interface_id, packet.original_len);
        let data = packet.data.into_owned();
        let (mut inbound, mut comment) = (None, None);
        for option in packet.options {
            match option {
                EnhancedPacketOption::Flags(flags) => {
                    inbound = match flags & 3 {
                        1 => Some(true),
                        2 => Some(false),
                        _ => None,
                    }
                }
                EnhancedPacketOption::Comment(text) => comment = Some(text.into_owned()),
                _ => {}
            }
        }

        let interface = reader
            .interfaces()
            .get(interface_id as usize)
            .ok_or(SourceError::BadFormat)?;
        let tsresol = interface.options.iter().find_map(|option| match option {
            InterfaceDescriptionOption::IfTsResol(value) => Some(*value),
            _ => None,
        });
        let ts_us = ticks_to_us(ticks, tsresol.unwrap_or(6)).ok_or(SourceError::BadFormat)?;
        return Ok(Some(Saved {
            raw: RawPacket {
                ts_us,
                orig_len,
                data,
            },
            link: interface.linktype.into(),
            inbound,
            comment,
        }));
    }
    Ok(None)
}

/// `if_tsresol`: 10^-n, or 2^-n if the high bit is set.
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
