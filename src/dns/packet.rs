#![allow(dead_code)]

use bytes::Bytes;
use zerocopy::{FromBytes, Immutable, KnownLayout, NetworkEndian, U16, Unaligned};

pub const PACKET_SIZE_LIMIT: u16 = 512;
pub const HEADER_SIZE: u8 = 12;
pub const LABEL_SIZE_LIMI: u8 = 63;
pub const NAME_SIZE_LIMIT: u8 = 255;

pub struct DnsPacket(Bytes);

impl DnsPacket {
    pub fn new(data: &[u8]) -> Self {
        DnsPacket(Bytes::copy_from_slice(data))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn get_header(&self) -> &Header {
        Header::ref_from_bytes(&self.0).unwrap()
    }
}

#[derive(FromBytes, KnownLayout, Immutable)]
#[repr(C, packed)]
pub struct Header {
    id: U16<NetworkEndian>,
    flags: U16<NetworkEndian>,
    qdcount: U16<NetworkEndian>,
    ancount: U16<NetworkEndian>,
    nscount: U16<NetworkEndian>,
    arcount: U16<NetworkEndian>,
}

impl Header {
    pub fn id(&self) -> u16 {
        self.id.get()
    }

    pub fn qr(&self) -> QR {
        let flags = self.flags.get();
        match flags >> 15 {
            0 => QR::Query,
            1 => QR::Response,
            _ => unreachable!(),
        }
    }

    pub fn opcode(&self) -> Opcode {
        let flags = self.flags.get();
        // mask off the top bits
        match (flags & (0xF << 11)) >> 11 {
            0 => Opcode::Query,
            1 => Opcode::IQuery,
            2 => Opcode::Status,
            _ => Opcode::Reserved,
        }
    }

    pub fn authoritative_answer(&self) -> bool {
        self.flags.get() & 1 << 10 != 0
    }

    pub fn truncated(&self) -> bool {
        self.flags.get() & 1 << 9 != 0
    }

    pub fn recursion_desired(&self) -> bool {
        self.flags.get() & 1 << 8 != 0
    }

    pub fn recursion_available(&self) -> bool {
        self.flags.get() & 1 << 7 != 0
    }

    pub fn response_code(&self) -> RCode {
        match self.flags.get() & 0xF {
            0 => RCode::NoError,
            1 => RCode::FormatError,
            2 => RCode::ServerFailure,
            3 => RCode::NameError,
            4 => RCode::NotImplemented,
            5 => RCode::Refused,
            _ => unreachable!(),
        }
    }

    pub fn question_count(&self) -> u16 {
        self.qdcount.get()
    }
    pub fn answer_count(&self) -> u16 {
        self.ancount.get()
    }
    pub fn authority_count(&self) -> u16 {
        self.nscount.get()
    }
    pub fn addtional_count(&self) -> u16 {
        self.arcount.get()
    }
}

pub enum Opcode {
    /// standard query
    Query,
    /// inverse query
    IQuery,
    Status,
    Reserved,
}

pub enum RCode {
    NoError,
    FormatError,
    ServerFailure,
    NameError,
    NotImplemented,
    Refused,
}

pub enum QR {
    Query,
    Response,
}

pub struct Question<'a> {
    name: &'a [u8],
    // 2 bytes - field is named "type", record type
    rtype: RecordType,
    // class
    class: u16,
}

pub struct Record<'a> {
    name: &'a [u8],
    // 2 bytes - field is named "type", record type
    rtype: RecordType,
    class: u16,
    // Time-To-Live, i.e. how long a record can be cached before it should be requeried.
    ttl: u32,
    // Length of the record type specific data.
    len: u16,
}

enum RecordType {}
