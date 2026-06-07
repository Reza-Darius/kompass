#![allow(dead_code)]

use bytes::Bytes;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, NetworkEndian, U16};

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
        Header::ref_from_bytes(&self.0[..HEADER_SIZE as usize]).unwrap()
    }

    pub fn get_questions(&self) -> impl Iterator<Item = Question<'_>> {
        let header = self.get_header();
        let data = &self.0[HEADER_SIZE as usize..];

        let mut idx: usize = 0;
        let mut questions = vec![];

        for _ in 0..header.qdcount.get() {
            // is the name field a a compressed pointer?
            if data[idx] & 4 << 0b1100 != 0 {
                todo!()
            } else {
                let names = parse_names(data);
                idx += 1;

                let rtype = match u16::from_be_bytes(data[idx..idx + 1].try_into().unwrap()) {
                    1 => RType::A,
                    2 => RType::NS,
                    3 => RType::MD,
                    _ => unimplemented!(),
                };

                idx += 2;

                let class = match u16::from_be_bytes(data[idx..idx + 1].try_into().unwrap()) {
                    1 => Class::IN,
                    _ => unimplemented!(),
                };

                idx += 2;

                questions.push(Question {
                    names,
                    rtype,
                    class,
                });
            }
        }
        questions.into_iter()
    }

    pub fn get_records(&self) -> &[Record<'_>] {
        todo!()
    }
}

fn parse_names(data: &[u8]) -> Vec<Label<'_>> {
    let mut names = vec![];
    let mut idx = 0;
    let mut len = data[0];

    while len != 0 {
        idx += 1;
        names.push(Label::from_slice(&data[idx..idx + len as usize]));
        idx += len as usize;
        len = data[idx];
    }
    names
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable)]
pub struct Header {
    id: U16<NetworkEndian>,
    flags: U16<NetworkEndian>,
    qdcount: U16<NetworkEndian>,
    ancount: U16<NetworkEndian>,
    nscount: U16<NetworkEndian>,
    arcount: U16<NetworkEndian>,
}

pub struct HeaderFlags(U16<NetworkEndian>);

impl HeaderFlags {
    pub fn new(aa: bool, tr: bool, rd: bool, ra: bool, rc: RCode) -> Self {
        let mut flags: u16 = 0;

        flags |= (aa as u16) << 10;
        flags |= (tr as u16) << 9;
        flags |= (rd as u16) << 8;
        flags |= (ra as u16) << 7;

        let rc = match rc {
            RCode::NoError => 0,
            RCode::FormatError => 1,
            RCode::ServerFailure => 2,
            RCode::NameError => 3,
            RCode::NotImplemented => 4,
            RCode::Refused => 5,
        };

        flags |= rc;

        HeaderFlags(U16::from(flags))
    }
}

impl Header {
    pub fn new(
        id: u16,
        flags: HeaderFlags,
        q_count: u16,
        an_count: u16,
        ns_count: u16,
        ar_count: u16,
    ) -> Self {
        Header {
            id: id.into(),
            flags: flags.0,
            qdcount: q_count.into(),
            ancount: an_count.into(),
            nscount: ns_count.into(),
            arcount: ar_count.into(),
        }
    }
    pub fn id(&self) -> u16 {
        self.id.get()
    }

    pub fn qr(&self) -> QR {
        match self.flags.get() >> 15 {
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

pub struct Label<'a>(&'a str);

impl<'a> Label<'a> {
    fn from_slice(data: &'a [u8]) -> Self {
        Label(str::from_utf8(data).expect("this has to work"))
    }
}

pub struct Question<'a> {
    names: Vec<Label<'a>>,
    // 2 bytes - field is named "type", record type
    rtype: RType,
    // class
    class: Class,
}

enum QType {}

pub struct Record<'a> {
    names: Vec<Label<'a>>,
    // 2 bytes - field is named "type", record type
    rtype: RType,
    class: Class,
    // Time-To-Live, i.e. how long a record can be cached before it should be requeried.
    ttl: u32,
    // Length of the record type specific data.
    len: u16,
}

enum RType {
    A = 1,
    NS = 2,
    MD = 3,
}

enum Class {
    IN = 1,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn zerocopy() {
        let f = U16::<NetworkEndian>::from(0x8180);

        assert_eq!(f.get(), 0x8180);
        assert_eq!(f.as_bytes(), &[0x81, 0x80]);
    }
}
