#![allow(dead_code)]

use bytes::Bytes;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, NetworkEndian, U16};

const PACKET_SIZE_LIMIT: u16 = 512;
const HEADER_SIZE: u8 = 12;
const LABEL_SIZE_LIMI: u8 = 63;
const NAME_SIZE_LIMIT: u8 = 255;
const NAME_PTR_MASK: u16 = 0xC000;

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
        let data = &self.0;

        let mut idx = HEADER_SIZE as usize;
        let mut questions = vec![];

        for _ in 0..self.get_header().qdcount.get() {
            let mut name_idx = idx;
            let mut len = u16::from_be_bytes(data[name_idx..name_idx + 1].try_into().unwrap());
            let mut jumped = false;

            // search name fields
            loop {
                if len & NAME_PTR_MASK == NAME_PTR_MASK {
                    jumped = true;
                    name_idx = (len ^ NAME_PTR_MASK) as usize;
                    len = u16::from_be_bytes(data[name_idx..name_idx + 1].try_into().unwrap());
                } else {
                    break;
                }
            }

            idx += 2;

            if !jumped {
                // if we didnt have to jump, we iterate over the name field
                while len != 0 {
                    idx += len as usize;
                    len = u16::from_be_bytes(data[idx..idx + 1].try_into().unwrap());
                    idx += 2;
                }
            }

            let rtype = match u16::from_be_bytes(data[idx..idx + 1].try_into().unwrap()) {
                1 => QueryType::A,
                2 => QueryType::NS,
                3 => QueryType::MD,
                _ => unimplemented!(),
            };

            idx += 2;

            let class = match u16::from_be_bytes(data[idx..idx + 1].try_into().unwrap()) {
                1 => Class::IN,
                _ => unimplemented!(),
            };

            idx += 2;

            questions.push(Question {
                data,
                name_idx,
                qtype: rtype,
                class,
            });
        }
        questions.into_iter()
    }

    pub fn get_records(&self) -> &[Record<'_>] {
        todo!()
    }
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
        flags |= rc as u16;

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
    NoError = 0,
    FormatError = 1,
    ServerFailure = 2,
    NameError = 3,
    NotImplemented = 4,
    Refused = 5,
}

pub enum QR {
    Query = 0,
    Response = 1,
}

pub struct Label<'a>(&'a str);

impl<'a> Label<'a> {
    fn from_slice(data: &'a [u8]) -> Self {
        debug_assert!(
            !data.is_empty(),
            "we should never construct the iterator on empty data"
        );

        // SAFETY: names are guaranteed valid ASCII chars
        Label(unsafe { str::from_utf8_unchecked(data) })
    }

    pub fn as_str(&self) -> &str {
        self.0
    }
}

impl<'a> AsRef<str> for Label<'a> {
    fn as_ref(&self) -> &str {
        self.0
    }
}

pub struct Question<'a> {
    data: &'a [u8],
    name_idx: usize,

    // 2 bytes - field is named "type", record type
    pub qtype: QueryType,
    // 2 bytes - class
    pub class: Class,
}

impl<'a> Question<'a> {
    pub fn names(&self) -> impl Iterator<Item = Label<'_>> {
        LabelIter {
            data: self.data,
            idx: self.name_idx,
        }
    }

    /// returns an owned string with dotted notation
    pub fn domain_name(&self) -> String {
        let mut s = String::new();
        let mut iter = self.names();
        s.push_str(
            iter.next()
                .expect("there has to be at least one name")
                .as_str(),
        );
        for label in iter {
            s.push('.');
            s.push_str(label.as_str());
        }
        s
    }
}

pub struct LabelIter<'a> {
    data: &'a [u8],
    idx: usize,
}

impl<'a> Iterator for LabelIter<'a> {
    type Item = Label<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        debug_assert!(
            !self.data.is_empty(),
            "we should never construct the iterator on empty data"
        );

        let idx = &mut self.idx;

        let len = u16::from_be_bytes(self.data[*idx..*idx + 2].try_into().unwrap());
        if len == 0 || *idx >= self.data.len() {
            return None;
        }
        *idx += 2;
        let label = Label::from_slice(&self.data[*idx..*idx + len as usize]);
        *idx += len as usize;

        Some(label)
    }
}

pub struct Record<'a> {
    names: Vec<Label<'a>>,
    // 2 bytes - field is named "type", record type
    pub qtype: QueryType,
    // 2 bytes - class
    pub class: Class,
    // 4 bytes - Time-To-Live, i.e. how long a record can be cached before it should be requeried.
    pub ttl: u32,
    // 2 bytes - Length of the record type specific data.
    pub len: u16,
}

pub enum QueryType {
    A = 1,
    NS = 2,
    MD = 3,
}

pub enum Class {
    IN = 1,
    // there are more classes but we kinda dont care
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

    struct Foo<'a>(&'a str);

    #[test]
    fn lifetime_test() {
        let mut s = String::from("hello");
        let f = Foo(&s);
        println!("{}", f.0);
        s.push_str("hello");
    }
}
