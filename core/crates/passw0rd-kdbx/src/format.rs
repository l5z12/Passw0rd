//! The KDBX container: outer header, key check, block stream, payload cipher, compression, inner
//! header and the XML document.
//!
//! KDBX 4.x: header fields with 32-bit sizes, SHA-256 and HMAC of the header, HMAC-SHA256
//! blocks, inner header with the protected-value stream key and attachments.
//! KDBX 3.1 (read only): 16-bit sizes, stream start bytes, SHA-256 hashed blocks, attachments in
//! `Meta/Binaries`, ISO 8601 times. A 3.1 file is turned into the 4.x shape on reading, so it is
//! saved as 4.1.

use std::io::{Read, Write};

use passw0rd_crypto::raw::{hmac_sha256, sha256_parts, sha512_parts};
use passw0rd_crypto::{Zeroizing, b64, ct_eq, fill_random, random_array};

use crate::bytes::{Reader, le_u32, le_u64};
use crate::cipher::{Cipher, InnerStream, STREAM_CHACHA20};
use crate::kdf::Kdf;
use crate::key::CompositeKey;
use crate::xml::{self, Element, Node, Protect};
use crate::{Result, VaultError, corrupt, time};

pub const SIGNATURE_1: u32 = 0x9AA2_D903;
pub const SIGNATURE_2: u32 = 0xB54B_FB67;
/// KeePass 1.x (`.kdb`).
const SIGNATURE_2_KDB: u32 = 0xB54B_FB65;

/// Largest decompressed payload accepted (a gzip bomb would otherwise exhaust memory).
const MAX_PAYLOAD: u64 = 1024 * 1024 * 1024;
const BLOCK_SIZE: usize = 1024 * 1024;

/// How a database is stored (kept from the file and reused when saving).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The version the file had when read. Saving always writes 4.1.
    pub major: u16,
    pub minor: u16,
    pub cipher: Cipher,
    pub compressed: bool,
    pub kdf: Kdf,
    /// KDBX 4 public custom data (a VariantDictionary), kept as is.
    pub public_custom_data: Option<Vec<u8>>,
}

impl Settings {
    /// Passw0rd's choice for new databases: AES-256, gzip, Argon2id.
    pub fn new_default() -> Result<Self> {
        Ok(Self {
            major: 4,
            minor: 1,
            cipher: Cipher::Aes256,
            compressed: true,
            kdf: Kdf::new_default()?,
            public_custom_data: None,
        })
    }
}

/// An attachment in the database's pool (referenced by index from entries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binary {
    pub protected: bool,
    pub data: Zeroizing<Vec<u8>>,
}

/// A decrypted database.
#[derive(Debug, Clone)]
pub struct Database {
    pub settings: Settings,
    /// `<KeePassFile>`, in the KDBX 4 shape (base64 times, no `Meta/Binaries`).
    pub root: Element,
    pub binaries: Vec<Binary>,
}

struct Header<'a> {
    major: u16,
    minor: u16,
    fields: Vec<(u8, &'a [u8])>,
    /// Everything up to and including the end-of-header field.
    bytes: &'a [u8],
    rest: &'a [u8],
}

impl Header<'_> {
    fn field(&self, id: u8) -> Option<&[u8]> {
        self.fields.iter().find(|(i, _)| *i == id).map(|(_, d)| *d)
    }

    fn required(&self, id: u8, what: &'static str) -> Result<&[u8]> {
        self.field(id).ok_or_else(|| corrupt(what))
    }
}

fn parse_header(bytes: &[u8]) -> Result<Header<'_>> {
    let mut r = Reader::new(bytes);
    let sig1 = r.u32().map_err(|_| corrupt("not a KeePass database"))?;
    let sig2 = r.u32().map_err(|_| corrupt("not a KeePass database"))?;
    if sig1 != SIGNATURE_1 {
        return Err(corrupt("not a KeePass database"));
    }
    if sig2 == SIGNATURE_2_KDB {
        return Err(VaultError::Unsupported(
            "KeePass 1 databases (.kdb); convert it with KeePass 2 or KeePassXC",
        ));
    }
    if sig2 != SIGNATURE_2 {
        return Err(corrupt("not a KeePass database"));
    }
    let version = r.u32()?;
    let (major, minor) = ((version >> 16) as u16, (version & 0xFFFF) as u16);
    if !(3..=4).contains(&major) {
        return Err(VaultError::UnsupportedVersion(major));
    }
    let mut fields = Vec::new();
    loop {
        let id = r.u8()?;
        let size = if major >= 4 {
            r.u32()? as usize
        } else {
            usize::from(r.u16()?)
        };
        let data = r.take(size)?;
        if id == 0 {
            break;
        }
        fields.push((id, data));
    }
    let end = r.pos();
    Ok(Header {
        major,
        minor,
        fields,
        bytes: &bytes[..end],
        rest: &bytes[end..],
    })
}

/// What a file says about itself before it is unlocked.
#[derive(Debug, Clone)]
pub struct Probe {
    pub major: u16,
    pub minor: u16,
    pub kdf: Kdf,
}

/// Reads the outer header only.
pub fn probe(bytes: &[u8]) -> Result<Probe> {
    let h = parse_header(bytes)?;
    Ok(Probe {
        major: h.major,
        minor: h.minor,
        kdf: header_kdf(&h)?,
    })
}

fn header_kdf(h: &Header<'_>) -> Result<Kdf> {
    if h.major >= 4 {
        let d = crate::vardict::VarDict::parse(h.required(11, "KDF parameters")?)?;
        Kdf::from_vardict(&d)
    } else {
        let seed: [u8; 32] = h
            .required(5, "transform seed")?
            .try_into()
            .map_err(|_| corrupt("transform seed"))?;
        let rounds = le_u64(h.required(6, "transform rounds")?)?;
        Ok(Kdf::aes_kdbx3(seed, rounds))
    }
}

fn compression(h: &Header<'_>) -> Result<bool> {
    match le_u32(h.required(3, "compression flags")?)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(VaultError::Unsupported("this compression")),
    }
}

fn gunzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    flate2::read::GzDecoder::new(data)
        .take(MAX_PAYLOAD + 1)
        .read_to_end(&mut out)
        .map_err(|_| corrupt("compressed data"))?;
    if out.len() as u64 > MAX_PAYLOAD {
        return Err(VaultError::Unsupported("databases larger than 1 GiB"));
    }
    Ok(out)
}

fn gzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data)?;
    Ok(e.finish()?)
}

fn block_hmac_key(hmac_key: &[u8; 64], index: u64) -> Zeroizing<[u8; 64]> {
    Zeroizing::new(sha512_parts(&[&index.to_le_bytes(), hmac_key]))
}

/// Opens a database. A wrong key is [`VaultError::Authentication`].
pub fn read(bytes: &[u8], key: &mut CompositeKey) -> Result<Database> {
    let h = parse_header(bytes)?;
    key.settle_blank();
    if h.major >= 4 {
        read4(&h, key)
    } else {
        read3(&h, key)
    }
}

fn read4(h: &Header<'_>, key: &mut CompositeKey) -> Result<Database> {
    let cipher = Cipher::from_uuid(h.required(2, "cipher")?)?;
    let compressed = compression(h)?;
    let master_seed = h.required(4, "master seed")?;
    if master_seed.len() != 32 {
        return Err(corrupt("master seed"));
    }
    let iv = h.required(7, "encryption IV")?;
    let kdf = header_kdf(h)?;
    let public_custom_data = h.field(12).map(<[u8]>::to_vec);

    let mut r = Reader::new(h.rest);
    let header_hash: [u8; 32] = r.array()?;
    let header_hmac: [u8; 32] = r.array()?;
    if !ct_eq(&header_hash, &sha256_parts(&[h.bytes])) {
        return Err(corrupt("header checksum"));
    }

    let (transformed, hmac_key) = loop {
        let t = key.transformed(&kdf, true)?;
        let hk = Zeroizing::new(sha512_parts(&[master_seed, &t[..], &[1u8]]));
        let expect = hmac_sha256(&block_hmac_key(&hk, u64::MAX)[..], &[h.bytes]);
        if ct_eq(&expect, &header_hmac) {
            break (t, hk);
        }
        if !key.try_empty_password() {
            return Err(VaultError::Authentication);
        }
    };

    let mut ciphertext = Vec::new();
    for index in 0u64.. {
        let mac: [u8; 32] = r.array()?;
        let size = r.i32()?;
        let len = usize::try_from(size).map_err(|_| corrupt("block size"))?;
        let data = r.take(len)?;
        let expect = hmac_sha256(
            &block_hmac_key(&hmac_key, index)[..],
            &[&index.to_le_bytes(), &size.to_le_bytes(), data],
        );
        if !ct_eq(&expect, &mac) {
            return Err(corrupt("block checksum"));
        }
        if len == 0 {
            break;
        }
        ciphertext.extend_from_slice(data);
    }

    let final_key = Zeroizing::new(sha256_parts(&[master_seed, &transformed[..]]));
    let mut payload = cipher.decrypt(&final_key, iv, &ciphertext)?;
    if compressed {
        payload = gunzip(&payload)?;
    }

    let mut r = Reader::new(&payload);
    let mut stream_id = None;
    let mut stream_key: Option<Zeroizing<Vec<u8>>> = None;
    let mut binaries = Vec::new();
    loop {
        let id = r.u8()?;
        let size = r.u32()? as usize;
        let data = r.take(size)?;
        match id {
            0 => break,
            1 => stream_id = Some(le_u32(data)?),
            2 => stream_key = Some(Zeroizing::new(data.to_vec())),
            3 => {
                let (flags, content) = data.split_first().ok_or_else(|| corrupt("attachment"))?;
                binaries.push(Binary {
                    protected: flags & 1 != 0,
                    data: Zeroizing::new(content.to_vec()),
                });
            }
            _ => {}
        }
    }
    let mut stream = InnerStream::new(
        stream_id.ok_or_else(|| corrupt("inner header"))?,
        &stream_key.ok_or_else(|| corrupt("inner header"))?,
    )?;
    let text = std::str::from_utf8(r.rest()).map_err(|_| corrupt("XML encoding"))?;
    let root = xml::parse(text, &mut Protect::File(&mut stream))?;
    check_root(&root)?;
    Ok(Database {
        settings: Settings {
            major: h.major,
            minor: h.minor,
            cipher,
            compressed,
            kdf,
            public_custom_data,
        },
        root,
        binaries,
    })
}

fn read3(h: &Header<'_>, key: &mut CompositeKey) -> Result<Database> {
    let cipher = Cipher::from_uuid(h.required(2, "cipher")?)?;
    let compressed = compression(h)?;
    let master_seed = h.required(4, "master seed")?;
    let iv = h.required(7, "encryption IV")?;
    let stream_key = h.required(8, "protected stream key")?;
    let start_bytes = h.required(9, "stream start bytes")?;
    let stream_id = le_u32(h.required(10, "inner stream")?)?;
    let kdf = header_kdf(h)?;
    let response = key.kdbx3_response(master_seed)?;

    let payload = loop {
        let t = key.transformed(&kdf, false)?;
        let mut parts: Vec<&[u8]> = vec![master_seed];
        if let Some(r) = &response {
            parts.push(&r[..]);
        }
        parts.push(&t[..]);
        let final_key = Zeroizing::new(sha256_parts(&parts));
        match cipher.decrypt(&final_key, iv, h.rest) {
            Ok(p)
                if p.len() >= start_bytes.len() && ct_eq(&p[..start_bytes.len()], start_bytes) =>
            {
                break p;
            }
            Ok(_) | Err(VaultError::Authentication) => {
                if !key.try_empty_password() {
                    return Err(VaultError::Authentication);
                }
            }
            Err(e) => return Err(e),
        }
    };

    let mut r = Reader::new(&payload[start_bytes.len()..]);
    let mut content = Zeroizing::new(Vec::new());
    loop {
        let _index = r.u32()?;
        let hash: [u8; 32] = r.array()?;
        let size = r.u32()? as usize;
        if size == 0 {
            if hash != [0u8; 32] {
                return Err(corrupt("block checksum"));
            }
            break;
        }
        let data = r.take(size)?;
        if !ct_eq(&hash, &sha256_parts(&[data])) {
            return Err(corrupt("block checksum"));
        }
        content.extend_from_slice(data);
    }
    if compressed {
        content = gunzip(&content)?;
    }
    let mut stream = InnerStream::new(stream_id, stream_key)?;
    let text = std::str::from_utf8(&content).map_err(|_| corrupt("XML encoding"))?;
    let mut root = xml::parse(text, &mut Protect::File(&mut stream))?;
    check_root(&root)?;

    let binaries = v3_post(&mut root, Some(h.bytes))?;
    Ok(Database {
        settings: Settings {
            major: h.major,
            minor: h.minor,
            cipher,
            compressed,
            kdf,
            public_custom_data: None,
        },
        root,
        binaries,
    })
}

fn check_root(root: &Element) -> Result<()> {
    if root.name != "KeePassFile" || root.child("Root").is_none() {
        return Err(corrupt("XML structure"));
    }
    Ok(())
}

const TIME_ELEMENTS: &[&str] = &[
    "CreationTime",
    "LastModificationTime",
    "LastAccessTime",
    "ExpiryTime",
    "LocationChanged",
    "DeletionTime",
    "SettingsChanged",
    "DatabaseNameChanged",
    "DatabaseDescriptionChanged",
    "DefaultUserNameChanged",
    "MasterKeyChanged",
    "RecycleBinChanged",
    "EntryTemplatesGroupChanged",
];

/// KDBX 3.1 writes ISO 8601 times; 4.x readers expect base64 seconds.
fn to_kdbx4_times(el: &mut Element) {
    for c in el.elements_mut() {
        if TIME_ELEMENTS.contains(&c.name.as_str()) && c.text().contains('-') {
            if let Some(ms) = time::decode(&c.text()) {
                let t = time::encode(ms);
                c.children = vec![Node::Text(t)];
            }
        } else {
            to_kdbx4_times(c);
        }
    }
}

/// Encrypts a database as KDBX 4.1 with a fresh master seed, IV and inner stream key.
pub fn write(db: &Database, key: &mut CompositeKey) -> Result<Vec<u8>> {
    let s = &db.settings;
    let master_seed: [u8; 32] = random_array()?;
    let mut iv = vec![0u8; s.cipher.iv_len()];
    fill_random(&mut iv)?;
    let stream_key = Zeroizing::new(random_array::<64>()?);

    key.settle_blank();
    let transformed = key.transformed(&s.kdf, true)?;
    let final_key = Zeroizing::new(sha256_parts(&[&master_seed, &transformed[..]]));
    let hmac_key = Zeroizing::new(sha512_parts(&[&master_seed, &transformed[..], &[1u8]]));

    let mut header = Vec::new();
    header.extend_from_slice(&SIGNATURE_1.to_le_bytes());
    header.extend_from_slice(&SIGNATURE_2.to_le_bytes());
    header.extend_from_slice(&0x0004_0001u32.to_le_bytes());
    let mut field = |id: u8, data: &[u8]| {
        header.push(id);
        header.extend_from_slice(&(data.len() as u32).to_le_bytes());
        header.extend_from_slice(data);
    };
    field(2, &s.cipher.uuid());
    field(3, &u32::from(s.compressed).to_le_bytes());
    field(4, &master_seed);
    field(7, &iv);
    field(11, &s.kdf.to_vardict().encode());
    if let Some(pcd) = &s.public_custom_data {
        field(12, pcd);
    }
    field(0, b"\r\n\r\n");

    let mut payload = Zeroizing::new(Vec::new());
    let mut inner = |id: u8, parts: &[&[u8]]| {
        let len: usize = parts.iter().map(|p| p.len()).sum();
        payload.push(id);
        payload.extend_from_slice(&(len as u32).to_le_bytes());
        for p in parts {
            payload.extend_from_slice(p);
        }
    };
    inner(1, &[&STREAM_CHACHA20.to_le_bytes()]);
    inner(2, &[&stream_key[..]]);
    for b in &db.binaries {
        inner(3, &[&[u8::from(b.protected)], &b.data]);
    }
    inner(0, &[]);
    let mut stream = InnerStream::new(STREAM_CHACHA20, &stream_key[..])?;
    let text = xml::write_document(&db.root, &mut Protect::File(&mut stream));
    payload.extend_from_slice(text.as_bytes());
    drop(text);
    let plain = if s.compressed {
        Zeroizing::new(gzip(&payload)?)
    } else {
        payload
    };
    let ciphertext = s.cipher.encrypt(&final_key, &iv, &plain)?;
    drop(plain);

    let mut out = header.clone();
    out.extend_from_slice(&sha256_parts(&[&header]));
    out.extend_from_slice(&hmac_sha256(
        &block_hmac_key(&hmac_key, u64::MAX)[..],
        &[&header],
    ));
    let mut chunks: Vec<&[u8]> = ciphertext.chunks(BLOCK_SIZE).collect();
    chunks.push(&[]);
    for (index, chunk) in (0u64..).zip(chunks) {
        let size = i32::try_from(chunk.len()).map_err(|_| corrupt("block size"))?;
        out.extend_from_slice(&hmac_sha256(
            &block_hmac_key(&hmac_key, index)[..],
            &[&index.to_le_bytes(), &size.to_le_bytes(), chunk],
        ));
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(chunk);
    }
    Ok(out)
}

/// KDBX 3.1 / plain XML: checks the header hash (if given), moves `Meta/Binaries` into a pool and
/// converts ISO times to the KDBX 4 form.
fn v3_post(root: &mut Element, header: Option<&[u8]>) -> Result<Vec<Binary>> {
    // Header hash (KeePass 2.20+): the XML vouches for the unauthenticated header.
    let meta = root.child_mut("Meta").ok_or_else(|| corrupt("XML Meta"))?;
    if let (Some(hh), Some(header)) = (meta.child("HeaderHash"), header) {
        let want = b64::decode(hh.text().trim()).ok_or_else(|| corrupt("header hash"))?;
        if !ct_eq(&want, &sha256_parts(&[header])) {
            return Err(corrupt("header checksum"));
        }
    }
    meta.remove_children("HeaderHash");
    let mut binaries = Vec::new();
    if let Some(pool) = meta.child("Binaries") {
        for b in pool.children_named("Binary") {
            let id: usize = b
                .attr("ID")
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| corrupt("attachment"))?;
            if id > 100_000 {
                return Err(corrupt("attachment"));
            }
            let raw = match b.children.first() {
                Some(Node::Protected(p)) => p.clone(),
                _ => {
                    let t: String = b.text().chars().filter(|c| !c.is_whitespace()).collect();
                    if t.is_empty() {
                        Zeroizing::new(Vec::new())
                    } else {
                        b64::decode(&t).ok_or_else(|| corrupt("attachment"))?
                    }
                }
            };
            let data = if !raw.is_empty()
                && b.attr("Compressed")
                    .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            {
                gunzip(&raw).map_err(|_| corrupt("compressed attachment"))?
            } else {
                raw
            };
            if binaries.len() <= id {
                binaries.resize(
                    id + 1,
                    Binary {
                        protected: false,
                        data: Zeroizing::new(Vec::new()),
                    },
                );
            }
            binaries[id] = Binary {
                protected: b.is_protected(),
                data,
            };
        }
    }
    meta.remove_children("Binaries");
    to_kdbx4_times(root);
    Ok(binaries)
}

/// A KeePass 2 "KeePass XML (2.x)" export (unencrypted XML): the tree in the KDBX 4 shape and
/// the attachment pool.
pub fn read_xml_export(text: &str) -> Result<(Element, Vec<Binary>)> {
    let mut root = xml::parse_plain(text)?;
    check_root(&root)?;
    let binaries = v3_post(&mut root, None)?;
    Ok((root, binaries))
}
