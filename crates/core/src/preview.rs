//! Previews: a small picture of a file, sealed by the browser that has the file and kept beside it.
//!
//! ```text
//! previews key  = KDF(S, "previews")                  without a password
//!                 KDF(S ‖ P, "previews+password")     with one
//! preview key i = HKDF-SHA-512(previews key), no salt, 32 bytes out,
//!                 info = "runedrop/v1/preview" ‖ 0x00 ‖ id ‖ i as 4 bytes
//! plaintext     = length of the picture as 4 bytes ‖ picture ‖ zero bytes up to 16 356
//! sealed        = nonce ‖ AES-256-GCM(preview key i, nonce, aad = "runedrop/v1/preview" ‖ 0x00)
//! ```
//!
//! Every sealed preview is [`SEALED_LEN`] bytes, an empty one included, so its size says nothing.
//! The key binds it to its transfer or file and to its slot. The associated data can't, because the
//! recipient of a share link is given the key of a file whose id the link doesn't tell.
//!
//! A preview comes from whoever made the link and is drawn without being asked for. So this module
//! also decides what a picture may be ([`inspect`]): one still picture, lossy WebP or JPEG, of at
//! most [`MAX_SIDE`] pixels on each side and nothing else in the file. No lossless WebP and no
//! transparency: each would be one more decoder of the browser that a stranger's bytes reach, and
//! a preview needs neither. It runs on every preview that is sealed and on every one that is
//! opened, before a browser's decoder sees a byte of it. See "Previews" in the protocol spec
//! (PROTOCOL.md).

use zeroize::Zeroizing;

use crate::Error;
use crate::kdf::{self, KEY_LEN};
use crate::link::{ID_LEN, TransferId};
use crate::sealed::{self, NONCE_LEN, TAG_LEN};

/// Length of every sealed preview, in bytes.
pub const SEALED_LEN: usize = 16 * 1024;
/// Length of what is sealed: four bytes of length, the picture, and zeros.
const PLAIN_LEN: usize = SEALED_LEN - NONCE_LEN - TAG_LEN;
/// Largest picture a preview holds, in bytes.
pub const MAX_PICTURE: usize = PLAIN_LEN - 4;
/// Most pixels on either side of a preview.
pub const MAX_SIDE: u32 = 512;
/// Most slots a transfer has.
pub const MAX_SLOTS: u32 = 1024;
/// Most scans in a JPEG. A progressive picture has about ten; each one costs a decoder a pass
/// over the whole picture.
const MAX_SCANS: u32 = 16;

const AAD: &[u8] = b"runedrop/v1/preview\0";

/// The key all previews of one transfer or file come from. It seals nothing itself.
pub struct PreviewKeys {
    key: Zeroizing<[u8; KEY_LEN]>,
    id: TransferId,
}

impl PreviewKeys {
    pub(crate) fn new(key: Zeroizing<[u8; KEY_LEN]>, id: TransferId) -> Self {
        Self { key, id }
    }

    /// The previews key itself. Exposed for test vectors only.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    /// The key of the preview in `slot`. A file of My files has slot 0 alone, and this is what a
    /// share link of it carries.
    pub fn slot(&self, slot: u32) -> Zeroizing<[u8; KEY_LEN]> {
        let mut binding = [0u8; ID_LEN + 4];
        binding[..ID_LEN].copy_from_slice(self.id.as_bytes());
        binding[ID_LEN..].copy_from_slice(&slot.to_be_bytes());
        kdf::derive_info(&*self.key, "preview", &binding)
    }
}

/// Seals a picture, or an empty preview for `None`, which says that the file has none.
///
/// The picture goes in as an encoder wrote it and is stored as [`clean`] leaves it. `nonce` must
/// be 12 fresh random bytes on every call, also when the same picture is sealed again. Fails with
/// [`Error::InvalidPreview`] for anything a reader would refuse.
pub fn seal(
    key: &[u8; KEY_LEN],
    picture: Option<&[u8]>,
    nonce: [u8; NONCE_LEN],
) -> Result<Vec<u8>, Error> {
    let picture = picture.map(clean).transpose()?.unwrap_or_default();
    if picture.len() > MAX_PICTURE {
        return Err(Error::InvalidPreview);
    }
    let mut plain = Zeroizing::new(vec![0u8; PLAIN_LEN]);
    plain[..4].copy_from_slice(&(picture.len() as u32).to_be_bytes());
    plain[4..4 + picture.len()].copy_from_slice(&picture);
    Ok(sealed::seal(key, nonce, AAD, &plain))
}

/// Opens a sealed preview. `None` for an empty one. A wrong key, another slot's preview and changed
/// bytes are all [`Error::Decrypt`]; a picture that breaks a rule is [`Error::InvalidPreview`].
pub fn open(key: &[u8; KEY_LEN], sealed: &[u8]) -> Result<Option<Opened>, Error> {
    if sealed.len() != SEALED_LEN {
        return Err(Error::InvalidLength);
    }
    let plain = sealed::open(key, AAD, sealed)?;
    let (length, rest) = plain
        .split_first_chunk::<4>()
        .ok_or(Error::InvalidPreview)?;
    let (picture, padding) = rest
        .split_at_checked(u32::from_be_bytes(*length) as usize)
        .ok_or(Error::InvalidPreview)?;
    if padding.iter().any(|byte| *byte != 0) {
        return Err(Error::InvalidPreview);
    }
    if picture.is_empty() {
        return Ok(None);
    }
    Ok(Some(Opened {
        picture: inspect(picture)?,
        bytes: picture.to_vec(),
    }))
}

/// A preview that opened and may be drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub picture: Picture,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    WebP,
    Jpeg,
}

impl Kind {
    /// The type a browser is told, whatever the sender claimed.
    pub fn media_type(self) -> &'static str {
        match self {
            Kind::WebP => "image/webp",
            Kind::Jpeg => "image/jpeg",
        }
    }
}

/// What a picture's own header says of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Picture {
    pub kind: Kind,
    pub width: u32,
    pub height: u32,
}

impl Picture {
    fn new(kind: Kind, width: u32, height: u32) -> Result<Self, Error> {
        if !(1..=MAX_SIDE).contains(&width) || !(1..=MAX_SIDE).contains(&height) {
            return Err(Error::InvalidPreview);
        }
        Ok(Self {
            kind,
            width,
            height,
        })
    }
}

/// How many files a transfer of `stored` bytes may mark for a preview: the largest row of slots
/// that takes no more room than the transfer itself, and one slot at least.
pub fn most_slots(stored: u64) -> u32 {
    let fit = (stored / SEALED_LEN as u64).clamp(1, u64::from(MAX_SLOTS)) as u32;
    1 << fit.ilog2()
}

/// The number of slots for `marked` files: the smallest power of two that holds them. 0 for none.
pub fn slots_for(marked: u32) -> u32 {
    if marked == 0 {
        0
    } else {
        marked.next_power_of_two()
    }
}

/// Checks that `bytes` are one still picture a preview may be, from the first byte to the last,
/// and reads its size.
pub fn inspect(bytes: &[u8]) -> Result<Picture, Error> {
    if bytes.starts_with(b"RIFF") {
        inspect_webp(bytes)
    } else {
        walk_jpeg(bytes, None)
    }
}

/// What an encoder wrote, without what a preview doesn't carry: the header before a WebP picture,
/// colour profiles, Exif, XMP and comments. A WebP with transparency, a lossless one and one that
/// moves are refused, not changed. The result passes [`inspect`], or this fails with
/// [`Error::InvalidPreview`].
pub fn clean(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let cleaned = if bytes.starts_with(b"RIFF") {
        clean_webp(bytes)?
    } else {
        let mut kept = Vec::with_capacity(bytes.len());
        walk_jpeg(bytes, Some(&mut kept))?;
        kept
    };
    inspect(&cleaned)?;
    Ok(cleaned)
}

// ---------------------------------------------------------------------------------- WebP

/// The flag in `VP8X` that says it moves.
const ANIMATION: u8 = 0x02;

type Chunk<'a> = (&'a [u8; 4], &'a [u8]);

/// The chunks of a RIFF file of the exact length it says.
fn webp_chunks(bytes: &[u8]) -> Result<Vec<Chunk<'_>>, Error> {
    let bad = Error::InvalidPreview;
    let (riff, rest) = bytes.split_first_chunk::<4>().ok_or(bad)?;
    let (length, rest) = rest.split_first_chunk::<4>().ok_or(bad)?;
    if riff != b"RIFF" || u32::from_le_bytes(*length) as usize != rest.len() {
        return Err(bad);
    }
    let mut rest = rest.strip_prefix(b"WEBP").ok_or(bad)?;
    let mut chunks = Vec::new();
    while !rest.is_empty() {
        let (name, after) = rest.split_first_chunk::<4>().ok_or(bad)?;
        let (length, after) = after.split_first_chunk::<4>().ok_or(bad)?;
        let length = u32::from_le_bytes(*length) as usize;
        let (body, after) = after.split_at_checked(length).ok_or(bad)?;
        // A chunk of an odd length is followed by a zero byte that doesn't count.
        rest = if length % 2 == 1 {
            after.strip_prefix(&[0]).ok_or(bad)?
        } else {
            after
        };
        chunks.push((name, body));
    }
    Ok(chunks)
}

/// One lossy picture and no other chunk: no `VP8X` header, so nothing it could announce; no
/// `VP8L`, which is the lossless format; no `ALPH`, which is transparency, and lossless too.
fn inspect_webp(bytes: &[u8]) -> Result<Picture, Error> {
    let (width, height) = match webp_chunks(bytes)?.as_slice() {
        [(b"VP8 ", body)] => vp8_size(body)?,
        _ => return Err(Error::InvalidPreview),
    };
    Picture::new(Kind::WebP, width, height)
}

/// The size in the frame header of a `VP8 ` chunk (RFC 6386, section 9.1): a key frame, not scaled.
fn vp8_size(body: &[u8]) -> Result<(u32, u32), Error> {
    let head: &[u8; 10] = body.first_chunk().ok_or(Error::InvalidPreview)?;
    let width = u16::from_le_bytes([head[6], head[7]]);
    let height = u16::from_le_bytes([head[8], head[9]]);
    if head[0] & 1 != 0 || head[3..6] != [0x9D, 0x01, 0x2A] || (width | height) >> 14 != 0 {
        return Err(Error::InvalidPreview);
    }
    Ok((width.into(), height.into()))
}

/// Keeps the one lossy picture and writes the file around it anew: the header an encoder puts
/// before it, a colour profile, Exif, XMP and every chunk this does not know are left out. A file
/// with transparency (`ALPH`), a lossless picture (`VP8L`), or one that moves is refused and not
/// changed into something else: whoever makes a preview draws it on white and encodes it lossy.
fn clean_webp(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let bad = Error::InvalidPreview;
    let chunks = webp_chunks(bytes)?;
    let one = |name: &[u8; 4]| -> Result<Option<&[u8]>, Error> {
        let mut found = chunks.iter().filter(|(own, _)| *own == name);
        match (found.next(), found.next()) {
            (_, Some(_)) => Err(bad),
            (first, None) => Ok(first.map(|(_, body)| *body)),
        }
    };
    if one(b"VP8X")?.is_some_and(|header| header.first().is_none_or(|flags| flags & ANIMATION != 0))
    {
        return Err(bad);
    }
    let body = match (one(b"VP8 ")?, one(b"VP8L")?, one(b"ALPH")?) {
        (Some(body), None, None) => body,
        _ => return Err(bad),
    };
    let mut out = b"RIFF\0\0\0\0WEBP".to_vec();
    out.extend_from_slice(b"VP8 ");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    if body.len() % 2 == 1 {
        out.push(0);
    }
    let length = (out.len() - 8) as u32;
    out[4..8].copy_from_slice(&length.to_le_bytes());
    Ok(out)
}

// ---------------------------------------------------------------------------------- JPEG

/// Goes through a JPEG from its first marker to its last. With `kept`, segments a preview doesn't
/// carry are passed over and the rest is written there; without it they are refused.
fn walk_jpeg(bytes: &[u8], mut kept: Option<&mut Vec<u8>>) -> Result<Picture, Error> {
    let bad = Error::InvalidPreview;
    let mut keep = |piece: &[u8]| {
        if let Some(kept) = kept.as_deref_mut() {
            kept.extend_from_slice(piece);
            true
        } else {
            false
        }
    };
    let mut rest = bytes.strip_prefix(&[0xFF, 0xD8]).ok_or(bad)?;
    let cleaning = keep(&[0xFF, 0xD8]);
    let mut size = None;
    let mut scans = 0;
    loop {
        let (&[mark, marker], after) = rest.split_first_chunk::<2>().ok_or(bad)?;
        if mark != 0xFF {
            return Err(bad);
        }
        if marker == 0xD9 {
            // The end. What follows it is no part of the picture.
            if scans == 0 || !(after.is_empty() || cleaning) {
                return Err(bad);
            }
            keep(&[0xFF, 0xD9]);
            let (width, height) = size.ok_or(bad)?;
            return Picture::new(Kind::Jpeg, width, height);
        }
        let length = usize::from(u16::from_be_bytes(*after.first_chunk().ok_or(bad)?));
        let (segment, after) = after.split_at_checked(length).ok_or(bad)?;
        let body = segment.get(2..).ok_or(bad)?;
        let wanted = match marker {
            // JFIF without a thumbnail of its own, and Adobe's note of how the colours were stored.
            0xE0 => body.len() == 14 && body.starts_with(b"JFIF\0") && body[12..] == [0, 0],
            0xEE => body.len() == 12 && body.starts_with(b"Adobe"),
            0xE1..=0xEF | 0xFE => false,
            0xDB | 0xC4 | 0xDD => true,
            0xC0..=0xC2 => {
                let (head, components) = body.split_first_chunk::<6>().ok_or(bad)?;
                let colours = usize::from(head[5]);
                if size.is_some()
                    || head[0] != 8
                    || !matches!(colours, 1 | 3)
                    || components.len() != 3 * colours
                {
                    return Err(bad);
                }
                let side = |at: usize| u32::from(u16::from_be_bytes([head[at], head[at + 1]]));
                size = Some((side(3), side(1)));
                true
            }
            0xDA => {
                scans += 1;
                if size.is_none() || scans > MAX_SCANS {
                    return Err(bad);
                }
                true
            }
            // Arithmetic coding, lossless and layered pictures, and markers with no place here.
            _ => return Err(bad),
        };
        if wanted {
            keep(&[0xFF, marker]);
            keep(segment);
        } else if !cleaning {
            return Err(bad);
        }
        rest = after;
        if marker == 0xDA {
            // The scan's data runs to the next marker that is neither a stuffed byte nor a restart.
            let end = rest
                .windows(2)
                .position(|two| two[0] == 0xFF && !matches!(two[1], 0x00 | 0xD0..=0xD7))
                .ok_or(bad)?;
            keep(&rest[..end]);
            rest = &rest[end..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link::LinkSecret;
    use crate::transfer::TransferKeys;

    const KEY: [u8; 32] = [3; 32];
    const NONCE: [u8; 12] = [5; 12];

    fn chunk(name: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = name.to_vec();
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(body);
        if body.len() % 2 == 1 {
            out.push(0);
        }
        out
    }

    fn riff(chunks: &[Vec<u8>]) -> Vec<u8> {
        let body = [b"WEBP".to_vec(), chunks.concat()].concat();
        [
            b"RIFF".to_vec(),
            (body.len() as u32).to_le_bytes().to_vec(),
            body,
        ]
        .concat()
    }

    fn vp8(width: u16, height: u16) -> Vec<u8> {
        let mut body = vec![0x10, 0, 0, 0x9D, 0x01, 0x2A];
        body.extend_from_slice(&width.to_le_bytes());
        body.extend_from_slice(&height.to_le_bytes());
        body.extend_from_slice(&[1, 2, 3, 4, 5]);
        body
    }

    fn vp8l(width: u32, height: u32) -> Vec<u8> {
        let mut body = vec![0x2F];
        body.extend_from_slice(&((width - 1) | (height - 1) << 14).to_le_bytes());
        body.push(9);
        body
    }

    fn vp8x(flags: u8, width: u32, height: u32) -> Vec<u8> {
        let mut body = vec![flags, 0, 0, 0];
        body.extend_from_slice(&(width - 1).to_le_bytes()[..3]);
        body.extend_from_slice(&(height - 1).to_le_bytes()[..3]);
        body
    }

    fn segment(marker: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend_from_slice(&(body.len() as u16 + 2).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    const JFIF: &[u8] = b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0";

    fn frame(width: u16, height: u16, colours: u8) -> Vec<u8> {
        let mut body = vec![8];
        body.extend_from_slice(&height.to_be_bytes());
        body.extend_from_slice(&width.to_be_bytes());
        body.push(colours);
        body.extend((0..3 * colours).map(|n| n + 1));
        body
    }

    fn jpeg(middle: &[Vec<u8>]) -> Vec<u8> {
        [
            vec![0xFF, 0xD8],
            segment(0xE0, JFIF),
            segment(0xDB, &[0; 65]),
            middle.concat(),
            segment(0xC4, &[0; 20]),
            segment(0xDA, &[1, 1, 0, 0, 63, 0]),
            vec![7, 7, 0xFF, 0x00, 8, 0xFF, 0xD3, 9],
            vec![0xFF, 0xD9],
        ]
        .concat()
    }

    fn plain_jpeg() -> Vec<u8> {
        jpeg(&[segment(0xC0, &frame(320, 200, 3))])
    }

    #[test]
    fn every_sealed_preview_has_one_size_and_opens_to_what_went_in() {
        for picture in [riff(&[chunk(b"VP8 ", &vp8(320, 200))]), plain_jpeg()] {
            let sealed = seal(&KEY, Some(&picture), NONCE).unwrap();
            assert_eq!(sealed.len(), SEALED_LEN);
            let opened = open(&KEY, &sealed).unwrap().unwrap();
            assert_eq!(opened.bytes, picture);
            assert_eq!((opened.picture.width, opened.picture.height), (320, 200));
        }
        let empty = seal(&KEY, None, NONCE).unwrap();
        assert_eq!(empty.len(), SEALED_LEN);
        assert_eq!(open(&KEY, &empty), Ok(None));
    }

    #[test]
    fn the_largest_picture_fits_and_one_byte_more_does_not() {
        let grown = |extra: usize| {
            let mut body = vp8(320, 200);
            body.resize(body.len() + extra, 1);
            riff(&[chunk(b"VP8 ", &body)])
        };
        let room = MAX_PICTURE - grown(1).len();
        let largest = grown(1 + room);
        assert_eq!(largest.len(), MAX_PICTURE);
        let sealed = seal(&KEY, Some(&largest), NONCE).unwrap();
        assert_eq!(open(&KEY, &sealed).unwrap().unwrap().bytes, largest);
        assert_eq!(
            seal(&KEY, Some(&grown(3 + room)), NONCE),
            Err(Error::InvalidPreview)
        );
    }

    #[test]
    fn a_preview_opens_in_its_own_slot_of_its_own_transfer_only() {
        let keys = |id: u8, secret: u8, password: Option<&[u8]>| {
            TransferKeys::derive(
                &TransferId::from_bytes([id; 16]),
                &LinkSecret::from_bytes([secret; 32]),
                password,
            )
            .unwrap()
        };
        let own = keys(1, 2, None);
        let sealed = seal(&own.previews().slot(5), Some(&plain_jpeg()), NONCE).unwrap();
        assert!(open(&own.previews().slot(5), &sealed).unwrap().is_some());
        for other in [
            own.previews().slot(4),
            own.previews().slot(5 << 8),
            keys(9, 2, None).previews().slot(5),
            keys(1, 9, None).previews().slot(5),
            keys(1, 2, Some(b"hunter2")).previews().slot(5),
        ] {
            assert_eq!(open(&other, &sealed), Err(Error::Decrypt));
        }
        // No key of a preview is another key of the transfer.
        let slot = own.previews().slot(0);
        for key in [own.auth_token(), own.content_key(), own.meta_key()] {
            assert_ne!(*slot, *key);
            assert_ne!(own.previews().as_bytes(), key);
        }
        assert_ne!(*slot, *own.previews().as_bytes());
    }

    #[test]
    fn a_damaged_preview_does_not_open() {
        let sealed = seal(&KEY, Some(&plain_jpeg()), NONCE).unwrap();
        for position in [0, 12, 4000, SEALED_LEN - 1] {
            let mut changed = sealed.clone();
            changed[position] ^= 1;
            assert_eq!(open(&KEY, &changed), Err(Error::Decrypt));
        }
        assert_eq!(
            open(&KEY, &sealed[..SEALED_LEN - 1]),
            Err(Error::InvalidLength)
        );
        assert_eq!(open(&KEY, &[]), Err(Error::InvalidLength));
    }

    /// What a sender who writes the sealed bytes by hand can put there.
    #[test]
    fn what_a_hostile_sender_seals_is_refused_after_opening() {
        let by_hand = |length: u32, picture: &[u8], last: u8| {
            let mut plain = vec![0u8; PLAIN_LEN];
            plain[..4].copy_from_slice(&length.to_be_bytes());
            plain[4..4 + picture.len()].copy_from_slice(picture);
            plain[PLAIN_LEN - 1] = last;
            sealed::seal(&KEY, NONCE, AAD, &plain)
        };
        let good = plain_jpeg();
        let length = good.len() as u32;
        assert!(open(&KEY, &by_hand(length, &good, 0)).unwrap().is_some());
        for bad in [
            by_hand(length, &good, 1),
            by_hand(length - 1, &good, 0),
            by_hand(length + 1, &good, 0),
            by_hand(MAX_PICTURE as u32 + 1, &good, 0),
            by_hand(u32::MAX, &good, 0),
            by_hand(0, &good, 0),
            by_hand(30, b"<svg xmlns='http://www.w3.org/'", 0),
            by_hand(12, b"GIF89a\x01\0\x01\0\0\0", 0),
        ] {
            assert_eq!(open(&KEY, &bad), Err(Error::InvalidPreview));
        }
        // Sealed right, but not to the length every preview has.
        let short = sealed::seal(&KEY, NONCE, AAD, &[0; 100]);
        assert_eq!(open(&KEY, &short), Err(Error::InvalidLength));
    }

    /// The flag in `VP8X` that says the picture has transparency.
    const ALPHA: u8 = 0x10;

    #[test]
    fn webp_is_one_lossy_picture_and_nothing_else() {
        let lossy = chunk(b"VP8 ", &vp8(320, 200));
        let lossless = chunk(b"VP8L", &vp8l(320, 200));
        let alpha = chunk(b"ALPH", &[0, 1, 2]);
        let header = chunk(b"VP8X", &vp8x(ALPHA, 320, 200));
        let good = riff(std::slice::from_ref(&lossy));
        let found = inspect(&good).unwrap();
        assert_eq!(
            (found.kind, found.width, found.height),
            (Kind::WebP, 320, 200)
        );
        assert_eq!(clean(&good).unwrap(), good);
        let mut longer = riff(std::slice::from_ref(&lossy));
        longer.push(0);
        let mut unpadded = riff(std::slice::from_ref(&lossy));
        *unpadded.last_mut().unwrap() = 1;
        for bad in [
            longer,
            unpadded,
            riff(&[]),
            riff(&[lossy.clone(), lossy.clone()]),
            // Lossless, and transparency: each a decoder more, and a preview needs neither.
            riff(std::slice::from_ref(&lossless)),
            riff(&[chunk(b"VP8L", &vp8l(320, 513))]),
            riff(std::slice::from_ref(&alpha)),
            riff(&[alpha.clone(), lossy.clone()]),
            riff(&[header.clone(), alpha.clone(), lossy.clone()]),
            riff(&[header.clone(), alpha.clone(), lossless.clone()]),
            // A header before the picture, whatever it says: of transparency, of nothing, of a
            // profile, of movement.
            riff(&[header.clone(), lossy.clone()]),
            riff(&[chunk(b"VP8X", &vp8x(0, 320, 200)), lossy.clone()]),
            riff(&[
                chunk(b"VP8X", &vp8x(0x20, 320, 200)),
                chunk(b"ICCP", &[0; 6]),
                lossy.clone(),
            ]),
            riff(&[
                chunk(b"VP8X", &vp8x(ANIMATION, 320, 200)),
                chunk(b"ANIM", &[0; 6]),
            ]),
            // A chunk after the picture.
            riff(&[lossy.clone(), chunk(b"EXIF", b"somewhere")]),
            riff(&[chunk(b"VP8 ", &vp8(513, 200))]),
            riff(&[chunk(b"VP8 ", &vp8(320, 0))]),
            riff(&[chunk(b"VP8 ", &vp8(320, 0x4000 | 200))]),
            riff(&[chunk(b"VP8 ", &vp8(320, 200)[..9])]),
        ] {
            assert_eq!(inspect(&bad), Err(Error::InvalidPreview));
        }
    }

    #[test]
    fn jpeg_is_one_picture_and_nothing_else() {
        for (marker, colours) in [(0xC0, 3), (0xC1, 3), (0xC2, 3), (0xC0, 1)] {
            let good = jpeg(&[segment(marker, &frame(512, 1, colours))]);
            let found = inspect(&good).unwrap();
            assert_eq!(
                (found.kind, found.width, found.height),
                (Kind::Jpeg, 512, 1)
            );
            assert_eq!(clean(&good).unwrap(), good);
        }
        let sof = segment(0xC0, &frame(320, 200, 3));
        let mut longer = plain_jpeg();
        longer.push(0);
        let whole = plain_jpeg();
        let mut twelve = frame(320, 200, 3);
        twelve[0] = 12;
        for bad in [
            longer,
            whole[..whole.len() - 2].to_vec(),
            whole[..40].to_vec(),
            vec![],
            vec![0xFF, 0xD8, 0xFF, 0xD9],
            jpeg(&[]),
            jpeg(&[sof.clone(), sof.clone()]),
            jpeg(&[segment(0xC0, &frame(513, 200, 3))]),
            jpeg(&[segment(0xC0, &frame(320, 0, 3))]),
            jpeg(&[segment(0xC0, &frame(320, 200, 4))]),
            jpeg(&[segment(0xC0, &twelve)]),
            jpeg(&[segment(0xC9, &frame(320, 200, 3))]),
            jpeg(&[segment(0xE1, b"Exif\0\0"), sof.clone()]),
            jpeg(&[segment(0xE2, b"ICC_PROFILE\0"), sof.clone()]),
            jpeg(&[segment(0xFE, b"hello"), sof.clone()]),
            jpeg(&[segment(0xE0, b"JFXX\0\x10"), sof.clone()]),
            jpeg(&[sof.clone(), segment(0xDC, &[0, 5])]),
            jpeg(&[vec![0xFF, 0xC4, 0, 1], sof.clone()]),
        ] {
            assert_eq!(inspect(&bad), Err(Error::InvalidPreview));
        }
        // More passes over the picture than any encoder makes.
        let scan = [segment(0xDA, &[1, 1, 0, 0, 63, 0]), vec![7]].concat();
        let scans = |n: usize| jpeg(&[vec![sof.clone()], vec![scan.clone(); n]].concat());
        assert!(inspect(&scans(15)).is_ok());
        assert_eq!(inspect(&scans(16)), Err(Error::InvalidPreview));
    }

    #[test]
    fn what_an_encoder_adds_is_taken_out() {
        let sof = segment(0xC0, &frame(320, 200, 3));
        let noted = jpeg(&[
            segment(0xE1, b"Exif\0\0somewhere"),
            segment(0xE2, b"ICC_PROFILE\0\x01\x01"),
            sof,
            segment(0xFE, b"made by"),
        ]);
        let mut trailing = noted;
        trailing.extend_from_slice(b"something after the end");
        assert_eq!(clean(&trailing).unwrap(), plain_jpeg());

        let lossy = chunk(b"VP8 ", &vp8(320, 200));
        let alpha = chunk(b"ALPH", &[0, 1, 2]);
        let profile = chunk(b"ICCP", &[1; 7]);
        let exif = chunk(b"EXIF", b"somewhere");
        let plain = riff(std::slice::from_ref(&lossy));
        // As Chromium writes a canvas: a header, a colour profile, and the picture.
        for around in [
            vec![
                chunk(b"VP8X", &vp8x(0x28, 320, 200)),
                profile.clone(),
                lossy.clone(),
                exif.clone(),
            ],
            // The flag for transparency without any: nothing to refuse, and nothing kept of it.
            vec![chunk(b"VP8X", &vp8x(ALPHA, 320, 200)), lossy.clone()],
            vec![lossy.clone(), chunk(b"XMP ", b"<x/>")],
            vec![chunk(b"what", &[1, 2, 3]), lossy.clone()],
        ] {
            assert_eq!(clean(&riff(&around)), Ok(plain.clone()));
        }
        // Transparency, lossless and moving pictures are not made into something else.
        for refused in [
            vec![
                chunk(b"VP8X", &vp8x(0x38, 320, 200)),
                profile.clone(),
                alpha.clone(),
                lossy.clone(),
                exif,
            ],
            vec![
                chunk(b"VP8X", &vp8x(ALPHA, 320, 200)),
                alpha.clone(),
                lossy.clone(),
            ],
            vec![alpha, lossy.clone()],
            vec![chunk(b"VP8L", &vp8l(320, 200))],
            vec![
                chunk(b"VP8X", &vp8x(0x20, 320, 200)),
                profile,
                chunk(b"VP8L", &vp8l(320, 200)),
            ],
            vec![lossy.clone(), chunk(b"VP8L", &vp8l(320, 200))],
            vec![lossy.clone(), lossy.clone()],
            vec![
                chunk(b"VP8X", &vp8x(ANIMATION, 320, 200)),
                chunk(b"ANMF", &vp8(320, 200)),
            ],
            vec![chunk(b"VP8X", &vp8x(ANIMATION, 320, 200)), lossy],
        ] {
            assert_eq!(clean(&riff(&refused)), Err(Error::InvalidPreview));
        }
        assert_eq!(clean(b"\x89PNG\r\n\x1a\n"), Err(Error::InvalidPreview));
        assert_eq!(clean(b""), Err(Error::InvalidPreview));
    }

    /// Nothing a sender writes may make the check itself fail in another way than by refusing.
    #[test]
    fn no_cut_or_changed_picture_makes_the_check_panic() {
        let webp = riff(&[
            chunk(b"VP8X", &vp8x(ALPHA, 320, 200)),
            chunk(b"ALPH", &[0, 1, 2]),
            chunk(b"VP8 ", &vp8(320, 200)),
        ]);
        let plain = riff(&[chunk(b"VP8 ", &vp8(320, 200))]);
        for picture in [webp, plain, plain_jpeg()] {
            for at in 0..picture.len() {
                let _ = (inspect(&picture[..at]), clean(&picture[..at]));
                for value in [0, 1, 0x7F, 0x80, 0xD9, 0xDA, 0xFF] {
                    let mut changed = picture.clone();
                    changed[at] = value;
                    if let Ok(found) = inspect(&changed) {
                        assert!(found.width <= MAX_SIDE && found.height <= MAX_SIDE);
                    }
                    let _ = clean(&changed);
                }
            }
        }
    }

    #[test]
    fn a_row_of_slots_is_a_power_of_two_and_no_larger_than_its_transfer() {
        assert_eq!(
            [0, 1, 2, 3, 5, 32, 33, 1000, 1024].map(slots_for),
            [0, 1, 2, 4, 8, 32, 64, 1024, 1024]
        );
        let unit = SEALED_LEN as u64;
        for (stored, most) in [
            (0, 1),
            (16, 1),
            (unit, 1),
            (2 * unit - 1, 1),
            (2 * unit, 2),
            (7 * unit, 4),
            (1023 * unit, 512),
            (1024 * unit, 1024),
            (u64::MAX, 1024),
        ] {
            assert_eq!(most_slots(stored), most, "{stored}");
            assert_eq!(slots_for(most_slots(stored)), most_slots(stored));
        }
    }
}
