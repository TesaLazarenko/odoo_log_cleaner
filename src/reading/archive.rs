//! Compressed logs.

use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::path::Path;

use flate2::Compression;
use flate2::bufread::MultiGzDecoder;
use flate2::write::GzEncoder;

use crate::bytes::{Bytes, has_shape};
use crate::language::{pick, tr};
use crate::log::record::{Format, Layout};

const BUFFER: usize = 256 << 10;
const GZIP_MAGIC: &[u8] = b"\x1f\x8b";
pub(crate) const ZSTD_MAGIC: &[u8] = b"\x28\xb5\x2f\xfd";
const BZIP2_MAGIC: &[u8] = b"BZh01AY&SY";
const UNSUPPORTED: [(&[u8], &str); 7] = [
    (b"\xfd7zXZ\0", "xz"),
    (b"PK\x03\x04", "zip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x04\x22\x4d\x18", "lz4"),
    (b"LZIP\x01", "lzip"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\x1f\x9d", "compress"),
];
const EXAMINED: usize = 1 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Packing {
    Gzip,
    Zstd,
}

impl Packing {
    pub(crate) fn detect(beginning: &[u8]) -> Option<Self> {
        if beginning.starts_with(GZIP_MAGIC) {
            Some(Self::Gzip)
        } else if beginning.starts_with(ZSTD_MAGIC) {
            Some(Self::Zstd)
        } else {
            None
        }
    }

    pub(crate) fn of_name(path: &Path) -> Option<Self> {
        let extension = path.extension()?;
        if extension.eq_ignore_ascii_case("gz") {
            Some(Self::Gzip)
        } else if extension.eq_ignore_ascii_case("zst") {
            Some(Self::Zstd)
        } else {
            None
        }
    }

    pub(crate) fn pack(self, data: &[u8]) -> io::Result<Vec<u8>> {
        match self {
            Self::Gzip => {
                let output = Vec::with_capacity(data.len() / 4);
                let mut encoder = GzEncoder::new(output, Compression::default());
                encoder.write_all(data)?;
                encoder.finish()
            }
            Self::Zstd => zstd::bulk::compress(data, zstd::DEFAULT_COMPRESSION_LEVEL),
        }
    }
}

/// Reads until it is clear whether the text is an archive; a live text is not delayed.
fn read_magic(input: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut beginning = Vec::new();
    let is_unclear = |beginning: &[u8]| {
        let mut magics = [GZIP_MAGIC, ZSTD_MAGIC].into_iter();
        magics.any(|magic| magic.starts_with(beginning) && magic.len() > beginning.len())
    };
    while is_unclear(&beginning) {
        if input.by_ref().take(1).read_to_end(&mut beginning)? == 0 {
            break;
        }
    }
    Ok(beginning)
}

/// Refuses archives of unknown kinds and texts in UTF-16: secrets cannot be found in them.
pub(crate) fn check_is_text(beginning: &[u8]) -> io::Result<()> {
    let beginning = beginning.cut(0, EXAMINED);
    let is_bzip2 = has_shape(beginning.cut(0, BZIP2_MAGIC.len()), BZIP2_MAGIC);
    let mut known = UNSUPPORTED.iter();
    let known = known.find(|(magic, _)| beginning.starts_with(magic));
    let is_tar = beginning.cut(257, 262) == b"ustar" && beginning.cut(0, 257).contains(&0);
    let archive = known.map(|(_, name)| *name);
    let archive = archive.or(is_bzip2.then_some("bzip2"));
    let archive = archive.or(is_tar.then_some("tar"));
    if let Some(name) = archive {
        let text = tr!(
            "це архів {name}; спершу розпакуйте його",
            "this is an archive {name}; unpack it first"
        );
        return Err(io::Error::new(ErrorKind::InvalidData, text));
    }
    let has_records = || Layout::detect(beginning).format != Format::Plain;
    if is_binary(beginning) && !has_records() {
        let text = pick(
            "це не текст у UTF-8: двійковий файл, невідомий архів або текст у UTF-16",
            "this is not a text in UTF-8: a binary file, an unknown archive or a text in UTF-16",
        );
        return Err(io::Error::new(ErrorKind::InvalidData, text));
    }
    Ok(())
}

/// Tells whether many bytes are control codes; long runs of zeros are holes of truncated logs.
///
/// The zeros at the end may be the beginning of such a hole.
fn is_binary(data: &[u8]) -> bool {
    const FEWEST: usize = 4;
    const LOG_CODES: &[u8] = b"\t\n\r\x07\x08\x0c\x1b";
    const SHORTEST_HOLE: usize = 4;
    const SHARE: usize = 20;
    let is_control = |byte: u8| byte < b' ' && !LOG_CODES.contains(&byte);
    let data = data.cut(0, data.skip_back(data.len(), |byte| byte == 0));
    let lines = data.split(|&byte| byte == b'\n').map(without_frame);
    let runs = lines.flat_map(|line| line.chunk_by(|&byte, &next| byte == 0 && next == 0));
    let runs = runs.filter(|run| run.len() < SHORTEST_HOLE);
    let (all, control) = runs.fold((0, 0), |(all, control), run| {
        let is_control = run.first().is_some_and(|&byte| is_control(byte));
        (
            all + run.len(),
            control + if is_control { run.len() } else { 0 },
        )
    });
    control >= FEWEST && control * SHARE > all
}

/// Skips what the Docker API writes before a line: the number of the stream and the length.
fn without_frame(line: &[u8]) -> &[u8] {
    const LENGTH: usize = 8;
    let is_frame = matches!(line.first(), Some(1 | 2)) && line.cut(1, 4) == [0; 3];
    line.tail(if is_frame { LENGTH } else { 0 })
}

/// Checks the beginning of a text on its way.
struct CheckedText<R> {
    input: R,
    beginning: Vec<u8>,
}

impl<R: Read> Read for CheckedText<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.input.read(buffer)?;
        let missing = EXAMINED - self.beginning.len();
        if missing > 0 {
            self.beginning
                .extend_from_slice(buffer.cut(0, count.min(missing)));
            check_is_text(&self.beginning)?;
        }
        Ok(count)
    }
}

pub(crate) fn unpack<'a>(
    mut input: impl Read + Send + 'a,
) -> io::Result<Box<dyn Read + Send + 'a>> {
    let beginning = read_magic(&mut input)?;
    let packing = Packing::detect(&beginning);
    let input = BufReader::with_capacity(BUFFER, io::Cursor::new(beginning).chain(input));
    let input: Box<dyn Read + Send + 'a> = match packing {
        Some(Packing::Gzip) => Box::new(MultiGzDecoder::new(input)),
        Some(Packing::Zstd) => Box::new(zstd::Decoder::with_buffer(input)?),
        None => Box::new(input),
    };
    Ok(Box::new(CheckedText {
        input,
        beginning: Vec::new(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_make_one_archive() {
        for packing in [Packing::Gzip, Packing::Zstd] {
            let parts = [&b"one\n"[..], b"", b"two\n"].map(|part| packing.pack(part).unwrap());
            let archive = parts.concat();
            assert_eq!(Packing::detect(&archive), Some(packing));
            let mut text = String::new();
            let mut reader = unpack(archive.as_slice()).unwrap();
            reader.read_to_string(&mut text).unwrap();
            assert_eq!(text, "one\ntwo\n");
        }
    }

    struct ByteByByte<'a>(&'a [u8]);

    impl Read for ByteByByte<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.0.read(&mut buffer[..1])
        }
    }

    #[test]
    fn an_archive_that_comes_byte_by_byte_is_recognised() {
        let unpacked = |data: &[u8]| {
            let mut text = Vec::new();
            let mut reader = unpack(ByteByByte(data)).unwrap();
            reader.read_to_end(&mut text).unwrap();
            text
        };
        for packing in [Packing::Gzip, Packing::Zstd] {
            assert_eq!(unpacked(&packing.pack(b"text").unwrap()), b"text");
        }
        for text in [&b""[..], b"a", b"(", b"\x1f", b"(\xb5 text"] {
            assert_eq!(unpacked(text), text);
        }
    }

    #[test]
    fn a_damaged_archive_is_an_error() {
        for packing in [Packing::Gzip, Packing::Zstd] {
            let archive = packing.pack(&b"some text\n".repeat(100)).unwrap();
            let half = &archive[..archive.len() / 2];
            let result = unpack(half).and_then(|mut reader| reader.read_to_end(&mut Vec::new()));
            assert!(result.is_err());
        }
    }

    #[test]
    fn unknown_archives_and_other_encodings_are_refused() {
        let utf16: Vec<u8> = "2026-12-22 text"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let inside = Packing::Gzip.pack(&utf16).unwrap();
        let mut magics: Vec<Vec<u8>> = UNSUPPORTED
            .iter()
            .map(|(magic, _)| magic.to_vec())
            .collect();
        magics.extend([b"BZh91AY&SY".to_vec(), utf16, inside]);
        for data in magics {
            let mut reader = unpack(ByteByByte(&data)).unwrap();
            let error = reader.read_to_end(&mut Vec::new()).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData, "{data:?}");
        }
    }

    #[test]
    fn a_tar_with_a_log_is_refused() {
        let record = b"2026-12-22 16:05:02,100 27 ERROR db odoo.x: password=hunter2\n";
        let mut tar = [b"odoo.log".as_slice(), &[0; 249], b"ustar\0", &[0; 249]].concat();
        tar.extend_from_slice(record);
        let packed = Packing::Gzip.pack(&tar).unwrap();
        for data in [tar, packed] {
            let mut reader = unpack(ByteByByte(&data)).unwrap();
            let error = reader.read_to_end(&mut Vec::new()).unwrap_err();
            assert!(error.to_string().contains("tar"), "{error}");
        }
    }

    #[test]
    fn a_log_with_some_zeros_is_accepted() {
        let hole = [b"Starting\n".as_slice(), &[0; 500], b"\nmore\n"].concat();
        for data in [
            b"ValueError: bad value a\0b\n".as_slice(),
            b"DETAIL: tail\0 of cut record\n",
            b"Waiting: -\x08\\\x08|\x08/\x08-\x08 done\x07\n",
            b"\x02\0\0\0\0\0\0\x602026-12-22 16:05:02,100 27 INFO db odoo.x: password=hunter2\n",
            &hole,
        ] {
            let mut text = Vec::new();
            unpack(ByteByByte(data))
                .unwrap()
                .read_to_end(&mut text)
                .unwrap();
            assert_eq!(text, data);
        }
    }

    #[test]
    fn a_raw_docker_stream_is_accepted() {
        for text in ["line", "a line that is longer than most", "x"] {
            let length = u8::try_from(text.len() + 1).unwrap();
            let frame = [&[1, 0, 0, 0, 0, 0, 0, length], text.as_bytes(), b"\n"].concat();
            assert!(check_is_text(&frame.repeat(50)).is_ok(), "{text}");
        }
        assert!(check_is_text(&[1, 0, 5, 0].repeat(50)).is_err());
    }

    #[test]
    fn a_hole_before_a_text_is_accepted() {
        assert!(check_is_text(&[&[0; 100][..], b"text"].concat()).is_ok());
        assert!(check_is_text(&[0; 5000]).is_ok());
        assert!(check_is_text(b"BZh and PK are letters").is_ok());
        let record = b"2026-12-22 16:05:02,100 27 INFO x odoo.x: a\0b";
        assert!(check_is_text(record).is_ok());
        assert!(check_is_text(&[&[b'a'; EXAMINED][..], b"\0"].concat()).is_ok());
    }

    #[test]
    fn plain_text_is_not_changed() {
        let mut text = Vec::new();
        unpack(&b"plain"[..])
            .unwrap()
            .read_to_end(&mut text)
            .unwrap();
        assert_eq!(text, b"plain");
    }

    #[test]
    fn the_name_tells_the_packing() {
        for (name, packing) in [
            ("odoo.log.2.GZ", Some(Packing::Gzip)),
            ("odoo.log.zst", Some(Packing::Zstd)),
            ("odoo.log", None),
        ] {
            assert_eq!(Packing::of_name(Path::new(name)), packing, "{name}");
        }
    }
}
