//! Compressed logs.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;

use flate2::Compression;
use flate2::bufread::MultiGzDecoder;
use flate2::write::GzEncoder;

const BUFFER: usize = 256 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Packing {
    Gzip,
    Zstd,
}

impl Packing {
    pub(crate) fn detect(beginning: &[u8]) -> Option<Self> {
        if beginning.starts_with(b"\x1f\x8b") {
            Some(Self::Gzip)
        } else if beginning.starts_with(b"\x28\xb5\x2f\xfd") {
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

pub(crate) fn unpack<'a>(input: impl Read + Send + 'a) -> io::Result<Box<dyn Read + Send + 'a>> {
    let mut input = BufReader::with_capacity(BUFFER, input);
    Ok(match Packing::detect(input.fill_buf()?) {
        Some(Packing::Gzip) => Box::new(MultiGzDecoder::new(input)),
        Some(Packing::Zstd) => Box::new(zstd::Decoder::with_buffer(input)?),
        None => Box::new(input),
    })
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
