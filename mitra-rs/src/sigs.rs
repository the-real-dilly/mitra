//! Polymock signature database and TAR checksum fixer for `mocky`.

pub const TARSUM: &str = "Tar(checksum)";

#[derive(Debug, Clone, Copy)]
pub struct MockSig {
    pub name: &'static str,
    pub offset: usize,
    pub bytes: &'static [u8],
}

pub const MOCKS: &[MockSig] = &[
    MockSig { name: "jpg", offset: 0, bytes: b"\xff\xd8" },
    MockSig { name: "Compress", offset: 0, bytes: b"\x1f\x9d" },
    MockSig { name: "arj", offset: 2, bytes: b"\x60\xEA" },
    MockSig { name: "lha", offset: 2, bytes: b"-LH1-" },
    MockSig { name: "jp2", offset: 4, bytes: b"jP" },
    MockSig { name: "mp4", offset: 4, bytes: b"ftyp" },
    MockSig { name: "REDCode", offset: 4, bytes: b"RED1" },
    MockSig { name: "Clipper_trace", offset: 4, bytes: b"pipe" },
    MockSig { name: "Clipper_profile", offset: 4, bytes: b"prof" },
    MockSig { name: "Mathematica", offset: 4, bytes: b" A~" },
    MockSig { name: "QDos", offset: 4, bytes: b"\x4a\xfb\x00\x00" },
    MockSig { name: "unicos", offset: 6, bytes: b"\x01\x07" },
    MockSig { name: "Type1", offset: 6, bytes: b"%!FontType1" },
    MockSig { name: "AdobeType1", offset: 6, bytes: b"%!PS-AdobeFont-1." },
    MockSig { name: "ACE", offset: 7, bytes: b"**ACE**" },
    MockSig { name: "Symbian", offset: 8, bytes: b"\x19\x04\x00\x10" },
    MockSig { name: "arc", offset: 9, bytes: b"PSUR" },
    MockSig { name: "snd", offset: 12, bytes: b"SNDH" },
    MockSig { name: "Bacula", offset: 12, bytes: b"BB02" },
    MockSig { name: "BerkeleyDB", offset: 12, bytes: b"\x88\x09\x04\x00" },
    MockSig { name: "jar", offset: 14, bytes: b"\x1aJar\x1b" },
    MockSig { name: "wdk", offset: 18, bytes: b"WDK\x202.0\x00" },
    MockSig { name: "zoo", offset: 20, bytes: b"\xdc\xa7\xc4\xfd" },
    MockSig { name: "Wii", offset: 24, bytes: b"\x5D\x1C\x9E\xA3" },
    MockSig { name: "SoundFont", offset: 26, bytes: b"sfArk" },
    MockSig { name: "icc", offset: 36, bytes: b"acsp" },
    MockSig { name: "zImage", offset: 36, bytes: b"\x18\x28\x6f\x01" },
    MockSig { name: "VICAR", offset: 43, bytes: b"SFDU_LABEL" },
    MockSig { name: "PolyTracker", offset: 44, bytes: b"PTMF" },
    MockSig { name: "SymbOs", offset: 48, bytes: b"SymExe" },
    MockSig { name: "netbsd_ktraceS", offset: 56, bytes: b"hpux" },
    MockSig { name: "SoundFX", offset: 60, bytes: b"SONG" },
    MockSig { name: "Mobipocket", offset: 60, bytes: b"BOOKMOBI" },
    MockSig { name: "Compack", offset: 60, bytes: b"W Collis\x00\x00" },
    MockSig { name: "WindowsCE", offset: 63, bytes: b"\x00ECEC" },
    MockSig { name: "VirtualBox", offset: 64, bytes: b"\x7f\x10\xda\xbe" },
    MockSig { name: "MacPaint", offset: 65, bytes: b"PNTGMPNT" },
    MockSig { name: "ScreamTracker", offset: 76, bytes: b"SCRS" },
    MockSig { name: "Plot84", offset: 92, bytes: b"PLOT%%84" },
    MockSig { name: "ezd", offset: 109, bytes: b"MAP (" },
    MockSig { name: "dicom", offset: 128, bytes: b"DICM" },
    MockSig { name: TARSUM, offset: 148, bytes: b"!tarsum!" },
    MockSig { name: "ds", offset: 192, bytes: b"\x24\xff\xae\x51\x69\x9a\xa2\x21" },
    MockSig { name: "CCP4", offset: 208, bytes: b"MAP " },
    MockSig { name: "DRDOS", offset: 252, bytes: b"Must have DOS version" },
    MockSig { name: "3ds", offset: 256, bytes: b"NCCH" },
    MockSig { name: "Tar", offset: 257, bytes: b"ustar  " },
    MockSig { name: "gb", offset: 260, bytes: b"\xCE\xED\x66\x66\xCC\x0D\x00\x0B" },
    MockSig { name: "pif", offset: 369, bytes: b"MICROSOFT PIFEX\x00" },
    MockSig { name: "LockStream", offset: 384, bytes: b"LockStream" },
    MockSig { name: "mbr", offset: 510, bytes: b"\x55\xAA" },
    MockSig { name: "rootFS", offset: 514, bytes: b"HdrS" },
    MockSig { name: "Ultrix", offset: 596, bytes: b"X\x0DF\xFF\xFF" },
    MockSig { name: "Files-11", offset: 1008, bytes: b"DECFILE11" },
    MockSig { name: "F2FS", offset: 1024, bytes: b"\x10\x20\xF5\xF2" },
    MockSig { name: "HFSex", offset: 1024, bytes: b"\x48\x2b" },
    MockSig { name: "MAR", offset: 1028, bytes: b"MMX\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" },
    MockSig { name: "Adlib", offset: 1062, bytes: b"MaDoKaN96" },
    MockSig { name: "AMUSIC", offset: 1068, bytes: b"RoR" },
    MockSig { name: "FastTracker", offset: 1080, bytes: b"4CHN" },
    MockSig { name: "IBM_OS400", offset: 1090, bytes: b"\x19\xDB\xD8\xE2\xD9\xC4\xE2\xE2\xD7\xC3" },
    MockSig { name: "KodakPCD", offset: 2048, bytes: b"PCD_IPI" },
    MockSig { name: "Minix", offset: 2048, bytes: b"\x46\xfc\x27\x00" },
    MockSig { name: "RAID", offset: 4096, bytes: b"\xfc\x4e\x2b\xa9" },
    MockSig { name: "DOSFONT2", offset: 4098, bytes: b"DOSFONT" },
    MockSig { name: "FastFS-1", offset: 9564, bytes: b"\x54\x19\x01\x00" },
    MockSig { name: "iso1", offset: 32769, bytes: b"CD001" },
    MockSig { name: "CDRom", offset: 32777, bytes: b"CDROM" },
    MockSig { name: "iso2", offset: 37633, bytes: b"CD001" },
    MockSig { name: "FastFS-2", offset: 42332, bytes: b"\x19\x01\x54\x19" },
    MockSig { name: "ReiserFS", offset: 65588, bytes: b"ReIsEr2Fs" },
    MockSig { name: "FastFS-22", offset: 66908, bytes: b"\x19\x01\x54\x19" },
    MockSig { name: "d64", offset: 91392, bytes: b"\x12\x01\x41\x00" },
];

pub fn find_mock(name: &str) -> Option<&'static MockSig> {
    MOCKS.iter().find(|m| m.name == name)
}

/// Greedily pack non-overlapping mock signatures into `[offset, offset + maxlen)`.
pub fn get_mocks(offset: usize, maxlen: usize) -> (Vec<u8>, Vec<&'static str>) {
    let mut sigs = Vec::new();
    let mut result = Vec::new();
    let end = offset.saturating_add(maxlen);

    for m in MOCKS {
        if m.offset < offset + result.len() {
            continue;
        }
        if m.offset >= end {
            break;
        }
        if m.offset + m.bytes.len() <= end {
            let pad = m.offset - (offset + result.len());
            result.resize(result.len() + pad, 0);
            result.extend_from_slice(m.bytes);
            sigs.push(m.name);
        }
    }
    (result, sigs)
}

/// Compute and apply a valid TAR header checksum into a 512-byte header buffer if `!tarsum!` is at 0x94.
pub fn fix_tar_checksum_hdr(hdr: &mut [u8]) -> bool {
    const CHECKSUM_O: usize = 0x94;
    const HEADER_S: usize = 512;
    if hdr.len() < HEADER_S {
        return false;
    }
    if &hdr[CHECKSUM_O..CHECKSUM_O + 8] != b"!tarsum!" {
        return false;
    }
    for b in &mut hdr[CHECKSUM_O..CHECKSUM_O + 8] {
        *b = b' ';
    }
    let sum: u32 = hdr[..HEADER_S].iter().map(|&b| b as u32).sum();
    let oct = format!("{:06o}", sum);
    let oct_bytes = oct.as_bytes();
    let len = oct_bytes.len().min(6);
    hdr[CHECKSUM_O..CHECKSUM_O + len].copy_from_slice(&oct_bytes[..len]);
    hdr[CHECKSUM_O + 6] = 0;
    hdr[CHECKSUM_O + 7] = b' ';
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_mocks_matches_python_sigs() {
        let cases: &[(usize, usize, &[u8])] = &[
            (0, 0, b""),
            (0, 1, b""),
            (0, 2, b"\xff\xd8"),
            (0, 3, b"\xff\xd8"),
            (0, 4, b"\xff\xd8\x60\xEA"),
            (1, 2, b""),
            (2, 2, b"\x60\xEA"),
            (1, 3, b"\x00\x60\xEA"),
            (6, 2, b"\x01\x07"),
            (6, 8, b"\x01\x07\x19\x04\x00\x10"),
            (7, 7, b"**ACE**"),
        ];
        for &(off, len, expected) in cases {
            let (got, _) = get_mocks(off, len);
            assert_eq!(got.as_slice(), expected, "case off={} len={}", off, len);
        }
    }
}
