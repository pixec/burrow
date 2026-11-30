//! A fragmented MP4 writer for one H.264 track, enough for a display
//! recording. The header goes out with the first keyframe, whose SPS and PPS
//! it carries, and each fragment holds the samples since the last, so a file
//! cut short still plays up to its last fragment. Times are milliseconds.

/// Samples gathered before a fragment is written.
const FRAGMENT_SAMPLES: usize = 30;

pub struct Writer {
    width: u32,
    height: u32,
    sequence: u32,
    /// Where the next fragment's samples start, in milliseconds.
    base: u64,
    pending: Vec<Sample>,
    /// The last sample, held until the next one tells its duration.
    last: Option<(u64, Sample)>,
    has_header: bool,
}

struct Sample {
    is_key: bool,
    duration: u32,
    data: Vec<u8>,
}

impl Writer {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            sequence: 0,
            base: 0,
            pending: Vec::new(),
            last: None,
            has_header: false,
        }
    }

    /// Takes one access unit in Annex B form shown at `at_ms`, and returns the
    /// bytes to append to the file, often none. Frames before the first
    /// keyframe are dropped.
    pub fn push(&mut self, at_ms: u64, is_key: bool, annex_b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.has_header {
            if !is_key {
                return out;
            }
            let units = nal_units(annex_b);
            let (Some(sps), Some(pps)) = (
                units.iter().find(|u| u[0] & 0x1f == 7),
                units.iter().find(|u| u[0] & 0x1f == 8),
            ) else {
                return out;
            };
            out.extend(self.header(sps, pps));
            self.has_header = true;
            self.base = at_ms;
        }
        if let Some((at, mut sample)) = self.last.take() {
            sample.duration = at_ms.saturating_sub(at).clamp(1, u64::from(u32::MAX)) as u32;
            if sample.is_key && !self.pending.is_empty() || self.pending.len() >= FRAGMENT_SAMPLES {
                out.extend(self.fragment());
            }
            self.pending.push(sample);
        }
        let mut data = Vec::with_capacity(annex_b.len() + 16);
        for unit in nal_units(annex_b) {
            data.extend_from_slice(&(unit.len() as u32).to_be_bytes());
            data.extend_from_slice(unit);
        }
        self.last = Some((
            at_ms,
            Sample {
                is_key,
                duration: 0,
                data,
            },
        ));
        out
    }

    /// Ends the recording at `at_ms`, returning the last bytes to append.
    pub fn finish(&mut self, at_ms: u64) -> Vec<u8> {
        if let Some((at, mut sample)) = self.last.take() {
            sample.duration = at_ms.saturating_sub(at).clamp(1, u64::from(u32::MAX)) as u32;
            self.pending.push(sample);
        }
        self.fragment()
    }

    fn header(&self, sps: &[u8], pps: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        boxed(&mut out, b"ftyp", |b| {
            b.extend_from_slice(b"isom");
            b.extend_from_slice(&0x200u32.to_be_bytes());
            for brand in [b"isom", b"iso6", b"avc1", b"mp41"] {
                b.extend_from_slice(brand);
            }
        });
        boxed(&mut out, b"moov", |b| {
            full(b, b"mvhd", 0, |b| {
                b.extend_from_slice(&[0; 8]);
                b.extend_from_slice(&1000u32.to_be_bytes());
                b.extend_from_slice(&0u32.to_be_bytes());
                b.extend_from_slice(&0x0001_0000u32.to_be_bytes());
                b.extend_from_slice(&0x0100u16.to_be_bytes());
                b.extend_from_slice(&[0; 10]);
                matrix(b);
                b.extend_from_slice(&[0; 24]);
                b.extend_from_slice(&2u32.to_be_bytes());
            });
            boxed(b, b"trak", |b| {
                full(b, b"tkhd", 3, |b| {
                    b.extend_from_slice(&[0; 8]);
                    b.extend_from_slice(&1u32.to_be_bytes());
                    b.extend_from_slice(&[0; 4]);
                    b.extend_from_slice(&0u32.to_be_bytes());
                    b.extend_from_slice(&[0; 16]);
                    matrix(b);
                    b.extend_from_slice(&(self.width << 16).to_be_bytes());
                    b.extend_from_slice(&(self.height << 16).to_be_bytes());
                });
                boxed(b, b"mdia", |b| {
                    full(b, b"mdhd", 0, |b| {
                        b.extend_from_slice(&[0; 8]);
                        b.extend_from_slice(&1000u32.to_be_bytes());
                        b.extend_from_slice(&0u32.to_be_bytes());
                        // "und"
                        b.extend_from_slice(&0x55c4u16.to_be_bytes());
                        b.extend_from_slice(&[0; 2]);
                    });
                    full(b, b"hdlr", 0, |b| {
                        b.extend_from_slice(&[0; 4]);
                        b.extend_from_slice(b"vide");
                        b.extend_from_slice(&[0; 12]);
                        b.extend_from_slice(b"Burrow display\0");
                    });
                    boxed(b, b"minf", |b| {
                        full(b, b"vmhd", 1, |b| b.extend_from_slice(&[0; 8]));
                        boxed(b, b"dinf", |b| {
                            full(b, b"dref", 0, |b| {
                                b.extend_from_slice(&1u32.to_be_bytes());
                                full(b, b"url ", 1, |_| {});
                            });
                        });
                        boxed(b, b"stbl", |b| {
                            full(b, b"stsd", 0, |b| {
                                b.extend_from_slice(&1u32.to_be_bytes());
                                self.avc1(b, sps, pps);
                            });
                            for kind in [b"stts", b"stsc", b"stco"] {
                                full(b, kind, 0, |b| b.extend_from_slice(&[0; 4]));
                            }
                            full(b, b"stsz", 0, |b| b.extend_from_slice(&[0; 8]));
                        });
                    });
                });
            });
            boxed(b, b"mvex", |b| {
                full(b, b"trex", 0, |b| {
                    b.extend_from_slice(&1u32.to_be_bytes());
                    b.extend_from_slice(&1u32.to_be_bytes());
                    b.extend_from_slice(&[0; 12]);
                });
            });
        });
        out
    }

    fn avc1(&self, b: &mut Vec<u8>, sps: &[u8], pps: &[u8]) {
        boxed(b, b"avc1", |b| {
            b.extend_from_slice(&[0; 6]);
            b.extend_from_slice(&1u16.to_be_bytes());
            b.extend_from_slice(&[0; 16]);
            b.extend_from_slice(&(self.width as u16).to_be_bytes());
            b.extend_from_slice(&(self.height as u16).to_be_bytes());
            b.extend_from_slice(&0x0048_0000u32.to_be_bytes());
            b.extend_from_slice(&0x0048_0000u32.to_be_bytes());
            b.extend_from_slice(&[0; 4]);
            b.extend_from_slice(&1u16.to_be_bytes());
            b.extend_from_slice(&[0; 32]);
            b.extend_from_slice(&0x0018u16.to_be_bytes());
            b.extend_from_slice(&(-1i16).to_be_bytes());
            boxed(b, b"avcC", |b| {
                b.extend_from_slice(&[1, sps[1], sps[2], sps[3], 0xff, 0xe1]);
                b.extend_from_slice(&(sps.len() as u16).to_be_bytes());
                b.extend_from_slice(sps);
                b.push(1);
                b.extend_from_slice(&(pps.len() as u16).to_be_bytes());
                b.extend_from_slice(pps);
                // High profiles add their chroma format and bit depths:
                // 4:2:0 at eight bits.
                if matches!(sps[1], 100 | 110 | 122 | 144) {
                    b.extend_from_slice(&[0xfd, 0xf8, 0xf8, 0]);
                }
            });
        });
    }

    fn fragment(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.pending.is_empty() {
            return out;
        }
        let samples = std::mem::take(&mut self.pending);
        self.sequence += 1;
        let mut data_offset_at = 0;
        boxed(&mut out, b"moof", |b| {
            full(b, b"mfhd", 0, |b| {
                b.extend_from_slice(&self.sequence.to_be_bytes())
            });
            boxed(b, b"traf", |b| {
                // default-base-is-moof
                full(b, b"tfhd", 0x02_0000, |b| {
                    b.extend_from_slice(&1u32.to_be_bytes())
                });
                full(b, b"tfdt", 1 << 24, |b| {
                    b.extend_from_slice(&self.base.to_be_bytes())
                });
                // data offset, and each sample's duration, size and flags
                full(b, b"trun", 0x0701, |b| {
                    b.extend_from_slice(&(samples.len() as u32).to_be_bytes());
                    data_offset_at = b.len();
                    b.extend_from_slice(&[0; 4]);
                    for sample in &samples {
                        b.extend_from_slice(&sample.duration.to_be_bytes());
                        b.extend_from_slice(&(sample.data.len() as u32).to_be_bytes());
                        let flags: u32 = match sample.is_key {
                            true => 0x0200_0000,
                            false => 0x0101_0000,
                        };
                        b.extend_from_slice(&flags.to_be_bytes());
                    }
                });
            });
        });
        // From the moof's first byte to the first sample, past the mdat's
        // header.
        let data_offset = (out.len() + 8) as u32;
        out[data_offset_at..data_offset_at + 4].copy_from_slice(&data_offset.to_be_bytes());
        let len: usize = samples.iter().map(|s| s.data.len()).sum();
        out.extend_from_slice(&((len + 8) as u32).to_be_bytes());
        out.extend_from_slice(b"mdat");
        for sample in &samples {
            out.extend_from_slice(&sample.data);
            self.base += u64::from(sample.duration);
        }
        out
    }
}

fn boxed(out: &mut Vec<u8>, kind: &[u8; 4], body: impl FnOnce(&mut Vec<u8>)) {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(kind);
    body(out);
    let len = (out.len() - start) as u32;
    out[start..start + 4].copy_from_slice(&len.to_be_bytes());
}

/// A full box: a version byte and 24 bits of flags lead its body.
fn full(out: &mut Vec<u8>, kind: &[u8; 4], version_flags: u32, body: impl FnOnce(&mut Vec<u8>)) {
    boxed(out, kind, |b| {
        b.extend_from_slice(&version_flags.to_be_bytes());
        body(b);
    });
}

fn matrix(out: &mut Vec<u8>) {
    for value in [0x0001_0000u32, 0, 0, 0, 0x0001_0000, 0, 0, 0, 0x4000_0000] {
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// The NAL units of an Annex B stream, without their start codes.
pub fn nal_units(stream: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut i = 0;
    while i + 3 <= stream.len() {
        if stream[i..i + 3] == [0, 0, 1] {
            starts.push(i + 3);
            i += 3;
        } else {
            i += 1;
        }
    }
    starts
        .iter()
        .enumerate()
        .map(|(n, &start)| {
            let mut end = starts.get(n + 1).map_or(stream.len(), |next| next - 3);
            while end > start && stream[end - 1] == 0 {
                end -= 1;
            }
            &stream[start..end]
        })
        .filter(|unit| !unit.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPS: [u8; 8] = [0x67, 0x42, 0xc0, 0x1f, 0xda, 0x01, 0x40, 0x16];
    const PPS: [u8; 4] = [0x68, 0xce, 0x3c, 0x80];

    fn key() -> Vec<u8> {
        let mut au = vec![0, 0, 0, 1];
        au.extend_from_slice(&SPS);
        au.extend_from_slice(&[0, 0, 0, 1]);
        au.extend_from_slice(&PPS);
        au.extend_from_slice(&[0, 0, 1, 0x65, 0x88, 0x84, 0x00]);
        au
    }

    /// The top-level boxes of `file`, by type and size.
    fn boxes(file: &[u8]) -> Vec<(String, usize)> {
        let mut out = Vec::new();
        let mut at = 0;
        while at + 8 <= file.len() {
            let len = u32::from_be_bytes(file[at..at + 4].try_into().unwrap()) as usize;
            out.push((
                String::from_utf8_lossy(&file[at + 4..at + 8]).into_owned(),
                len,
            ));
            at += len;
        }
        assert_eq!(at, file.len());
        out
    }

    #[test]
    fn annex_b_splits_into_units() {
        let key = key();
        let units = nal_units(&key);
        assert_eq!(units, [&SPS[..], &PPS[..], &[0x65, 0x88, 0x84][..]]);
    }

    #[test]
    fn a_recording_is_a_header_then_fragments() {
        let mut writer = Writer::new(1280, 800);
        assert!(writer.push(0, false, &[0, 0, 1, 0x41, 1]).is_empty());
        let mut file = writer.push(10, true, &key());
        for i in 1..40u64 {
            file.extend(writer.push(10 + i * 33, false, &[0, 0, 1, 0x41, i as u8]));
        }
        file.extend(writer.finish(10 + 40 * 33));
        let kinds: Vec<String> = boxes(&file).into_iter().map(|(k, _)| k).collect();
        assert_eq!(kinds, ["ftyp", "moov", "moof", "mdat", "moof", "mdat"]);

        // The first fragment's trun points at the first sample, which is the
        // keyframe's units with length prefixes.
        let moof = boxes(&file)[..2].iter().map(|(_, len)| len).sum::<usize>();
        let trun = moof + file[moof..].windows(4).position(|w| w == b"trun").unwrap() - 4;
        let offset = u32::from_be_bytes(file[trun + 16..trun + 20].try_into().unwrap()) as usize;
        assert_eq!(&file[moof + offset..moof + offset + 4], &8u32.to_be_bytes());
        assert_eq!(&file[moof + offset + 4..moof + offset + 12], &SPS);
    }
}
