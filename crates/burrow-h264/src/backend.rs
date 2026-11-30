/// One picture as I420 at even dimensions: strides are `width` and `width / 2`.
pub struct Planes<'a> {
    pub width: usize,
    pub height: usize,
    pub y: &'a [u8],
    pub u: &'a [u8],
    pub v: &'a [u8],
}

pub struct Encoded {
    pub is_key: bool,
    /// Annex B; empty when rate control skipped the frame.
    pub data: Vec<u8>,
}

pub trait Backend {
    fn name(&self) -> &'static str;
    /// Encodes one picture at `at_ms`, an IDR when `is_key` or the size changed.
    fn encode(
        &mut self,
        planes: &Planes,
        at_ms: i64,
        is_key: bool,
        bitrate: u32,
    ) -> std::io::Result<Encoded>;
}
