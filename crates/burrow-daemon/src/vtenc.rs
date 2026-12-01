//! H.264 through VideoToolbox, the Mac's own hardware encoder, for a Mac
//! node's displays. It answers the same frames and encodes the OpenH264
//! helper answers on a Linux node, in this process.

use std::ffi::c_void;
use std::io;
use std::ptr::NonNull;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use burrow_display::Rect;
use burrow_display::client::Frame;
use burrow_display::gpu::Format;
use objc2::msg_send;
use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2_core_foundation::{CFRetained, CFString};
use objc2_core_media::{
    CMFormatDescription, CMSampleBuffer, CMTime,
    CMVideoFormatDescriptionGetH264ParameterSetAtIndex, kCMSampleAttachmentKey_NotSync,
    kCMTimeInvalid, kCMVideoCodecType_H264,
};
use objc2_core_video::{
    CVPixelBufferGetBaseAddress, CVPixelBufferGetBytesPerRow, CVPixelBufferLockBaseAddress,
    CVPixelBufferLockFlags, CVPixelBufferPool, CVPixelBufferUnlockBaseAddress,
    kCVPixelBufferHeightKey, kCVPixelBufferPixelFormatTypeKey, kCVPixelBufferWidthKey,
    kCVPixelFormatType_32BGRA,
};
use objc2_foundation::{NSDictionary, NSNumber, NSString};
use objc2_video_toolbox::{
    VTCompressionSession, VTEncodeInfoFlags, VTSessionSetProperty,
    kVTCompressionPropertyKey_AllowFrameReordering, kVTCompressionPropertyKey_AverageBitRate,
    kVTCompressionPropertyKey_ProfileLevel, kVTCompressionPropertyKey_RealTime,
    kVTEncodeFrameOptionKey_ForceKeyFrame, kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel,
    kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder,
};

use crate::h264::Encoded;

const START_CODE: [u8; 4] = [0, 0, 0, 1];

/// One stream's encoder: the frame it reads, and a session for its size.
#[derive(Default)]
pub struct Encoder {
    frame: Option<Arc<Frame>>,
    session: Option<Session>,
    bitrate: u32,
    /// When the first frame was encoded, which timestamps count from.
    epoch: Option<Instant>,
}

impl Encoder {
    /// The frame later encodes read; the first of a new size is a keyframe.
    pub fn set_frame(&mut self, frame: Arc<Frame>) {
        self.frame = Some(frame);
    }

    pub fn encode_frame(&mut self, is_key: bool, bitrate: u32) -> io::Result<Encoded> {
        let frame = self
            .frame
            .clone()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no frame to encode"))?;
        let mode = frame.mode();
        let size = (
            mode.width.next_multiple_of(2),
            mode.height.next_multiple_of(2),
        );
        let mut is_key = is_key;
        if self
            .session
            .as_ref()
            .is_none_or(|session| session.size != size)
        {
            self.session = None;
            self.session = Some(Session::new(size)?);
            self.bitrate = 0;
            is_key = true;
        }
        let session = self.session.as_ref().expect("set above");
        if bitrate != self.bitrate {
            session.set(
                unsafe { kVTCompressionPropertyKey_AverageBitRate },
                &NSNumber::new_u32(bitrate),
            )?;
            self.bitrate = bitrate;
        }
        let at = self.epoch.get_or_insert_with(Instant::now).elapsed();
        session.encode(&frame, is_key, at)
    }
}

/// The slot the output callback fills, boxed so its address outlives every
/// encode.
type Output = Mutex<Option<io::Result<Encoded>>>;

struct Session {
    raw: CFRetained<VTCompressionSession>,
    pool: CFRetained<CVPixelBufferPool>,
    size: (u32, u32),
    output: Box<Output>,
}

// SAFETY: a session and its pool are used by one thread at a time, the
// stream's encoder thread.
unsafe impl Send for Session {}

impl Session {
    fn new((width, height): (u32, u32)) -> io::Result<Self> {
        let output: Box<Output> = Box::default();
        let attributes = dictionary(&[
            (
                unsafe { kCVPixelBufferPixelFormatTypeKey },
                NSNumber::new_u32(kCVPixelFormatType_32BGRA),
            ),
            (unsafe { kCVPixelBufferWidthKey }, NSNumber::new_u32(width)),
            (
                unsafe { kCVPixelBufferHeightKey },
                NSNumber::new_u32(height),
            ),
        ]);
        let specification = dictionary(&[(
            unsafe { kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder },
            NSNumber::new_bool(true),
        )]);
        let mut raw: *mut VTCompressionSession = std::ptr::null_mut();
        let status = unsafe {
            VTCompressionSession::create(
                None,
                width as i32,
                height as i32,
                kCMVideoCodecType_H264,
                Some(cf(&*specification)),
                Some(cf(&*attributes)),
                None,
                Some(output_callback),
                (&*output as *const Output).cast_mut().cast(),
                NonNull::from(&mut raw),
            )
        };
        let raw = NonNull::new(raw)
            .filter(|_| status == 0)
            .ok_or_else(|| failed("creating a VideoToolbox H.264 session", status))?;
        // SAFETY: create returned a session this code owns.
        let raw = unsafe { CFRetained::from_raw(raw) };
        let pool = unsafe { raw.pixel_buffer_pool() }
            .ok_or_else(|| failed("the session's pixel buffers", -1))?;
        let session = Self {
            raw,
            pool,
            size: (width, height),
            output,
        };
        let yes = NSNumber::new_bool(true);
        let no = NSNumber::new_bool(false);
        session.set(unsafe { kVTCompressionPropertyKey_RealTime }, &yes)?;
        session.set(
            unsafe { kVTCompressionPropertyKey_AllowFrameReordering },
            &no,
        )?;
        // SAFETY: a CFString is toll-free bridged to NSString.
        let profile: &NSString = unsafe {
            &*(kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel as *const CFString).cast()
        };
        session.set(unsafe { kVTCompressionPropertyKey_ProfileLevel }, profile)?;
        Ok(session)
    }

    fn set(&self, key: &CFString, value: &AnyObject) -> io::Result<()> {
        let status = unsafe { VTSessionSetProperty(&self.raw, key, Some(cf(value))) };
        match status {
            0 => Ok(()),
            status => Err(failed(&format!("setting {key}"), status)),
        }
    }

    /// Encodes `frame` as shown `at` into the stream, which rate control
    /// spreads the bitrate over.
    fn encode(&self, frame: &Frame, is_key: bool, at: Duration) -> io::Result<Encoded> {
        let mut pixels: *mut objc2_core_video::CVPixelBuffer = std::ptr::null_mut();
        let status = unsafe {
            CVPixelBufferPool::create_pixel_buffer(None, &self.pool, NonNull::from(&mut pixels))
        };
        let pixels = NonNull::new(pixels)
            .filter(|_| status == 0)
            .ok_or_else(|| failed("a pixel buffer", status))?;
        // SAFETY: the pool created a buffer this code owns.
        let pixels = unsafe { CFRetained::from_raw(pixels) };
        copy(frame, &pixels, self.size)?;
        let options = is_key.then(|| {
            dictionary(&[(
                unsafe { kVTEncodeFrameOptionKey_ForceKeyFrame },
                NSNumber::new_bool(true),
            )])
        });
        let mut flags = VTEncodeInfoFlags::empty();
        let status = unsafe {
            self.raw.encode_frame(
                &pixels,
                CMTime::new(at.as_micros() as i64, 1_000_000),
                kCMTimeInvalid,
                options.as_deref().map(cf),
                std::ptr::null_mut(),
                &mut flags,
            )
        };
        if status != 0 {
            return Err(failed("encoding a frame", status));
        }
        let status = unsafe { self.raw.complete_frames(kCMTimeInvalid) };
        if status != 0 {
            return Err(failed("finishing a frame", status));
        }
        self.output.lock().unwrap().take().unwrap_or(Ok(Encoded {
            is_key: false,
            data: Vec::new(),
        }))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // No callback may run once the slot is freed.
        unsafe { self.raw.invalidate() };
    }
}

/// Copies `frame` into `pixels`, BGRA of `size`, an odd edge repeated.
fn copy(
    frame: &Frame,
    pixels: &objc2_core_video::CVPixelBuffer,
    (width, height): (u32, u32),
) -> io::Result<()> {
    let mode = frame.mode();
    let mut raw = Vec::new();
    frame.copy_rect(Rect::new(0, 0, mode.width, mode.height), &mut raw);
    if !matches!(mode.format, Format::B8G8R8A8 | Format::B8G8R8X8) {
        let [r, g, b] = mode.format.rgb_offsets();
        for px in raw.as_chunks_mut::<4>().0 {
            *px = [px[b], px[g], px[r], 0xff];
        }
    }
    let flags = CVPixelBufferLockFlags(0);
    if unsafe { CVPixelBufferLockBaseAddress(pixels, flags) } != 0 {
        return Err(io::Error::other("cannot write a pixel buffer"));
    }
    let base = CVPixelBufferGetBaseAddress(pixels).cast::<u8>();
    let stride = CVPixelBufferGetBytesPerRow(pixels);
    let row = mode.width as usize * 4;
    for y in 0..height as usize {
        let from = &raw[y.min(mode.height as usize - 1) * row..][..row];
        // SAFETY: the locked buffer holds `height` rows of `stride` bytes,
        // each at least `width` pixels.
        let to =
            unsafe { std::slice::from_raw_parts_mut(base.add(y * stride), width as usize * 4) };
        to[..row].copy_from_slice(from);
        if width > mode.width {
            let last: [u8; 4] = from[row - 4..].try_into().expect("four bytes");
            to[row..].copy_from_slice(&last);
        }
    }
    unsafe { CVPixelBufferUnlockBaseAddress(pixels, flags) };
    Ok(())
}

unsafe extern "C-unwind" fn output_callback(
    slot: *mut c_void,
    _frame: *mut c_void,
    status: i32,
    flags: VTEncodeInfoFlags,
    sample: *mut CMSampleBuffer,
) {
    // SAFETY: the slot is the session's boxed output, alive while it is.
    let slot = unsafe { &*slot.cast::<Output>() };
    let encoded = match unsafe { sample.as_ref() } {
        _ if status != 0 => Err(failed("encoding", status)),
        None => Ok(Encoded {
            is_key: false,
            data: Vec::new(),
        }),
        _ if flags.contains(VTEncodeInfoFlags::FrameDropped) => Ok(Encoded {
            is_key: false,
            data: Vec::new(),
        }),
        Some(sample) => annex_b(sample),
    };
    *slot.lock().unwrap() = Some(encoded);
}

/// The sample's access unit in Annex B form, a keyframe led by its SPS and
/// PPS.
fn annex_b(sample: &CMSampleBuffer) -> io::Result<Encoded> {
    let is_key = !is_not_sync(sample);
    let block = unsafe { sample.data_buffer() }
        .ok_or_else(|| io::Error::other("an empty encoded frame"))?;
    let len = unsafe { block.data_length() };
    let mut avcc = vec![0u8; len];
    if len > 0 {
        let status = unsafe {
            block.copy_data_bytes(
                0,
                len,
                NonNull::new(avcc.as_mut_ptr()).expect("non-null").cast(),
            )
        };
        if status != 0 {
            return Err(failed("reading an encoded frame", status));
        }
    }
    let mut data = Vec::with_capacity(len + 64);
    if is_key && let Some(format) = unsafe { sample.format_description() } {
        parameter_sets(&format, &mut data);
    }
    units(&avcc, &mut data)?;
    Ok(Encoded { is_key, data })
}

/// Appends the NAL units of `avcc`, each behind a four-byte length, after
/// start codes instead.
fn units(avcc: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    let mut rest = avcc;
    while let Some((head, tail)) = rest.split_first_chunk::<4>() {
        let len = u32::from_be_bytes(*head) as usize;
        let Some(unit) = tail.get(..len) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a NAL unit runs past its frame",
            ));
        };
        out.extend_from_slice(&START_CODE);
        out.extend_from_slice(unit);
        rest = &tail[len..];
    }
    Ok(())
}

/// Appends the format's SPS and PPS, each after a start code.
fn parameter_sets(format: &CMFormatDescription, out: &mut Vec<u8>) {
    let mut count = 0usize;
    let status = unsafe {
        CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
            format,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut count,
            std::ptr::null_mut(),
        )
    };
    if status != 0 {
        return;
    }
    for index in 0..count {
        let mut set: *const u8 = std::ptr::null();
        let mut len = 0usize;
        let status = unsafe {
            CMVideoFormatDescriptionGetH264ParameterSetAtIndex(
                format,
                index,
                &mut set,
                &mut len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if status == 0 && !set.is_null() {
            out.extend_from_slice(&START_CODE);
            // SAFETY: the format holds `len` bytes at `set` while retained.
            out.extend_from_slice(unsafe { std::slice::from_raw_parts(set, len) });
        }
    }
}

/// Whether the sample is marked as not a sync sample, which a keyframe is.
fn is_not_sync(sample: &CMSampleBuffer) -> bool {
    let Some(attachments) = (unsafe { sample.sample_attachments_array(false) }) else {
        return false;
    };
    // SAFETY: a CFArray of CFDictionary is toll-free bridged to NSArray of
    // NSDictionary, and a CFString key to NSString.
    unsafe {
        let array: *const AnyObject =
            (&*attachments as *const objc2_core_foundation::CFArray).cast();
        let first: Option<Retained<AnyObject>> = msg_send![&*array, firstObject];
        let Some(first) = first else {
            return false;
        };
        let key: *const AnyObject = (kCMSampleAttachmentKey_NotSync as *const CFString).cast();
        let value: Option<Retained<AnyObject>> = msg_send![&*first, objectForKey: &*key];
        value.is_some_and(|value| {
            let is: bool = msg_send![&*value, boolValue];
            is
        })
    }
}

/// An NSDictionary of CFString keys, to hand over as a CFDictionary.
fn dictionary(
    entries: &[(&CFString, Retained<NSNumber>)],
) -> Retained<NSDictionary<NSString, NSNumber>> {
    // SAFETY: a CFString is toll-free bridged to NSString.
    let keys: Vec<&NSString> = entries
        .iter()
        .map(|(key, _)| unsafe { &*(*key as *const CFString).cast::<NSString>() })
        .collect();
    let values: Vec<&NSNumber> = entries.iter().map(|(_, value)| &**value).collect();
    NSDictionary::from_slices(&keys, &values)
}

/// A Foundation object as the Core Foundation type it is bridged to.
fn cf<T: objc2::Message + ?Sized, U>(object: &T) -> &U {
    // SAFETY: only called with toll-free bridged pairs.
    unsafe { &*(object as *const T).cast::<U>() }
}

fn failed(what: &str, status: i32) -> io::Error {
    io::Error::other(format!("VideoToolbox: {what} failed ({status})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefixed_units_get_start_codes() {
        let mut out = Vec::new();
        units(&[0, 0, 0, 2, 0x65, 0xaa, 0, 0, 0, 1, 0x41], &mut out).unwrap();
        assert_eq!(out, [0, 0, 0, 1, 0x65, 0xaa, 0, 0, 0, 1, 0x41]);
        assert!(units(&[0, 0, 0, 9, 0x65], &mut Vec::new()).is_err());
    }
}
