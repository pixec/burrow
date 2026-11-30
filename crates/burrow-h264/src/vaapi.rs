//! H.264 through VA-API on a DRM render node, for Intel (iHD) and AMD
//! (radeonsi). libva is loaded at run time. One NV12 input surface and two
//! reconstructed surfaces: every P frame refers to the one before it, there
//! are no B-frames, and an IDR comes only on request.

use std::ffi::{CStr, c_int};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

use libloading::Library;

use crate::backend::{Backend, Encoded, Planes};
use crate::va_sys::{self as va, Functions, Id, PictureH264, Zeroed};

const LEVEL_IDC: u8 = 51;
const LOG2_MAX_FRAME_NUM: u32 = 8;
/// The GOP the driver budgets for; keyframes still come only on request.
const INTRA_PERIOD: u32 = u16::MAX as u32;
const FRAME_RATE: u32 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    ConstrainedBaseline,
    Main,
    High,
}

impl Profile {
    const PREFERRED: [Profile; 3] = [Profile::ConstrainedBaseline, Profile::Main, Profile::High];

    fn va(self) -> c_int {
        match self {
            Profile::ConstrainedBaseline => va::PROFILE_H264_CONSTRAINED_BASELINE,
            Profile::Main => va::PROFILE_H264_MAIN,
            Profile::High => va::PROFILE_H264_HIGH,
        }
    }

    /// profile_idc and the constraint_set flags byte.
    fn idc(self) -> (u8, u8) {
        match self {
            Profile::ConstrainedBaseline => (66, 0xc0),
            Profile::Main => (77, 0x40),
            Profile::High => (100, 0),
        }
    }

    fn cabac(self) -> bool {
        self != Profile::ConstrainedBaseline
    }
}

/// The first preferred profile with an encode entrypoint, full power first.
fn choose(entrypoints: impl Fn(Profile) -> Vec<c_int>) -> Option<(Profile, c_int)> {
    Profile::PREFERRED.into_iter().find_map(|profile| {
        let offered = entrypoints(profile);
        [va::ENTRYPOINT_ENC_SLICE, va::ENTRYPOINT_ENC_SLICE_LP]
            .into_iter()
            .find(|e| offered.contains(e))
            .map(|e| (profile, e))
    })
}

fn render_nodes() -> impl Iterator<Item = PathBuf> {
    (128..=191).map(|n| PathBuf::from(format!("/dev/dri/renderD{n}")))
}

struct Libva {
    f: Functions,
    _drm: Library,
    _va: Library,
}

impl Libva {
    fn load() -> io::Result<Self> {
        let open = |name: &str| {
            // SAFETY: libva's initialisers have no preconditions.
            unsafe { Library::new(name) }.map_err(|err| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{name} did not load: {err}"),
                )
            })
        };
        let lib = open("libva.so.2")?;
        let drm = open("libva-drm.so.2")?;
        Ok(Self {
            f: Functions::load(&lib, &drm)?,
            _drm: drm,
            _va: lib,
        })
    }

    fn check(&self, what: &str, status: va::Status) -> io::Result<()> {
        if status == va::STATUS_SUCCESS {
            return Ok(());
        }
        // SAFETY: vaErrorStr returns a static string for any status.
        let why = unsafe { CStr::from_ptr((self.f.vaErrorStr)(status)) };
        Err(io::Error::other(format!(
            "VA-API {what} failed: {} ({status})",
            why.to_string_lossy()
        )))
    }
}

/// An initialised display on an open render node.
struct Device {
    dpy: va::Display,
    terminate: unsafe extern "C" fn(va::Display) -> va::Status,
    _fd: OwnedFd,
}

impl Drop for Device {
    fn drop(&mut self) {
        // SAFETY: `dpy` came from vaGetDisplayDRM and is terminated once.
        unsafe { (self.terminate)(self.dpy) };
    }
}

/// How a render node's driver encodes.
struct Setup {
    config: Id,
    profile: Profile,
    /// Whether the driver takes the SPS and PPS written here, with the VUI.
    packed: bool,
}

pub struct Vaapi {
    session: Option<Session>,
    setup: Setup,
    bitrate: u32,
    /// Frames since the last IDR.
    frames: u32,
    idr_pic_id: u16,
    device: Device,
    lib: Libva,
}

/// What depends on the picture size.
struct Session {
    width: usize,
    height: usize,
    context: Id,
    /// The input, then the two reconstructed pictures.
    surfaces: [Id; 3],
    image: va::Image,
    coded: Id,
    /// Which reconstructed surface the next picture writes.
    current: usize,
}

impl Session {
    fn mbs(&self) -> (usize, usize) {
        (self.width.div_ceil(16), self.height.div_ceil(16))
    }

    /// The surface size, whole macroblocks.
    fn aligned(&self) -> (u32, u32) {
        let (w, h) = self.mbs();
        ((w * 16) as u32, (h * 16) as u32)
    }
}

impl Vaapi {
    /// Opens `device`, or the first render node that encodes H.264.
    pub fn open(device: Option<&Path>) -> io::Result<Vaapi> {
        let lib = Libva::load()?;
        let (device, setup) = match device {
            Some(path) => open_device(&lib, path)
                .map_err(|err| io::Error::new(err.kind(), format!("{}: {err}", path.display())))?,
            None => probe(&lib)?,
        };
        Ok(Vaapi {
            session: None,
            setup,
            bitrate: 0,
            frames: 0,
            idr_pic_id: 0,
            device,
            lib,
        })
    }

    fn start(&self, width: usize, height: usize) -> io::Result<Session> {
        let mut image = va::Image::zeroed();
        image.image_id = va::INVALID_ID;
        let mut session = Session {
            width,
            height,
            context: va::INVALID_ID,
            surfaces: [va::INVALID_ID; 3],
            image,
            coded: va::INVALID_ID,
            current: 0,
        };
        match self.build(&mut session) {
            Ok(()) => Ok(session),
            Err(err) => {
                self.destroy(&session);
                Err(err)
            }
        }
    }

    fn build(&self, s: &mut Session) -> io::Result<()> {
        let (lib, f, dpy) = (&self.lib, &self.lib.f, self.device.dpy);
        let (w, h) = s.aligned();
        let mut format = va::ImageFormat {
            fourcc: va::FOURCC_NV12,
            byte_order: va::LSB_FIRST,
            bits_per_pixel: 12,
            depth: 0,
            red_mask: 0,
            green_mask: 0,
            blue_mask: 0,
            alpha_mask: 0,
            va_reserved: [0; 4],
        };
        // SAFETY: each call gets the live display and out-pointers into `s`,
        // whose objects `destroy` releases.
        unsafe {
            lib.check(
                "surface creation",
                (f.vaCreateSurfaces)(
                    dpy,
                    va::RT_FORMAT_YUV420,
                    w,
                    h,
                    s.surfaces.as_mut_ptr(),
                    3,
                    null_mut(),
                    0,
                ),
            )?;
            lib.check(
                "context creation",
                (f.vaCreateContext)(
                    dpy,
                    self.setup.config,
                    w as c_int,
                    h as c_int,
                    va::PROGRESSIVE,
                    s.surfaces.as_mut_ptr(),
                    3,
                    &mut s.context,
                ),
            )?;
            lib.check(
                "coded buffer creation",
                (f.vaCreateBuffer)(
                    dpy,
                    s.context,
                    va::ENC_CODED_BUFFER,
                    w * h * 3 / 2 + (1 << 16),
                    1,
                    null_mut(),
                    &mut s.coded,
                ),
            )?;
            lib.check(
                "image creation",
                (f.vaCreateImage)(dpy, &mut format, w as c_int, h as c_int, &mut s.image),
            )?;
        }
        // Mid grey, so the padding past the picture costs nothing to encode.
        self.with_image(s, |data| {
            data.fill(128);
            Ok(())
        })
    }

    fn destroy(&self, s: &Session) {
        let (f, dpy) = (&self.lib.f, self.device.dpy);
        let mut surfaces = s.surfaces;
        // SAFETY: each object was made for this session and is released once.
        unsafe {
            if s.image.image_id != va::INVALID_ID {
                (f.vaDestroyImage)(dpy, s.image.image_id);
            }
            if s.coded != va::INVALID_ID {
                (f.vaDestroyBuffer)(dpy, s.coded);
            }
            if s.context != va::INVALID_ID {
                (f.vaDestroyContext)(dpy, s.context);
            }
            if surfaces[0] != va::INVALID_ID {
                (f.vaDestroySurfaces)(dpy, surfaces.as_mut_ptr(), 3);
            }
        }
    }

    /// Runs `write` on the image's mapped bytes.
    fn with_image(
        &self,
        s: &Session,
        write: impl FnOnce(&mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let (f, dpy) = (&self.lib.f, self.device.dpy);
        let mut ptr = null_mut();
        // SAFETY: the image buffer is live; mapping it yields `data_size`
        // bytes that stay valid until the unmap.
        unsafe {
            self.lib
                .check("image mapping", (f.vaMapBuffer)(dpy, s.image.buf, &mut ptr))?;
            let data = std::slice::from_raw_parts_mut(ptr.cast::<u8>(), s.image.data_size as usize);
            let written = write(data);
            let unmapped = (f.vaUnmapBuffer)(dpy, s.image.buf);
            written?;
            self.lib.check("image unmapping", unmapped)
        }
    }

    fn buffer<T>(&self, s: &Session, kind: c_int, value: &T) -> io::Result<Id> {
        // SAFETY: the bytes of a live `T`.
        let bytes =
            unsafe { std::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) };
        self.bytes(s, kind, bytes)
    }

    fn bytes(&self, s: &Session, kind: c_int, data: &[u8]) -> io::Result<Id> {
        let mut id = va::INVALID_ID;
        // SAFETY: the driver copies `data` into a new buffer of the context.
        let status = unsafe {
            (self.lib.f.vaCreateBuffer)(
                self.device.dpy,
                s.context,
                kind,
                data.len() as u32,
                1,
                data.as_ptr().cast_mut().cast(),
                &mut id,
            )
        };
        self.lib.check("parameter buffer creation", status)?;
        Ok(id)
    }

    fn encode_on(
        &mut self,
        s: &mut Session,
        planes: &Planes,
        key: bool,
        reset: bool,
    ) -> io::Result<Vec<u8>> {
        let image = &s.image;
        let (luma, chroma) = (
            (image.offsets[0] as usize, image.pitches[0] as usize),
            (image.offsets[1] as usize, image.pitches[1] as usize),
        );
        self.with_image(s, |data| write_nv12(planes, data, luma, chroma))?;
        let (f, dpy) = (&self.lib.f, self.device.dpy);
        let (w, h) = s.aligned();
        // SAFETY: the image and input surface are this session's, and the
        // image covers the whole surface.
        let put =
            unsafe { (f.vaPutImage)(dpy, s.surfaces[0], s.image.image_id, 0, 0, w, h, 0, 0, w, h) };
        self.lib.check("image upload", put)?;
        if key {
            self.frames = 0;
        }
        let mut buffers = Vec::with_capacity(10);
        let rendered = self.render(s, &mut buffers, key, reset);
        for id in buffers {
            // SAFETY: a parameter buffer made for this picture, released once.
            unsafe { (f.vaDestroyBuffer)(dpy, id) };
        }
        rendered?;
        let data = self.read_coded(s)?;
        self.frames = self.frames.wrapping_add(1);
        s.current ^= 1;
        if key {
            self.idr_pic_id = self.idr_pic_id.wrapping_add(1);
        }
        Ok(data)
    }

    /// Submits the picture in the input surface, collecting the parameter
    /// buffers it makes into `buffers`.
    fn render(&self, s: &Session, buffers: &mut Vec<Id>, key: bool, reset: bool) -> io::Result<()> {
        let (f, dpy) = (&self.lib.f, self.device.dpy);
        let profile = self.setup.profile;
        let (mbw, mbh) = s.mbs();
        let frame_num = self.frames % (1 << LOG2_MAX_FRAME_NUM);
        let poc = self.frames.wrapping_mul(2) as i32;
        let reference = PictureH264 {
            picture_id: s.surfaces[2 - s.current],
            frame_idx: frame_num.wrapping_sub(1) % (1 << LOG2_MAX_FRAME_NUM),
            flags: va::PICTURE_H264_SHORT_TERM_REFERENCE,
            top_field_order_cnt: poc.wrapping_sub(2),
            bottom_field_order_cnt: poc.wrapping_sub(2),
            va_reserved: [0; 4],
        };

        if key {
            let mut seq = va::SequenceH264::zeroed();
            seq.level_idc = LEVEL_IDC;
            seq.intra_period = INTRA_PERIOD;
            seq.intra_idr_period = INTRA_PERIOD;
            seq.ip_period = 1;
            seq.bits_per_second = self.bitrate;
            seq.max_num_ref_frames = 1;
            seq.picture_width_in_mbs = mbw as u16;
            seq.picture_height_in_mbs = mbh as u16;
            // chroma_format_idc 1, frame_mbs_only_flag, direct_8x8_inference_flag,
            // log2_max_frame_num_minus4, pic_order_cnt_type 2.
            seq.seq_fields = 1 | 1 << 2 | 1 << 5 | (LOG2_MAX_FRAME_NUM - 4) << 6 | 2 << 10;
            let (right, bottom) = crop(s.width, s.height);
            seq.frame_cropping_flag = u8::from(right + bottom > 0);
            seq.frame_crop_right_offset = right;
            seq.frame_crop_bottom_offset = bottom;
            seq.vui_parameters_present_flag = 1;
            // bitstream_restriction_flag, log2_max_mv_length 15 both ways,
            // motion_vectors_over_pic_boundaries_flag.
            seq.vui_fields = 1 << 2 | 15 << 3 | 15 << 8 | 1 << 15;
            buffers.push(self.buffer(s, va::ENC_SEQUENCE_PARAMETER_BUFFER, &seq)?);
        }

        let mut rc = va::RateControl::zeroed();
        rc.bits_per_second = self.bitrate;
        rc.target_percentage = 100;
        rc.window_size = 500;
        // reset when the bitrate changed, and disable_frame_skip.
        rc.rc_flags = u32::from(reset) | 1 << 1;
        let mut rate = va::FrameRate::zeroed();
        rate.framerate = FRAME_RATE;
        let mut hrd = va::Hrd::zeroed();
        hrd.buffer_size = self.bitrate / 2;
        hrd.initial_buffer_fullness = hrd.buffer_size;
        let misc = va::ENC_MISC_PARAMETER_BUFFER;
        buffers.push(self.buffer(
            s,
            misc,
            &va::Misc {
                kind: va::MISC_RATE_CONTROL,
                data: rc,
            },
        )?);
        buffers.push(self.buffer(
            s,
            misc,
            &va::Misc {
                kind: va::MISC_FRAME_RATE,
                data: rate,
            },
        )?);
        buffers.push(self.buffer(
            s,
            misc,
            &va::Misc {
                kind: va::MISC_HRD,
                data: hrd,
            },
        )?);

        let mut pic = va::PictureParameterH264::zeroed();
        pic.curr_pic = PictureH264 {
            picture_id: s.surfaces[1 + s.current],
            frame_idx: frame_num,
            flags: 0,
            top_field_order_cnt: poc,
            bottom_field_order_cnt: poc,
            va_reserved: [0; 4],
        };
        pic.reference_frames = [PictureH264::INVALID; 16];
        if !key {
            pic.reference_frames[0] = reference;
        }
        pic.coded_buf = s.coded;
        pic.frame_num = frame_num as u16;
        pic.pic_init_qp = 26;
        // idr_pic_flag, reference_pic_flag 1, entropy_coding_mode_flag,
        // deblocking_filter_control_present_flag.
        pic.pic_fields = u32::from(key) | 1 << 1 | u32::from(profile.cabac()) << 3 | 1 << 9;
        buffers.push(self.buffer(s, va::ENC_PICTURE_PARAMETER_BUFFER, &pic)?);

        if key && self.setup.packed {
            for (kind, nal) in [
                (va::PACKED_HEADER_SEQUENCE, sps(profile, s.width, s.height)),
                (va::PACKED_HEADER_PICTURE, pps(profile)),
            ] {
                let param = va::PackedHeaderParameter {
                    kind,
                    bit_length: (nal.len() * 8) as u32,
                    has_emulation_bytes: 1,
                    va_reserved: [0; 4],
                };
                buffers.push(self.buffer(s, va::ENC_PACKED_HEADER_PARAMETER_BUFFER, &param)?);
                buffers.push(self.bytes(s, va::ENC_PACKED_HEADER_DATA_BUFFER, &nal)?);
            }
        }

        let mut slice = va::SliceH264::zeroed();
        slice.num_macroblocks = (mbw * mbh) as u32;
        slice.macroblock_info = va::INVALID_ID;
        slice.slice_type = if key { 2 } else { 0 };
        slice.idr_pic_id = self.idr_pic_id;
        slice.ref_pic_list0 = [PictureH264::INVALID; 32];
        slice.ref_pic_list1 = [PictureH264::INVALID; 32];
        if !key {
            slice.ref_pic_list0[0] = reference;
        }
        buffers.push(self.buffer(s, va::ENC_SLICE_PARAMETER_BUFFER, &slice)?);

        // SAFETY: the context, input surface and buffers are this session's.
        unsafe {
            self.lib.check(
                "picture start",
                (f.vaBeginPicture)(dpy, s.context, s.surfaces[0]),
            )?;
            let rendered =
                (f.vaRenderPicture)(dpy, s.context, buffers.as_mut_ptr(), buffers.len() as c_int);
            let ended = (f.vaEndPicture)(dpy, s.context);
            self.lib.check("picture submission", rendered)?;
            self.lib.check("picture end", ended)
        }
    }

    fn read_coded(&self, s: &Session) -> io::Result<Vec<u8>> {
        let (f, dpy) = (&self.lib.f, self.device.dpy);
        let mut ptr = null_mut();
        let mut data = Vec::new();
        // SAFETY: once the input surface is synced the coded buffer holds the
        // picture, a list of segments valid until the unmap.
        unsafe {
            self.lib
                .check("encode", (f.vaSyncSurface)(dpy, s.surfaces[0]))?;
            self.lib.check(
                "coded buffer mapping",
                (f.vaMapBuffer)(dpy, s.coded, &mut ptr),
            )?;
            let mut segment = ptr.cast::<va::CodedBufferSegment>().cast_const();
            while let Some(seg) = segment.as_ref() {
                if seg.size > 0 {
                    data.extend_from_slice(std::slice::from_raw_parts(
                        seg.buf.cast::<u8>(),
                        seg.size as usize,
                    ));
                }
                segment = seg.next.cast();
            }
            self.lib
                .check("coded buffer unmapping", (f.vaUnmapBuffer)(dpy, s.coded))?;
        }
        Ok(data)
    }
}

impl Backend for Vaapi {
    fn name(&self) -> &'static str {
        "VA-API"
    }

    fn encode(
        &mut self,
        planes: &Planes,
        _at_ms: i64,
        is_key: bool,
        bitrate: u32,
    ) -> io::Result<Encoded> {
        let size = (planes.width, planes.height);
        let (mut session, restarted) = match self.session.take() {
            Some(s) if (s.width, s.height) == size => (s, false),
            old => {
                if let Some(old) = old {
                    self.destroy(&old);
                }
                (self.start(planes.width, planes.height)?, true)
            }
        };
        let key = is_key || restarted;
        let reset = bitrate != self.bitrate;
        self.bitrate = bitrate;
        let encoded = self.encode_on(&mut session, planes, key, reset);
        self.session = Some(session);
        Ok(Encoded {
            is_key: key,
            data: encoded?,
        })
    }
}

impl Drop for Vaapi {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            self.destroy(&session);
        }
        // SAFETY: the config is ours, destroyed once and before the display.
        unsafe { (self.lib.f.vaDestroyConfig)(self.device.dpy, self.setup.config) };
    }
}

fn probe(lib: &Libva) -> io::Result<(Device, Setup)> {
    let mut errors = Vec::new();
    for path in render_nodes().filter(|path| path.exists()) {
        match open_device(lib, &path) {
            Ok(found) => return Ok(found),
            Err(err) => errors.push(format!("{}: {err}", path.display())),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        match errors.is_empty() {
            true => "no DRM render node exists".to_string(),
            false => format!("no render node encodes H.264: {}", errors.join("; ")),
        },
    ))
}

fn open_device(lib: &Libva, path: &Path) -> io::Result<(Device, Setup)> {
    let f = &lib.f;
    let fd = OwnedFd::from(
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)?,
    );
    // SAFETY: `fd` is an open render node, kept open by the Device.
    let dpy = unsafe { (f.vaGetDisplayDRM)(fd.as_raw_fd()) };
    if dpy.is_null() {
        return Err(io::Error::other("libva made no display for it"));
    }
    let device = Device {
        dpy,
        terminate: f.vaTerminate,
        _fd: fd,
    };
    let (mut major, mut minor) = (0, 0);
    // SAFETY: `dpy` is live for the rest of this function. A null info
    // callback keeps libva's informational messages off stderr.
    let max = unsafe {
        (f.vaSetInfoCallback)(dpy, None, null_mut());
        lib.check(
            "initialisation",
            (f.vaInitialize)(dpy, &mut major, &mut minor),
        )?;
        (f.vaMaxNumEntrypoints)(dpy).max(0)
    };
    let (profile, entrypoint) = choose(|profile| {
        let mut list = vec![0; max as usize];
        let mut n = 0;
        // SAFETY: `list` holds as many entrypoints as the driver reports.
        let status =
            unsafe { (f.vaQueryConfigEntrypoints)(dpy, profile.va(), list.as_mut_ptr(), &mut n) };
        list.truncate(match status {
            va::STATUS_SUCCESS => n.clamp(0, max) as usize,
            _ => 0,
        });
        list
    })
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "the driver offers no H.264 encoding",
        )
    })?;

    let mut attribs = [
        va::CONFIG_ATTRIB_RT_FORMAT,
        va::CONFIG_ATTRIB_RATE_CONTROL,
        va::CONFIG_ATTRIB_ENC_PACKED_HEADERS,
    ]
    .map(|kind| va::ConfigAttrib { kind, value: 0 });
    // SAFETY: the driver fills the values of `attribs`.
    let status = unsafe {
        (f.vaGetConfigAttributes)(dpy, profile.va(), entrypoint, attribs.as_mut_ptr(), 3)
    };
    lib.check("attribute query", status)?;
    let [formats, modes, packed] = attribs.map(|attrib| attrib.value);
    // An unsupported attribute reads as 0x80000000, which has none of these bits.
    if formats & va::RT_FORMAT_YUV420 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the driver cannot encode 4:2:0",
        ));
    }
    let rate_control = [va::RC_CBR, va::RC_VBR]
        .into_iter()
        .find(|mode| modes & mode != 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "the driver offers neither CBR nor VBR",
            )
        })?;
    let headers = va::ENC_PACKED_HEADER_SEQUENCE | va::ENC_PACKED_HEADER_PICTURE;
    let packed = packed & headers == headers;
    let mut wanted = vec![
        va::ConfigAttrib {
            kind: va::CONFIG_ATTRIB_RT_FORMAT,
            value: va::RT_FORMAT_YUV420,
        },
        va::ConfigAttrib {
            kind: va::CONFIG_ATTRIB_RATE_CONTROL,
            value: rate_control,
        },
    ];
    if packed {
        wanted.push(va::ConfigAttrib {
            kind: va::CONFIG_ATTRIB_ENC_PACKED_HEADERS,
            value: headers,
        });
    }
    let mut config = va::INVALID_ID;
    // SAFETY: as above, with attributes that outlive the call.
    let status = unsafe {
        (f.vaCreateConfig)(
            dpy,
            profile.va(),
            entrypoint,
            wanted.as_mut_ptr(),
            wanted.len() as c_int,
            &mut config,
        )
    };
    lib.check("config creation", status)?;
    Ok((
        device,
        Setup {
            config,
            profile,
            packed,
        },
    ))
}

/// The right and bottom frame cropping, in the two-pixel units 4:2:0 uses.
fn crop(width: usize, height: usize) -> (u32, u32) {
    let right = width.next_multiple_of(16) - width;
    let bottom = height.next_multiple_of(16) - height;
    ((right / 2) as u32, (bottom / 2) as u32)
}

/// Copies an I420 picture into NV12 at the given (offset, pitch) of each plane.
pub(crate) fn write_nv12(
    planes: &Planes,
    dst: &mut [u8],
    luma: (usize, usize),
    chroma: (usize, usize),
) -> io::Result<()> {
    let (w, h) = (planes.width, planes.height);
    let end = |(offset, pitch): (usize, usize), rows: usize| offset + pitch * (rows - 1) + w;
    if w < 2
        || h < 2
        || luma.1 < w
        || chroma.1 < w
        || end(luma, h) > dst.len()
        || end(chroma, h / 2) > dst.len()
    {
        return Err(io::Error::other(format!(
            "a {w}x{h} picture does not fit {} bytes of NV12 at {luma:?} and {chroma:?}",
            dst.len()
        )));
    }
    for (row, src) in planes.y.chunks_exact(w).take(h).enumerate() {
        let at = luma.0 + row * luma.1;
        dst[at..at + w].copy_from_slice(src);
    }
    let rows = planes
        .u
        .chunks_exact(w / 2)
        .zip(planes.v.chunks_exact(w / 2));
    for (row, (u, v)) in rows.take(h / 2).enumerate() {
        let at = chroma.0 + row * chroma.1;
        let (pairs, _) = dst[at..at + w].as_chunks_mut::<2>();
        for (pair, (u, v)) in pairs.iter_mut().zip(u.iter().zip(v)) {
            *pair = [*u, *v];
        }
    }
    Ok(())
}

/// An RBSP being written, most significant bit first.
#[derive(Default)]
struct Rbsp {
    bytes: Vec<u8>,
    bits: usize,
}

impl Rbsp {
    fn bit(&mut self, set: bool) {
        if self.bits.is_multiple_of(8) {
            self.bytes.push(0);
        }
        if set {
            self.bytes[self.bits / 8] |= 0x80 >> (self.bits % 8);
        }
        self.bits += 1;
    }

    fn u(&mut self, n: u32, value: u32) {
        for i in (0..n).rev() {
            self.bit(value >> i & 1 == 1);
        }
    }

    /// ue(v); every se(v) written here is 0, which codes the same.
    fn ue(&mut self, value: u32) {
        let x = value + 1;
        let n = 32 - x.leading_zeros();
        self.u(n - 1, 0);
        self.u(n, x);
    }

    /// Ends the RBSP and wraps it as an Annex B NAL unit after `header`.
    fn nal(mut self, header: u8) -> Vec<u8> {
        self.bit(true);
        while !self.bits.is_multiple_of(8) {
            self.bit(false);
        }
        let mut out = vec![0, 0, 0, 1, header];
        let mut zeros = 0;
        for byte in self.bytes {
            if zeros >= 2 && byte <= 3 {
                out.push(3);
                zeros = 0;
            }
            out.push(byte);
            zeros = if byte == 0 { zeros + 1 } else { 0 };
        }
        out
    }
}

/// The SPS the sequence parameters above describe, with a BT.709 limited
/// range VUI and no reordering.
fn sps(profile: Profile, width: usize, height: usize) -> Vec<u8> {
    let (idc, constraints) = profile.idc();
    let (right, bottom) = crop(width, height);
    let mut r = Rbsp::default();
    r.u(8, idc.into());
    r.u(8, constraints.into());
    r.u(8, LEVEL_IDC.into());
    r.ue(0); // seq_parameter_set_id
    if profile == Profile::High {
        r.ue(1); // chroma_format_idc
        r.ue(0); // bit_depth_luma_minus8
        r.ue(0); // bit_depth_chroma_minus8
        r.u(2, 0); // qpprime_y_zero_transform_bypass_flag, seq_scaling_matrix_present_flag
    }
    r.ue(LOG2_MAX_FRAME_NUM - 4);
    r.ue(2); // pic_order_cnt_type
    r.ue(1); // max_num_ref_frames
    r.u(1, 0); // gaps_in_frame_num_value_allowed_flag
    r.ue(width.div_ceil(16) as u32 - 1);
    r.ue(height.div_ceil(16) as u32 - 1);
    r.u(2, 0b11); // frame_mbs_only_flag, direct_8x8_inference_flag
    r.u(1, u32::from(right + bottom > 0));
    if right + bottom > 0 {
        r.ue(0);
        r.ue(right);
        r.ue(0);
        r.ue(bottom);
    }
    r.u(1, 1); // vui_parameters_present_flag
    r.u(2, 0); // aspect_ratio_info_present_flag, overscan_info_present_flag
    r.u(1, 1); // video_signal_type_present_flag
    r.u(3, 5); // video_format: unspecified
    r.u(1, 0); // video_full_range_flag
    r.u(1, 1); // colour_description_present_flag
    r.u(8, 1); // colour_primaries: BT.709
    r.u(8, 13); // transfer_characteristics: IEC 61966-2-1
    r.u(8, 1); // matrix_coefficients: BT.709
    r.u(5, 0); // chroma_loc_info, timing_info, nal_hrd, vcl_hrd, pic_struct present flags
    r.u(1, 1); // bitstream_restriction_flag
    r.u(1, 1); // motion_vectors_over_pic_boundaries_flag
    r.ue(0); // max_bytes_per_pic_denom
    r.ue(0); // max_bits_per_mb_denom
    r.ue(15); // log2_max_mv_length_horizontal
    r.ue(15); // log2_max_mv_length_vertical
    r.ue(0); // max_num_reorder_frames
    r.ue(1); // max_dec_frame_buffering
    r.nal(0x67)
}

fn pps(profile: Profile) -> Vec<u8> {
    let mut r = Rbsp::default();
    r.ue(0); // pic_parameter_set_id
    r.ue(0); // seq_parameter_set_id
    r.u(1, u32::from(profile.cabac())); // entropy_coding_mode_flag
    r.u(1, 0); // bottom_field_pic_order_in_frame_present_flag
    r.ue(0); // num_slice_groups_minus1
    r.ue(0); // num_ref_idx_l0_default_active_minus1
    r.ue(0); // num_ref_idx_l1_default_active_minus1
    r.u(3, 0); // weighted_pred_flag, weighted_bipred_idc
    r.ue(0); // pic_init_qp_minus26
    r.ue(0); // pic_init_qs_minus26
    r.ue(0); // chroma_qp_index_offset
    r.u(1, 1); // deblocking_filter_control_present_flag
    r.u(2, 0); // constrained_intra_pred_flag, redundant_pic_cnt_present_flag
    r.nal(0x68)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_nodes_are_probed_in_order() {
        let nodes: Vec<_> = render_nodes().collect();
        assert_eq!(nodes.len(), 64);
        assert_eq!(nodes[0], Path::new("/dev/dri/renderD128"));
        assert_eq!(nodes[1], Path::new("/dev/dri/renderD129"));
        assert_eq!(nodes[63], Path::new("/dev/dri/renderD191"));
    }

    #[test]
    fn the_preferred_profile_and_entrypoint_win() {
        let only = |offers: Vec<(Profile, Vec<c_int>)>| {
            move |profile: Profile| {
                offers
                    .iter()
                    .find(|(p, _)| *p == profile)
                    .map(|(_, e)| e.clone())
                    .unwrap_or_default()
            }
        };
        let lp = va::ENTRYPOINT_ENC_SLICE_LP;
        let full = va::ENTRYPOINT_ENC_SLICE;
        assert_eq!(
            choose(only(vec![
                (Profile::High, vec![full]),
                (Profile::Main, vec![1, lp])
            ])),
            Some((Profile::Main, lp))
        );
        assert_eq!(
            choose(only(vec![(Profile::ConstrainedBaseline, vec![lp, full])])),
            Some((Profile::ConstrainedBaseline, full))
        );
        assert_eq!(choose(only(vec![(Profile::High, vec![1])])), None);
    }

    #[test]
    fn nv12_honours_offsets_and_pitches() {
        let y: Vec<u8> = (0..16).collect();
        let (u, v) = ([100, 101, 102, 103], [200, 201, 202, 203]);
        let planes = Planes {
            width: 4,
            height: 4,
            y: &y,
            u: &u,
            v: &v,
        };
        let mut dst = vec![0xee; 64];
        write_nv12(&planes, &mut dst, (2, 6), (40, 8)).unwrap();
        assert_eq!(&dst[..2], &[0xee; 2]);
        assert_eq!(&dst[2..8], &[0, 1, 2, 3, 0xee, 0xee]);
        assert_eq!(&dst[20..24], &[12, 13, 14, 15]);
        assert_eq!(&dst[40..48], &[100, 200, 101, 201, 0xee, 0xee, 0xee, 0xee]);
        assert_eq!(&dst[48..52], &[102, 202, 103, 203]);
        assert!(write_nv12(&planes, &mut dst, (2, 6), (60, 8)).is_err());
        assert!(write_nv12(&planes, &mut dst, (0, 3), (40, 8)).is_err());
    }

    #[test]
    fn exp_golomb_codes() {
        let mut r = Rbsp::default();
        for value in [0, 1, 2, 3, 7] {
            r.ue(value);
        }
        // 1 010 011 00100 0001000, then the stop bit.
        assert_eq!(
            r.nal(0x00),
            [0, 0, 0, 1, 0, 0b1010_0110, 0b0100_0001, 0b0001_0000]
        );
    }

    #[test]
    fn emulation_prevention_escapes_start_codes() {
        let mut r = Rbsp::default();
        r.u(24, 0x000001);
        r.u(24, 0x000002);
        assert_eq!(
            r.nal(0x67),
            [0, 0, 0, 1, 0x67, 0, 0, 3, 1, 0, 0, 3, 2, 0x80]
        );
    }

    #[test]
    fn parameter_sets_match_known_good_bytes() {
        assert_eq!(sps(Profile::ConstrainedBaseline, 1280, 720), SPS_CB_720P);
        assert_eq!(sps(Profile::High, 1366, 768), SPS_HIGH_1366);
        assert_eq!(pps(Profile::ConstrainedBaseline), PPS_CAVLC);
        assert_eq!(pps(Profile::Main), PPS_CABAC);
    }

    // Checked field by field with FFmpeg's trace_headers bitstream filter.
    const SPS_CB_720P: &[u8] = &[
        0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x33, 0x95, 0xa0, 0x14, 0x01, 0x6e, 0x9a, 0x80, 0x86, 0x80,
        0x83, 0xc2, 0x01, 0x0a, 0x80,
    ];
    const SPS_HIGH_1366: &[u8] = &[
        0, 0, 0, 1, 0x67, 0x64, 0x00, 0x33, 0xac, 0x2b, 0x40, 0x2b, 0x03, 0x0f, 0x37, 0x35, 0x01,
        0x0d, 0x01, 0x07, 0x84, 0x02, 0x15,
    ];
    const PPS_CAVLC: &[u8] = &[0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80];
    const PPS_CABAC: &[u8] = &[0, 0, 0, 1, 0x68, 0xee, 0x3c, 0x80];

    #[test]
    fn a_missing_device_fails_cleanly() {
        let err = Vaapi::open(Some(Path::new("/nonexistent/renderD128")))
            .err()
            .unwrap();
        let message = err.to_string();
        assert!(
            message.contains("libva") || message.contains("/nonexistent/renderD128"),
            "{message}"
        );
    }
}
