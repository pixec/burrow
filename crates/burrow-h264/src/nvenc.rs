//! H.264 through NVIDIA's NVENC on a CUDA context. The driver's libraries
//! are loaded at run time. Input goes through a system memory NV12 buffer
//! and each picture is encoded synchronously with the ultra low latency
//! tuning: no B-frames, no lookahead, and an IDR only on request.

use std::ffi::{CStr, c_void};
use std::io;
use std::ptr::null_mut;

use libloading::Library;

use crate::backend::{Backend, Encoded, Planes};
use crate::nvenc_sys::{self as nv, Guid, Zeroed};
use crate::vaapi::write_nv12;

type CuInit = unsafe extern "C" fn(u32) -> i32;
type CuDeviceGet = unsafe extern "C" fn(*mut i32, i32) -> i32;
type CuCtxCreate = unsafe extern "C" fn(*mut *mut c_void, u32, i32) -> i32;
type CuCtxDestroy = unsafe extern "C" fn(*mut c_void) -> i32;
type CreateInstance = unsafe extern "C" fn(*mut nv::FunctionList) -> nv::Status;
type GetMaxSupportedVersion = unsafe extern "C" fn(*mut u32) -> nv::Status;

const FRAME_RATE: u32 = 60;

pub struct Nvenc {
    session: Option<Session>,
    api: Box<nv::FunctionList>,
    profile: Guid,
    bitrate: u32,
    frames: u32,
    context: *mut c_void,
    destroy_context: CuCtxDestroy,
    _nvenc: Library,
    _cuda: Library,
}

/// What depends on the picture size.
struct Session {
    encoder: nv::Encoder,
    input: *mut c_void,
    output: *mut c_void,
    width: usize,
    height: usize,
    config: Box<nv::Config>,
    init: Box<nv::InitializeParams>,
}

fn load(name: &str) -> io::Result<Library> {
    // SAFETY: the NVIDIA driver's initialisers have no preconditions.
    unsafe { Library::new(name) }.map_err(|err| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("{name} did not load: {err}"),
        )
    })
}

/// # Safety
/// `T` must be the C signature of `name`.
unsafe fn symbol<T: Copy>(lib: &Library, name: &str) -> io::Result<T> {
    // SAFETY: the caller vouches for the signature.
    unsafe { lib.get::<T>(name.as_bytes()) }
        .map(|symbol| *symbol)
        .map_err(|err| io::Error::other(format!("the NVIDIA driver lacks {name}: {err}")))
}

fn need<T>(f: Option<T>, name: &str) -> io::Result<T> {
    f.ok_or_else(|| io::Error::other(format!("NVENC lacks {name}")))
}

fn cuda(what: &str, code: i32) -> io::Result<()> {
    match code {
        0 => Ok(()),
        _ => Err(io::Error::other(format!("CUDA {what} failed with {code}"))),
    }
}

impl Nvenc {
    pub fn open() -> io::Result<Nvenc> {
        let cuda_lib = load("libcuda.so.1")?;
        let nvenc_lib = load("libnvidia-encode.so.1")?;
        // SAFETY: each type is the symbol's C signature from cuda.h and
        // nvEncodeAPI.h; the libraries outlive every use.
        let (cu_init, cu_device_get, cu_ctx_create, destroy_context, create_instance, max_version) = unsafe {
            (
                symbol::<CuInit>(&cuda_lib, "cuInit")?,
                symbol::<CuDeviceGet>(&cuda_lib, "cuDeviceGet")?,
                symbol::<CuCtxCreate>(&cuda_lib, "cuCtxCreate_v2")?,
                symbol::<CuCtxDestroy>(&cuda_lib, "cuCtxDestroy_v2")?,
                symbol::<CreateInstance>(&nvenc_lib, "NvEncodeAPICreateInstance")?,
                symbol::<GetMaxSupportedVersion>(&nvenc_lib, "NvEncodeAPIGetMaxSupportedVersion")?,
            )
        };
        let mut version = 0;
        // SAFETY: writes the driver's version to `version`.
        let status = unsafe { max_version(&mut version) };
        if status != nv::SUCCESS {
            return Err(io::Error::other(format!(
                "NVENC version query failed with {status}"
            )));
        }
        if version < (nv::MAJOR_VERSION << 4 | nv::MINOR_VERSION) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!(
                    "the NVIDIA driver supports NVENC API {}.{}, older than the {}.{} this needs",
                    version >> 4,
                    version & 0xf,
                    nv::MAJOR_VERSION,
                    nv::MINOR_VERSION
                ),
            ));
        }
        let mut device = 0;
        let mut context = null_mut();
        // SAFETY: plain CUDA driver calls with out-pointers to locals.
        unsafe {
            cuda("initialisation", cu_init(0))?;
            cuda("device lookup", cu_device_get(&mut device, 0))?;
            cuda("context creation", cu_ctx_create(&mut context, 0, device))?;
        }
        let mut nvenc = Nvenc {
            session: None,
            api: Box::new(nv::FunctionList::zeroed()),
            profile: Guid::default(),
            bitrate: 0,
            frames: 0,
            context,
            destroy_context,
            _nvenc: nvenc_lib,
            _cuda: cuda_lib,
        };
        nvenc.api.version = nv::FUNCTION_LIST_VER;
        // SAFETY: fills the function list, which outlives every call.
        let status = unsafe { create_instance(&mut *nvenc.api) };
        nvenc.check(null_mut(), "instance creation", status)?;
        let encoder = nvenc.open_session()?;
        let profiles = nvenc.profiles(encoder);
        nvenc.destroy_encoder(encoder);
        let profiles = profiles?;
        nvenc.profile = [
            nv::H264_PROFILE_BASELINE_GUID,
            nv::H264_PROFILE_MAIN_GUID,
            nv::H264_PROFILE_HIGH_GUID,
        ]
        .into_iter()
        .find(|profile| profiles.contains(profile))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "NVENC offers no baseline, main or high H.264",
            )
        })?;
        Ok(nvenc)
    }

    fn check(&self, encoder: nv::Encoder, what: &str, status: nv::Status) -> io::Result<()> {
        if status == nv::SUCCESS {
            return Ok(());
        }
        let detail = match self.api.get_last_error_string {
            // SAFETY: the driver returns null or a string that lives while
            // the encoder does.
            Some(last) if !encoder.is_null() => unsafe {
                let text = last(encoder);
                match text.is_null() {
                    true => String::new(),
                    false => format!(": {}", CStr::from_ptr(text).to_string_lossy()),
                }
            },
            _ => String::new(),
        };
        Err(io::Error::other(format!(
            "NVENC {what} failed with {status}{detail}"
        )))
    }

    fn open_session(&self) -> io::Result<nv::Encoder> {
        let open = need(self.api.open_encode_session_ex, "nvEncOpenEncodeSessionEx")?;
        let mut params = nv::OpenEncodeSessionExParams::zeroed();
        params.version = nv::OPEN_ENCODE_SESSION_EX_PARAMS_VER;
        params.device_type = nv::DEVICE_TYPE_CUDA;
        params.device = self.context;
        params.api_version = nv::API_VERSION;
        let mut encoder = null_mut();
        // SAFETY: the parameters and out-pointer outlive the call.
        let status = unsafe { open(&mut params, &mut encoder) };
        self.check(null_mut(), "session creation", status)?;
        Ok(encoder)
    }

    fn destroy_encoder(&self, encoder: nv::Encoder) {
        if let Some(destroy) = self.api.destroy_encoder {
            // SAFETY: a live encoder, destroyed once.
            unsafe { destroy(encoder) };
        }
    }

    fn profiles(&self, encoder: nv::Encoder) -> io::Result<Vec<Guid>> {
        let count = need(
            self.api.get_encode_profile_guid_count,
            "nvEncGetEncodeProfileGUIDCount",
        )?;
        let list = need(
            self.api.get_encode_profile_guids,
            "nvEncGetEncodeProfileGUIDs",
        )?;
        let mut n = 0;
        // SAFETY: a live encoder and an out-pointer to a local.
        let status = unsafe { count(encoder, nv::CODEC_H264_GUID, &mut n) };
        self.check(encoder, "profile count", status)?;
        let mut guids = vec![Guid::default(); n as usize];
        let mut got = 0;
        // SAFETY: `guids` holds `n` entries.
        let status = unsafe {
            list(
                encoder,
                nv::CODEC_H264_GUID,
                guids.as_mut_ptr(),
                n,
                &mut got,
            )
        };
        self.check(encoder, "profile query", status)?;
        guids.truncate(got.min(n) as usize);
        Ok(guids)
    }

    fn start(&self, width: usize, height: usize, bitrate: u32) -> io::Result<Session> {
        let mut session = Session {
            encoder: self.open_session()?,
            input: null_mut(),
            output: null_mut(),
            width,
            height,
            config: Box::new(nv::Config::zeroed()),
            init: Box::new(nv::InitializeParams::zeroed()),
        };
        match self.configure(&mut session, bitrate) {
            Ok(()) => Ok(session),
            Err(err) => {
                self.destroy(&session);
                Err(err)
            }
        }
    }

    fn configure(&self, s: &mut Session, bitrate: u32) -> io::Result<()> {
        let preset_config = need(
            self.api.get_encode_preset_config_ex,
            "nvEncGetEncodePresetConfigEx",
        )?;
        let initialize = need(self.api.initialize_encoder, "nvEncInitializeEncoder")?;
        let create_input = need(self.api.create_input_buffer, "nvEncCreateInputBuffer")?;
        let create_output = need(
            self.api.create_bitstream_buffer,
            "nvEncCreateBitstreamBuffer",
        )?;
        let enc = s.encoder;

        let mut preset = Box::new(nv::PresetConfig::zeroed());
        preset.version = nv::PRESET_CONFIG_VER;
        preset.preset_cfg.version = nv::CONFIG_VER;
        // SAFETY: a live encoder and a preset struct the driver fills.
        let status = unsafe {
            preset_config(
                enc,
                nv::CODEC_H264_GUID,
                nv::PRESET_P3_GUID,
                nv::TUNING_INFO_ULTRA_LOW_LATENCY,
                &mut *preset,
            )
        };
        self.check(enc, "preset query", status)?;

        let c = &mut *s.config;
        *c = preset.preset_cfg;
        c.version = nv::CONFIG_VER;
        c.profile_guid = self.profile;
        c.gop_length = nv::INFINITE_GOPLENGTH;
        c.frame_interval_p = 1;
        set_rate(&mut c.rc_params, bitrate);
        let h = &mut c.h264;
        h.flags |= nv::H264_REPEAT_SPSPPS;
        h.idr_period = nv::INFINITE_GOPLENGTH;
        h.slice_mode = nv::SLICE_MODE_COUNT;
        h.slice_mode_data = 1;
        h.entropy_coding_mode = match self.profile == nv::H264_PROFILE_BASELINE_GUID {
            true => nv::H264_ENTROPY_CODING_MODE_CAVLC,
            false => nv::H264_ENTROPY_CODING_MODE_CABAC,
        };
        // sRGB pixels converted with BT.709 coefficients into limited range.
        h.vui.video_signal_type_present_flag = 1;
        h.vui.video_format = 5;
        h.vui.video_full_range_flag = 0;
        h.vui.colour_description_present_flag = 1;
        h.vui.colour_primaries = 1;
        h.vui.transfer_characteristics = 13;
        h.vui.colour_matrix = 1;

        let i = &mut *s.init;
        i.version = nv::INITIALIZE_PARAMS_VER;
        i.encode_guid = nv::CODEC_H264_GUID;
        i.preset_guid = nv::PRESET_P3_GUID;
        i.encode_width = s.width as u32;
        i.encode_height = s.height as u32;
        i.dar_width = s.width as u32;
        i.dar_height = s.height as u32;
        i.max_encode_width = s.width as u32;
        i.max_encode_height = s.height as u32;
        i.frame_rate_num = FRAME_RATE;
        i.frame_rate_den = 1;
        i.enable_ptd = 1;
        i.encode_config = c;
        i.tuning_info = nv::TUNING_INFO_ULTRA_LOW_LATENCY;

        let mut input = nv::CreateInputBuffer::zeroed();
        input.version = nv::CREATE_INPUT_BUFFER_VER;
        input.width = s.width as u32;
        input.height = s.height as u32;
        input.buffer_fmt = nv::BUFFER_FORMAT_NV12;
        let mut output = nv::CreateBitstreamBuffer::zeroed();
        output.version = nv::CREATE_BITSTREAM_BUFFER_VER;
        // SAFETY: a live encoder and parameter structs that outlive each
        // call; the config the init parameters point to is boxed in `s`.
        unsafe {
            self.check(enc, "initialisation", initialize(enc, i))?;
            self.check(enc, "input buffer creation", create_input(enc, &mut input))?;
            s.input = input.input_buffer;
            self.check(
                enc,
                "bitstream buffer creation",
                create_output(enc, &mut output),
            )?;
            s.output = output.bitstream_buffer;
        }
        Ok(())
    }

    fn set_bitrate(&self, s: &mut Session, bitrate: u32) -> io::Result<()> {
        let reconfigure = need(self.api.reconfigure_encoder, "nvEncReconfigureEncoder")?;
        set_rate(&mut s.config.rc_params, bitrate);
        let mut params = nv::ReconfigureParams::zeroed();
        params.version = nv::RECONFIGURE_PARAMS_VER;
        params.re_init_encode_params = *s.init;
        // SAFETY: a live encoder; the parameters point at the boxed config.
        let status = unsafe { reconfigure(s.encoder, &mut params) };
        self.check(s.encoder, "bitrate change", status)
    }

    fn destroy(&self, s: &Session) {
        // SAFETY: the buffers belong to the live encoder, and each is
        // destroyed once before it.
        unsafe {
            if let (false, Some(destroy)) = (s.input.is_null(), self.api.destroy_input_buffer) {
                destroy(s.encoder, s.input);
            }
            if let (false, Some(destroy)) = (s.output.is_null(), self.api.destroy_bitstream_buffer)
            {
                destroy(s.encoder, s.output);
            }
        }
        self.destroy_encoder(s.encoder);
    }

    fn encode_on(
        &self,
        s: &Session,
        planes: &Planes,
        at_ms: i64,
        key: bool,
        frame: u32,
    ) -> io::Result<Encoded> {
        let lock_input = need(self.api.lock_input_buffer, "nvEncLockInputBuffer")?;
        let unlock_input = need(self.api.unlock_input_buffer, "nvEncUnlockInputBuffer")?;
        let encode = need(self.api.encode_picture, "nvEncEncodePicture")?;
        let lock_output = need(self.api.lock_bitstream, "nvEncLockBitstream")?;
        let unlock_output = need(self.api.unlock_bitstream, "nvEncUnlockBitstream")?;
        let enc = s.encoder;

        let mut lock = nv::LockInputBuffer::zeroed();
        lock.version = nv::LOCK_INPUT_BUFFER_VER;
        lock.input_buffer = s.input;
        // SAFETY: a live encoder and its input buffer. Locked, the buffer
        // holds `pitch` bytes per row for the luma rows then the chroma rows.
        let pitch = unsafe {
            self.check(enc, "input lock", lock_input(enc, &mut lock))?;
            let pitch = lock.pitch as usize;
            let len = pitch * s.height * 3 / 2;
            let dst = std::slice::from_raw_parts_mut(lock.buffer_data_ptr.cast::<u8>(), len);
            let written = write_nv12(planes, dst, (0, pitch), (pitch * s.height, pitch));
            let unlocked = unlock_input(enc, s.input);
            written?;
            self.check(enc, "input unlock", unlocked)?;
            pitch
        };

        let mut pic = nv::PicParams::zeroed();
        pic.version = nv::PIC_PARAMS_VER;
        pic.input_width = s.width as u32;
        pic.input_height = s.height as u32;
        pic.input_pitch = pitch as u32;
        if key {
            pic.encode_pic_flags = nv::PIC_FLAG_FORCEIDR | nv::PIC_FLAG_OUTPUT_SPSPPS;
        }
        pic.frame_idx = frame;
        pic.input_time_stamp = at_ms.max(0) as u64;
        pic.input_buffer = s.input;
        pic.output_bitstream = s.output;
        pic.buffer_fmt = nv::BUFFER_FORMAT_NV12;
        pic.picture_struct = nv::PIC_STRUCT_FRAME;
        let mut lock = nv::LockBitstream::zeroed();
        lock.version = nv::LOCK_BITSTREAM_VER;
        lock.output_bitstream = s.output;
        // SAFETY: a live encoder and its buffers. Encoding is synchronous,
        // and the locked bitstream holds `bitstream_size_in_bytes` bytes
        // until the unlock.
        unsafe {
            self.check(enc, "encode", encode(enc, &mut pic))?;
            self.check(enc, "bitstream lock", lock_output(enc, &mut lock))?;
            let data = std::slice::from_raw_parts(
                lock.bitstream_buffer_ptr.cast::<u8>(),
                lock.bitstream_size_in_bytes as usize,
            )
            .to_vec();
            self.check(enc, "bitstream unlock", unlock_output(enc, s.output))?;
            Ok(Encoded {
                is_key: lock.picture_type == nv::PIC_TYPE_IDR,
                data,
            })
        }
    }
}

fn set_rate(rc: &mut nv::RcParams, bitrate: u32) {
    rc.rate_control_mode = nv::PARAMS_RC_CBR;
    rc.average_bit_rate = bitrate;
    rc.max_bit_rate = bitrate;
    rc.vbv_buffer_size = bitrate / 2;
    rc.vbv_initial_delay = bitrate / 2;
}

impl Backend for Nvenc {
    fn name(&self) -> &'static str {
        "NVENC"
    }

    fn encode(
        &mut self,
        planes: &Planes,
        at_ms: i64,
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
                (self.start(planes.width, planes.height, bitrate)?, true)
            }
        };
        let mut result = Ok(());
        if !restarted && bitrate != self.bitrate {
            result = self.set_bitrate(&mut session, bitrate);
        }
        self.bitrate = bitrate;
        let encoded = result.and_then(|()| {
            self.encode_on(&session, planes, at_ms, is_key || restarted, self.frames)
        });
        self.frames = self.frames.wrapping_add(1);
        self.session = Some(session);
        encoded
    }
}

impl Drop for Nvenc {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            self.destroy(&session);
        }
        // SAFETY: the context `open` made, destroyed once after its encoders.
        unsafe { (self.destroy_context)(self.context) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_without_the_driver_fails_cleanly() {
        if let Err(err) = load("libcuda.so.1") {
            let message = Nvenc::open()
                .err()
                .map(|err| err.to_string())
                .unwrap_or_default();
            assert!(message.contains("libcuda.so.1"), "{message} ({err})");
        }
    }
}
