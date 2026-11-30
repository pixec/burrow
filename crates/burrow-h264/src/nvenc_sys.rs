//! The parts of NVENC API 12.0 this helper uses, written by hand from
//! `include/ffnvcodec/nvEncodeAPI.h` in FFmpeg's nv-codec-headers n12.0.16.1
//! (https://github.com/FFmpeg/nv-codec-headers/tree/n12.0.16.1), which
//! carries this notice:
//!
//! Copyright (c) 2010-2022 NVIDIA Corporation
//!
//! Permission is hereby granted, free of charge, to any person
//! obtaining a copy of this software and associated documentation
//! files (the "Software"), to deal in the Software without
//! restriction, including without limitation the rights to use,
//! copy, modify, merge, publish, distribute, sublicense, and/or sell
//! copies of the Software, and to permit persons to whom the
//! software is furnished to do so, subject to the following
//! conditions:
//!
//! The above copyright notice and this permission notice shall be
//! included in all copies or substantial portions of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
//! EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
//! OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
//! NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
//! HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
//! WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
//! FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
//! OTHER DEALINGS IN THE SOFTWARE.
//!
//! Structs keep the header's layout; fields this helper never sets are
//! folded into reserved arrays of the same size and alignment.

use std::ffi::{c_char, c_void};

pub type Status = u32;
pub type Encoder = *mut c_void;

pub const SUCCESS: Status = 0;

pub const MAJOR_VERSION: u32 = 12;
pub const MINOR_VERSION: u32 = 0;
pub const API_VERSION: u32 = MAJOR_VERSION | MINOR_VERSION << 24;

const fn struct_version(ver: u32) -> u32 {
    API_VERSION | ver << 16 | 0x7 << 28
}

pub const FUNCTION_LIST_VER: u32 = struct_version(2);
pub const OPEN_ENCODE_SESSION_EX_PARAMS_VER: u32 = struct_version(1);
pub const INITIALIZE_PARAMS_VER: u32 = struct_version(5) | 1 << 31;
pub const CONFIG_VER: u32 = struct_version(8) | 1 << 31;
pub const PRESET_CONFIG_VER: u32 = struct_version(4) | 1 << 31;
pub const RECONFIGURE_PARAMS_VER: u32 = struct_version(1) | 1 << 31;
pub const CREATE_INPUT_BUFFER_VER: u32 = struct_version(1);
pub const CREATE_BITSTREAM_BUFFER_VER: u32 = struct_version(1);
pub const LOCK_INPUT_BUFFER_VER: u32 = struct_version(1);
pub const LOCK_BITSTREAM_VER: u32 = struct_version(2);
pub const PIC_PARAMS_VER: u32 = struct_version(6) | 1 << 31;

pub const INFINITE_GOPLENGTH: u32 = 0xffff_ffff;
pub const DEVICE_TYPE_CUDA: u32 = 1;
pub const TUNING_INFO_ULTRA_LOW_LATENCY: u32 = 3;
pub const PARAMS_RC_CBR: u32 = 2;
pub const BUFFER_FORMAT_NV12: u32 = 1;
pub const PIC_STRUCT_FRAME: u32 = 1;
pub const PIC_TYPE_IDR: u32 = 3;
pub const PIC_FLAG_FORCEIDR: u32 = 0x2;
pub const PIC_FLAG_OUTPUT_SPSPPS: u32 = 0x4;
pub const H264_ENTROPY_CODING_MODE_CABAC: u32 = 1;
pub const H264_ENTROPY_CODING_MODE_CAVLC: u32 = 2;
/// `sliceMode` 3: `sliceModeData` is the number of slices per picture.
pub const SLICE_MODE_COUNT: u32 = 3;
/// The `repeatSPSPPS` bit of `NV_ENC_CONFIG_H264`'s first word.
pub const H264_REPEAT_SPSPPS: u32 = 1 << 12;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Guid(pub u32, pub u16, pub u16, pub [u8; 8]);

pub const CODEC_H264_GUID: Guid = Guid(
    0x6bc82762,
    0x4e63,
    0x4ca4,
    [0xaa, 0x85, 0x1e, 0x50, 0xf3, 0x21, 0xf6, 0xbf],
);
pub const H264_PROFILE_BASELINE_GUID: Guid = Guid(
    0x0727bcaa,
    0x78c4,
    0x4c83,
    [0x8c, 0x2f, 0xef, 0x3d, 0xff, 0x26, 0x7c, 0x6a],
);
pub const H264_PROFILE_MAIN_GUID: Guid = Guid(
    0x60b5c1d4,
    0x67fe,
    0x4790,
    [0x94, 0xd5, 0xc4, 0x72, 0x6d, 0x7b, 0x6e, 0x6d],
);
pub const H264_PROFILE_HIGH_GUID: Guid = Guid(
    0xe7cbc309,
    0x4f7a,
    0x4b89,
    [0xaf, 0x2a, 0xd5, 0x37, 0xc9, 0x2b, 0xe3, 0x10],
);
pub const PRESET_P3_GUID: Guid = Guid(
    0x36850110,
    0x3a07,
    0x441f,
    [0x94, 0xd5, 0x36, 0x70, 0x63, 0x1f, 0x91, 0xf6],
);

/// Marks the C structs here, for which all zero bytes is a valid value.
///
/// # Safety
/// Implementors hold only integers, raw pointers, nullable function
/// pointers and arrays of them.
pub unsafe trait Zeroed: Sized {
    fn zeroed() -> Self {
        // SAFETY: implementors are plain C data, valid when zeroed.
        unsafe { std::mem::zeroed() }
    }
}

/// `NV_ENC_RC_PARAMS`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RcParams {
    pub version: u32,
    pub rate_control_mode: u32,
    pub const_qp: [u32; 3],
    pub average_bit_rate: u32,
    pub max_bit_rate: u32,
    pub vbv_buffer_size: u32,
    pub vbv_initial_delay: u32,
    pub rest: [u32; 23],
}

/// `NV_ENC_CONFIG_H264_VUI_PARAMETERS`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VuiParameters {
    pub overscan_info_present_flag: u32,
    pub overscan_info: u32,
    pub video_signal_type_present_flag: u32,
    pub video_format: u32,
    pub video_full_range_flag: u32,
    pub colour_description_present_flag: u32,
    pub colour_primaries: u32,
    pub transfer_characteristics: u32,
    pub colour_matrix: u32,
    pub chroma_sample_location_flag: u32,
    pub chroma_sample_location_top: u32,
    pub chroma_sample_location_bot: u32,
    pub bitstream_restriction_flag: u32,
    pub timing_info_present_flag: u32,
    pub num_unit_in_ticks: u32,
    pub time_scale: u32,
    pub reserved: [u32; 12],
}

/// `NV_ENC_CONFIG_H264`, the largest member of `NV_ENC_CODEC_CONFIG`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConfigH264 {
    /// The bitfield word from `enableTemporalSVC` to `enableTimeCode`.
    pub flags: u32,
    pub level: u32,
    pub idr_period: u32,
    pub separate_colour_plane_flag: u32,
    pub disable_deblocking_filter_idc: u32,
    pub num_temporal_layers: u32,
    pub sps_id: u32,
    pub pps_id: u32,
    pub adaptive_transform_mode: u32,
    pub fmo_mode: u32,
    pub bdirect_mode: u32,
    pub entropy_coding_mode: u32,
    pub stereo_mode: u32,
    pub intra_refresh_period: u32,
    pub intra_refresh_cnt: u32,
    pub max_num_ref_frames: u32,
    pub slice_mode: u32,
    pub slice_mode_data: u32,
    pub vui: VuiParameters,
    /// From `ltrNumFrames` to `reserved1`.
    pub rest: [u32; 274],
    pub reserved2: [*mut c_void; 64],
}

/// `NV_ENC_CONFIG`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Config {
    pub version: u32,
    pub profile_guid: Guid,
    pub gop_length: u32,
    pub frame_interval_p: i32,
    pub mono_chrome_encoding: u32,
    pub frame_field_mode: u32,
    pub mv_precision: u32,
    pub rc_params: RcParams,
    pub h264: ConfigH264,
    pub reserved: [u32; 278],
    pub reserved2: [*mut c_void; 64],
}

/// `NV_ENC_PRESET_CONFIG`.
#[repr(C)]
pub struct PresetConfig {
    pub version: u32,
    pub preset_cfg: Config,
    pub reserved1: [u32; 255],
    pub reserved2: [*mut c_void; 64],
}

/// `NV_ENC_INITIALIZE_PARAMS`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct InitializeParams {
    pub version: u32,
    pub encode_guid: Guid,
    pub preset_guid: Guid,
    pub encode_width: u32,
    pub encode_height: u32,
    pub dar_width: u32,
    pub dar_height: u32,
    pub frame_rate_num: u32,
    pub frame_rate_den: u32,
    pub enable_encode_async: u32,
    pub enable_ptd: u32,
    pub flags: u32,
    pub priv_data_size: u32,
    pub priv_data: *mut c_void,
    pub encode_config: *mut Config,
    pub max_encode_width: u32,
    pub max_encode_height: u32,
    pub max_me_hint_counts_per_block: [u32; 8],
    pub tuning_info: u32,
    pub buffer_format: u32,
    pub reserved: [u32; 287],
    pub reserved2: [*mut c_void; 64],
}

/// `NV_ENC_RECONFIGURE_PARAMS`.
#[repr(C)]
pub struct ReconfigureParams {
    pub version: u32,
    pub re_init_encode_params: InitializeParams,
    /// `resetEncoder:1`, `forceIDR:1`.
    pub flags: u32,
}

/// `NV_ENC_OPEN_ENCODE_SESSION_EX_PARAMS`.
#[repr(C)]
pub struct OpenEncodeSessionExParams {
    pub version: u32,
    pub device_type: u32,
    pub device: *mut c_void,
    pub reserved: *mut c_void,
    pub api_version: u32,
    pub reserved1: [u32; 253],
    pub reserved2: [*mut c_void; 64],
}

/// `NV_ENC_CREATE_INPUT_BUFFER`.
#[repr(C)]
pub struct CreateInputBuffer {
    pub version: u32,
    pub width: u32,
    pub height: u32,
    pub memory_heap: u32,
    pub buffer_fmt: u32,
    pub reserved: u32,
    pub input_buffer: *mut c_void,
    pub sys_mem_buffer: *mut c_void,
    pub reserved1: [u32; 57],
    pub reserved2: [*mut c_void; 63],
}

/// `NV_ENC_CREATE_BITSTREAM_BUFFER`.
#[repr(C)]
pub struct CreateBitstreamBuffer {
    pub version: u32,
    pub size: u32,
    pub memory_heap: u32,
    pub reserved: u32,
    pub bitstream_buffer: *mut c_void,
    pub bitstream_buffer_ptr: *mut c_void,
    pub reserved1: [u32; 58],
    pub reserved2: [*mut c_void; 64],
}

/// `NV_ENC_LOCK_INPUT_BUFFER`.
#[repr(C)]
pub struct LockInputBuffer {
    pub version: u32,
    /// `doNotWait:1`.
    pub flags: u32,
    pub input_buffer: *mut c_void,
    pub buffer_data_ptr: *mut c_void,
    pub pitch: u32,
    pub reserved1: [u32; 251],
    pub reserved2: [*mut c_void; 64],
}

/// `NV_ENC_LOCK_BITSTREAM`.
#[repr(C)]
pub struct LockBitstream {
    pub version: u32,
    /// `doNotWait:1`, `ltrFrame:1`, `getRCStats:1`.
    pub flags: u32,
    pub output_bitstream: *mut c_void,
    pub slice_offsets: *mut u32,
    pub frame_idx: u32,
    pub hw_encode_status: u32,
    pub num_slices: u32,
    pub bitstream_size_in_bytes: u32,
    pub output_time_stamp: u64,
    pub output_duration: u64,
    pub bitstream_buffer_ptr: *mut c_void,
    pub picture_type: u32,
    /// From `pictureStruct` to `reserved1`.
    pub rest: [u32; 241],
    pub reserved2: [*mut c_void; 64],
}

/// `NV_ENC_PIC_PARAMS`.
#[repr(C)]
pub struct PicParams {
    pub version: u32,
    pub input_width: u32,
    pub input_height: u32,
    pub input_pitch: u32,
    pub encode_pic_flags: u32,
    pub frame_idx: u32,
    pub input_time_stamp: u64,
    pub input_duration: u64,
    pub input_buffer: *mut c_void,
    pub output_bitstream: *mut c_void,
    pub completion_event: *mut c_void,
    pub buffer_fmt: u32,
    pub picture_struct: u32,
    pub picture_type: u32,
    /// `codecPicParams`, then everything from `meHintCountsPerBlock` on.
    pub rest: [u64; 410],
}

/// `NV_ENCODE_API_FUNCTION_LIST`, naming only the entry points used.
#[repr(C)]
pub struct FunctionList {
    pub version: u32,
    pub reserved: u32,
    pub unused1: [*mut c_void; 2],
    pub get_encode_profile_guid_count:
        Option<unsafe extern "C" fn(Encoder, Guid, *mut u32) -> Status>,
    pub get_encode_profile_guids:
        Option<unsafe extern "C" fn(Encoder, Guid, *mut Guid, u32, *mut u32) -> Status>,
    pub unused2: [*mut c_void; 7],
    pub initialize_encoder: Option<unsafe extern "C" fn(Encoder, *mut InitializeParams) -> Status>,
    pub create_input_buffer:
        Option<unsafe extern "C" fn(Encoder, *mut CreateInputBuffer) -> Status>,
    pub destroy_input_buffer: Option<unsafe extern "C" fn(Encoder, *mut c_void) -> Status>,
    pub create_bitstream_buffer:
        Option<unsafe extern "C" fn(Encoder, *mut CreateBitstreamBuffer) -> Status>,
    pub destroy_bitstream_buffer: Option<unsafe extern "C" fn(Encoder, *mut c_void) -> Status>,
    pub encode_picture: Option<unsafe extern "C" fn(Encoder, *mut PicParams) -> Status>,
    pub lock_bitstream: Option<unsafe extern "C" fn(Encoder, *mut LockBitstream) -> Status>,
    pub unlock_bitstream: Option<unsafe extern "C" fn(Encoder, *mut c_void) -> Status>,
    pub lock_input_buffer: Option<unsafe extern "C" fn(Encoder, *mut LockInputBuffer) -> Status>,
    pub unlock_input_buffer: Option<unsafe extern "C" fn(Encoder, *mut c_void) -> Status>,
    pub unused3: [*mut c_void; 6],
    pub destroy_encoder: Option<unsafe extern "C" fn(Encoder) -> Status>,
    pub unused4: *mut c_void,
    pub open_encode_session_ex:
        Option<unsafe extern "C" fn(*mut OpenEncodeSessionExParams, *mut Encoder) -> Status>,
    pub unused5: [*mut c_void; 2],
    pub reconfigure_encoder:
        Option<unsafe extern "C" fn(Encoder, *mut ReconfigureParams) -> Status>,
    pub unused6: [*mut c_void; 4],
    pub get_last_error_string: Option<unsafe extern "C" fn(Encoder) -> *const c_char>,
    pub unused7: *mut c_void,
    pub get_encode_preset_config_ex:
        Option<unsafe extern "C" fn(Encoder, Guid, Guid, u32, *mut PresetConfig) -> Status>,
    pub unused8: *mut c_void,
    pub reserved2: [*mut c_void; 277],
}

// SAFETY: each is plain C data of integers, raw pointers and nullable
// function pointers.
unsafe impl Zeroed for Config {}
unsafe impl Zeroed for PresetConfig {}
unsafe impl Zeroed for InitializeParams {}
unsafe impl Zeroed for ReconfigureParams {}
unsafe impl Zeroed for OpenEncodeSessionExParams {}
unsafe impl Zeroed for CreateInputBuffer {}
unsafe impl Zeroed for CreateBitstreamBuffer {}
unsafe impl Zeroed for LockInputBuffer {}
unsafe impl Zeroed for LockBitstream {}
unsafe impl Zeroed for PicParams {}
unsafe impl Zeroed for FunctionList {}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Guid>() == 16);
    assert!(size_of::<RcParams>() == 128);
    assert!(size_of::<VuiParameters>() == 112);
    assert!(size_of::<ConfigH264>() == 1792);
    assert!(offset_of!(ConfigH264, idr_period) == 8);
    assert!(offset_of!(ConfigH264, entropy_coding_mode) == 44);
    assert!(offset_of!(ConfigH264, slice_mode) == 64);
    assert!(offset_of!(ConfigH264, vui) == 72);
    assert!(offset_of!(ConfigH264, reserved2) == 1280);
    assert!(size_of::<Config>() == 3584);
    assert!(offset_of!(Config, gop_length) == 20);
    assert!(offset_of!(Config, rc_params) == 40);
    assert!(offset_of!(Config, h264) == 168);
    assert!(offset_of!(Config, reserved2) == 3072);
    assert!(size_of::<PresetConfig>() == 5128);
    assert!(offset_of!(PresetConfig, preset_cfg) == 8);
    assert!(size_of::<InitializeParams>() == 1808);
    assert!(offset_of!(InitializeParams, encode_width) == 36);
    assert!(offset_of!(InitializeParams, priv_data) == 80);
    assert!(offset_of!(InitializeParams, encode_config) == 88);
    assert!(offset_of!(InitializeParams, tuning_info) == 136);
    assert!(offset_of!(InitializeParams, reserved2) == 1296);
    assert!(size_of::<ReconfigureParams>() == 1824);
    assert!(offset_of!(ReconfigureParams, flags) == 1816);
    assert!(size_of::<OpenEncodeSessionExParams>() == 1552);
    assert!(offset_of!(OpenEncodeSessionExParams, api_version) == 24);
    assert!(size_of::<CreateInputBuffer>() == 776);
    assert!(offset_of!(CreateInputBuffer, input_buffer) == 24);
    assert!(size_of::<CreateBitstreamBuffer>() == 776);
    assert!(offset_of!(CreateBitstreamBuffer, bitstream_buffer) == 16);
    assert!(size_of::<LockInputBuffer>() == 1544);
    assert!(offset_of!(LockInputBuffer, pitch) == 24);
    assert!(size_of::<LockBitstream>() == 1544);
    assert!(offset_of!(LockBitstream, bitstream_size_in_bytes) == 36);
    assert!(offset_of!(LockBitstream, bitstream_buffer_ptr) == 56);
    assert!(offset_of!(LockBitstream, picture_type) == 64);
    assert!(size_of::<PicParams>() == 3360);
    assert!(offset_of!(PicParams, input_time_stamp) == 24);
    assert!(offset_of!(PicParams, input_buffer) == 40);
    assert!(offset_of!(PicParams, buffer_fmt) == 64);
    assert!(offset_of!(PicParams, rest) == 80);
    assert!(size_of::<FunctionList>() == 2552);
    assert!(offset_of!(FunctionList, get_encode_profile_guid_count) == 24);
    assert!(offset_of!(FunctionList, initialize_encoder) == 96);
    assert!(offset_of!(FunctionList, unlock_input_buffer) == 168);
    assert!(offset_of!(FunctionList, destroy_encoder) == 224);
    assert!(offset_of!(FunctionList, open_encode_session_ex) == 240);
    assert!(offset_of!(FunctionList, reconfigure_encoder) == 264);
    assert!(offset_of!(FunctionList, get_last_error_string) == 304);
    assert!(offset_of!(FunctionList, get_encode_preset_config_ex) == 320);
};
