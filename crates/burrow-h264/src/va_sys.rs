//! The parts of VA-API this helper uses, written by hand from libva 2.17.0's
//! `va/va.h`, `va/va_enc_h264.h` and `va/drm/va_drm.h`
//! (https://github.com/intel/libva/tree/2.17.0), which carry this notice:
//!
//! Copyright (c) 2007-2012 Intel Corporation. All Rights Reserved.
//!
//! Permission is hereby granted, free of charge, to any person obtaining a
//! copy of this software and associated documentation files (the
//! "Software"), to deal in the Software without restriction, including
//! without limitation the rights to use, copy, modify, merge, publish,
//! distribute, sub license, and/or sell copies of the Software, and to
//! permit persons to whom the Software is furnished to do so, subject to
//! the following conditions:
//!
//! The above copyright notice and this permission notice (including the
//! next paragraph) shall be included in all copies or substantial portions
//! of the Software.
//!
//! THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
//! OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
//! MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NON-INFRINGEMENT.
//! IN NO EVENT SHALL INTEL AND/OR ITS SUPPLIERS BE LIABLE FOR
//! ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
//! TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
//! SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

use std::ffi::{c_char, c_int, c_uint, c_void};
use std::io;

use libloading::Library;

pub type Display = *mut c_void;
pub type Status = c_int;
pub type Id = c_uint;

pub const STATUS_SUCCESS: Status = 0;
pub const INVALID_ID: Id = 0xffff_ffff;

pub const PROFILE_H264_MAIN: c_int = 6;
pub const PROFILE_H264_HIGH: c_int = 7;
pub const PROFILE_H264_CONSTRAINED_BASELINE: c_int = 13;
pub const ENTRYPOINT_ENC_SLICE: c_int = 6;
pub const ENTRYPOINT_ENC_SLICE_LP: c_int = 8;

pub const CONFIG_ATTRIB_RT_FORMAT: c_int = 0;
pub const CONFIG_ATTRIB_RATE_CONTROL: c_int = 5;
pub const CONFIG_ATTRIB_ENC_PACKED_HEADERS: c_int = 10;
pub const RT_FORMAT_YUV420: u32 = 1;
pub const RC_CBR: u32 = 2;
pub const RC_VBR: u32 = 4;
pub const ENC_PACKED_HEADER_SEQUENCE: u32 = 1;
pub const ENC_PACKED_HEADER_PICTURE: u32 = 2;

pub const ENC_CODED_BUFFER: c_int = 21;
pub const ENC_SEQUENCE_PARAMETER_BUFFER: c_int = 22;
pub const ENC_PICTURE_PARAMETER_BUFFER: c_int = 23;
pub const ENC_SLICE_PARAMETER_BUFFER: c_int = 24;
pub const ENC_PACKED_HEADER_PARAMETER_BUFFER: c_int = 25;
pub const ENC_PACKED_HEADER_DATA_BUFFER: c_int = 26;
pub const ENC_MISC_PARAMETER_BUFFER: c_int = 27;

pub const MISC_FRAME_RATE: u32 = 0;
pub const MISC_RATE_CONTROL: u32 = 1;
pub const MISC_HRD: u32 = 5;

pub const PACKED_HEADER_SEQUENCE: u32 = 1;
pub const PACKED_HEADER_PICTURE: u32 = 2;

pub const PROGRESSIVE: c_int = 1;
pub const PICTURE_H264_INVALID: u32 = 0x01;
pub const PICTURE_H264_SHORT_TERM_REFERENCE: u32 = 0x08;
pub const FOURCC_NV12: u32 = u32::from_le_bytes(*b"NV12");
pub const LSB_FIRST: u32 = 1;

/// Marks the C structs here, for which all zero bytes is a valid value.
///
/// # Safety
/// Implementors hold only integers, raw pointers and arrays of them.
pub unsafe trait Zeroed: Sized {
    fn zeroed() -> Self {
        // SAFETY: implementors are plain C data, valid when zeroed.
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
pub struct ConfigAttrib {
    pub kind: c_int,
    pub value: u32,
}

#[repr(C)]
pub struct ImageFormat {
    pub fourcc: u32,
    pub byte_order: u32,
    pub bits_per_pixel: u32,
    pub depth: u32,
    pub red_mask: u32,
    pub green_mask: u32,
    pub blue_mask: u32,
    pub alpha_mask: u32,
    pub va_reserved: [u32; 4],
}

#[repr(C)]
pub struct Image {
    pub image_id: Id,
    pub format: ImageFormat,
    pub buf: Id,
    pub width: u16,
    pub height: u16,
    pub data_size: u32,
    pub num_planes: u32,
    pub pitches: [u32; 3],
    pub offsets: [u32; 3],
    pub num_palette_entries: i32,
    pub entry_bytes: i32,
    pub component_order: [i8; 4],
    pub va_reserved: [u32; 4],
}

#[repr(C)]
pub struct CodedBufferSegment {
    pub size: u32,
    pub bit_offset: u32,
    pub status: u32,
    pub reserved: u32,
    pub buf: *mut c_void,
    pub next: *mut c_void,
    pub va_reserved: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PictureH264 {
    pub picture_id: Id,
    pub frame_idx: u32,
    pub flags: u32,
    pub top_field_order_cnt: i32,
    pub bottom_field_order_cnt: i32,
    pub va_reserved: [u32; 4],
}

impl PictureH264 {
    pub const INVALID: Self = Self {
        picture_id: INVALID_ID,
        frame_idx: 0,
        flags: PICTURE_H264_INVALID,
        top_field_order_cnt: 0,
        bottom_field_order_cnt: 0,
        va_reserved: [0; 4],
    };
}

/// `VAEncSequenceParameterBufferH264`.
#[repr(C)]
pub struct SequenceH264 {
    pub seq_parameter_set_id: u8,
    pub level_idc: u8,
    pub intra_period: u32,
    pub intra_idr_period: u32,
    pub ip_period: u32,
    pub bits_per_second: u32,
    pub max_num_ref_frames: u32,
    pub picture_width_in_mbs: u16,
    pub picture_height_in_mbs: u16,
    /// chroma_format_idc:2, frame_mbs_only_flag:1, mb_adaptive_frame_field_flag:1,
    /// seq_scaling_matrix_present_flag:1, direct_8x8_inference_flag:1,
    /// log2_max_frame_num_minus4:4, pic_order_cnt_type:2,
    /// log2_max_pic_order_cnt_lsb_minus4:4, delta_pic_order_always_zero_flag:1
    pub seq_fields: u32,
    pub bit_depth_luma_minus8: u8,
    pub bit_depth_chroma_minus8: u8,
    pub num_ref_frames_in_pic_order_cnt_cycle: u8,
    pub offset_for_non_ref_pic: i32,
    pub offset_for_top_to_bottom_field: i32,
    pub offset_for_ref_frame: [i32; 256],
    pub frame_cropping_flag: u8,
    pub frame_crop_left_offset: u32,
    pub frame_crop_right_offset: u32,
    pub frame_crop_top_offset: u32,
    pub frame_crop_bottom_offset: u32,
    pub vui_parameters_present_flag: u8,
    /// aspect_ratio_info_present_flag:1, timing_info_present_flag:1,
    /// bitstream_restriction_flag:1, log2_max_mv_length_horizontal:5,
    /// log2_max_mv_length_vertical:5, fixed_frame_rate_flag:1,
    /// low_delay_hrd_flag:1, motion_vectors_over_pic_boundaries_flag:1
    pub vui_fields: u32,
    pub aspect_ratio_idc: u8,
    pub sar_width: u32,
    pub sar_height: u32,
    pub num_units_in_tick: u32,
    pub time_scale: u32,
    pub va_reserved: [u32; 4],
}

/// `VAEncPictureParameterBufferH264`.
#[repr(C)]
pub struct PictureParameterH264 {
    pub curr_pic: PictureH264,
    pub reference_frames: [PictureH264; 16],
    pub coded_buf: Id,
    pub pic_parameter_set_id: u8,
    pub seq_parameter_set_id: u8,
    pub last_picture: u8,
    pub frame_num: u16,
    pub pic_init_qp: u8,
    pub num_ref_idx_l0_active_minus1: u8,
    pub num_ref_idx_l1_active_minus1: u8,
    pub chroma_qp_index_offset: i8,
    pub second_chroma_qp_index_offset: i8,
    /// idr_pic_flag:1, reference_pic_flag:2, entropy_coding_mode_flag:1,
    /// weighted_pred_flag:1, weighted_bipred_idc:2, constrained_intra_pred_flag:1,
    /// transform_8x8_mode_flag:1, deblocking_filter_control_present_flag:1, ...
    pub pic_fields: u32,
    pub va_reserved: [u32; 4],
}

/// `VAEncSliceParameterBufferH264`.
#[repr(C)]
pub struct SliceH264 {
    pub macroblock_address: u32,
    pub num_macroblocks: u32,
    pub macroblock_info: Id,
    pub slice_type: u8,
    pub pic_parameter_set_id: u8,
    pub idr_pic_id: u16,
    pub pic_order_cnt_lsb: u16,
    pub delta_pic_order_cnt_bottom: i32,
    pub delta_pic_order_cnt: [i32; 2],
    pub direct_spatial_mv_pred_flag: u8,
    pub num_ref_idx_active_override_flag: u8,
    pub num_ref_idx_l0_active_minus1: u8,
    pub num_ref_idx_l1_active_minus1: u8,
    pub ref_pic_list0: [PictureH264; 32],
    pub ref_pic_list1: [PictureH264; 32],
    /// The weighted prediction tables, from `luma_log2_weight_denom` to
    /// `chroma_offset_l1`.
    pub weights: [u8; 778],
    pub cabac_init_idc: u8,
    pub slice_qp_delta: i8,
    pub disable_deblocking_filter_idc: u8,
    pub slice_alpha_c0_offset_div2: i8,
    pub slice_beta_offset_div2: i8,
    pub va_reserved: [u32; 4],
}

#[repr(C)]
pub struct PackedHeaderParameter {
    pub kind: u32,
    pub bit_length: u32,
    pub has_emulation_bytes: u8,
    pub va_reserved: [u32; 4],
}

/// A `VAEncMiscParameterBuffer` holding one `T`.
#[repr(C)]
pub struct Misc<T> {
    pub kind: u32,
    pub data: T,
}

#[repr(C)]
pub struct RateControl {
    pub bits_per_second: u32,
    pub target_percentage: u32,
    pub window_size: u32,
    pub initial_qp: u32,
    pub min_qp: u32,
    pub basic_unit_size: u32,
    /// reset:1, disable_frame_skip:1, disable_bit_stuffing:1, ...
    pub rc_flags: u32,
    pub icq_quality_factor: u32,
    pub max_qp: u32,
    pub quality_factor: u32,
    pub target_frame_size: u32,
    pub va_reserved: [u32; 4],
}

#[repr(C)]
pub struct FrameRate {
    pub framerate: u32,
    pub framerate_flags: u32,
    pub va_reserved: [u32; 4],
}

#[repr(C)]
pub struct Hrd {
    pub initial_buffer_fullness: u32,
    pub buffer_size: u32,
    pub va_reserved: [u32; 4],
}

// SAFETY: each is plain C data of integers and raw pointers.
unsafe impl Zeroed for Image {}
unsafe impl Zeroed for SequenceH264 {}
unsafe impl Zeroed for PictureParameterH264 {}
unsafe impl Zeroed for SliceH264 {}
unsafe impl Zeroed for RateControl {}
unsafe impl Zeroed for FrameRate {}
unsafe impl Zeroed for Hrd {}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<ConfigAttrib>() == 8);
    assert!(size_of::<ImageFormat>() == 48);
    assert!(size_of::<Image>() == 120);
    assert!(offset_of!(Image, pitches) == 68);
    assert!(size_of::<CodedBufferSegment>() == 48);
    assert!(size_of::<PictureH264>() == 36);
    assert!(size_of::<SequenceH264>() == 1132);
    assert!(offset_of!(SequenceH264, seq_fields) == 28);
    assert!(offset_of!(SequenceH264, frame_cropping_flag) == 1068);
    assert!(offset_of!(SequenceH264, vui_fields) == 1092);
    assert!(size_of::<PictureParameterH264>() == 648);
    assert!(offset_of!(PictureParameterH264, coded_buf) == 612);
    assert!(offset_of!(PictureParameterH264, frame_num) == 620);
    assert!(offset_of!(PictureParameterH264, pic_fields) == 628);
    assert!(size_of::<SliceH264>() == 3140);
    assert!(offset_of!(SliceH264, ref_pic_list1) == 1188);
    assert!(offset_of!(SliceH264, cabac_init_idc) == 3118);
    assert!(size_of::<PackedHeaderParameter>() == 28);
    assert!(size_of::<RateControl>() == 60);
    assert!(size_of::<FrameRate>() == 24);
    assert!(size_of::<Hrd>() == 24);
    assert!(size_of::<Misc<RateControl>>() == 64);
};

pub type MessageCallback = Option<unsafe extern "C" fn(*mut c_void, *const c_char)>;

macro_rules! functions {
    ($($lib:ident.$name:ident: fn($($arg:ty),*) -> $ret:ty;)*) => {
        /// libva's entry points, valid while the libraries they came from are
        /// loaded.
        #[allow(non_snake_case)]
        pub struct Functions {
            $(pub $name: unsafe extern "C" fn($($arg),*) -> $ret,)*
        }

        impl Functions {
            pub fn load(va: &Library, drm: &Library) -> io::Result<Self> {
                Ok(Self {
                    $($name: {
                        let name = concat!(stringify!($name), "\0").as_bytes();
                        let lib = if stringify!($lib) == "drm" { drm } else { va };
                        // SAFETY: the symbol has the C signature declared here.
                        unsafe { *lib.get(name).map_err(|err| {
                            io::Error::other(format!("libva lacks {}: {err}", stringify!($name)))
                        })? }
                    },)*
                })
            }
        }
    };
}

functions! {
    drm.vaGetDisplayDRM: fn(c_int) -> Display;
    va.vaInitialize: fn(Display, *mut c_int, *mut c_int) -> Status;
    va.vaTerminate: fn(Display) -> Status;
    va.vaErrorStr: fn(Status) -> *const c_char;
    va.vaSetInfoCallback: fn(Display, MessageCallback, *mut c_void) -> MessageCallback;
    va.vaMaxNumEntrypoints: fn(Display) -> c_int;
    va.vaQueryConfigEntrypoints: fn(Display, c_int, *mut c_int, *mut c_int) -> Status;
    va.vaGetConfigAttributes: fn(Display, c_int, c_int, *mut ConfigAttrib, c_int) -> Status;
    va.vaCreateConfig: fn(Display, c_int, c_int, *mut ConfigAttrib, c_int, *mut Id) -> Status;
    va.vaDestroyConfig: fn(Display, Id) -> Status;
    va.vaCreateSurfaces: fn(Display, c_uint, c_uint, c_uint, *mut Id, c_uint, *mut c_void, c_uint) -> Status;
    va.vaDestroySurfaces: fn(Display, *mut Id, c_int) -> Status;
    va.vaCreateContext: fn(Display, Id, c_int, c_int, c_int, *mut Id, c_int, *mut Id) -> Status;
    va.vaDestroyContext: fn(Display, Id) -> Status;
    va.vaCreateBuffer: fn(Display, Id, c_int, c_uint, c_uint, *mut c_void, *mut Id) -> Status;
    va.vaDestroyBuffer: fn(Display, Id) -> Status;
    va.vaMapBuffer: fn(Display, Id, *mut *mut c_void) -> Status;
    va.vaUnmapBuffer: fn(Display, Id) -> Status;
    va.vaCreateImage: fn(Display, *mut ImageFormat, c_int, c_int, *mut Image) -> Status;
    va.vaDestroyImage: fn(Display, Id) -> Status;
    va.vaPutImage: fn(Display, Id, Id, c_int, c_int, c_uint, c_uint, c_int, c_int, c_uint, c_uint) -> Status;
    va.vaBeginPicture: fn(Display, Id, Id) -> Status;
    va.vaRenderPicture: fn(Display, Id, *mut Id, c_int) -> Status;
    va.vaEndPicture: fn(Display, Id) -> Status;
    va.vaSyncSurface: fn(Display, Id) -> Status;
}
