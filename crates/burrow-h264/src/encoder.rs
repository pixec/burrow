//! OpenH264's encoder, set up for a remote desktop: screen content, one
//! constrained baseline layer, no B-frames, no lookahead and no periodic
//! keyframes. Rate control budgets bits by the time between frames, since
//! frames come only when the screen changes, and skips a frame rather than
//! overshoot.

use std::ptr::null_mut;

use openh264_sys2::{
    API, CM_BT709, CONSTANT_ID, CP_BT709, DynamicAPI, ENCODER_OPTION_BITRATE,
    ENCODER_OPTION_DATAFORMAT, ENCODER_OPTION_MAX_BITRATE, ISVCEncoder, LEVEL_5_1, LOW_COMPLEXITY,
    PRO_BASELINE, RC_TIMESTAMP_MODE, SBitrateInfo, SCREEN_CONTENT_REAL_TIME, SEncParamExt,
    SFrameBSInfo, SM_FIXEDSLCNUM_SLICE, SM_SINGLE_SLICE, SPATIAL_LAYER_0, SSourcePicture,
    TRC_IEC61966_2_1, videoFormatI420, videoFrameTypeIDR, videoFrameTypeSkip,
};

pub struct Encoder {
    api: DynamicAPI,
    raw: *mut ISVCEncoder,
    size: Option<(usize, usize)>,
    bitrate: u32,
    timestamp: i64,
    info: Box<SFrameBSInfo>,
}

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

fn check(what: &str, code: i32) -> std::io::Result<()> {
    match code {
        0 => Ok(()),
        _ => Err(std::io::Error::other(format!(
            "OpenH264 {what} failed with {code}"
        ))),
    }
}

impl Encoder {
    pub fn new(api: DynamicAPI) -> std::io::Result<Self> {
        let mut raw = null_mut();
        // SAFETY: creating an encoder writes its pointer to `raw`.
        check("create", unsafe { api.WelsCreateSVCEncoder(&mut raw) })?;
        if raw.is_null() {
            return Err(std::io::Error::other("OpenH264 made no encoder"));
        }
        Ok(Self {
            api,
            raw,
            size: None,
            bitrate: 0,
            timestamp: 0,
            info: Box::default(),
        })
    }

    fn vtable(&self) -> &openh264_sys2::ISVCEncoderVtbl {
        // SAFETY: `raw` is the live encoder WelsCreateSVCEncoder returned.
        unsafe { &**self.raw }
    }

    /// (Re)starts the encoder at `width` x `height`; its next frame is an IDR.
    fn start(&mut self, width: usize, height: usize, bitrate: u32) -> std::io::Result<()> {
        let vtable = self.vtable();
        let (Some(defaults), Some(init), Some(uninit), Some(set)) = (
            vtable.GetDefaultParams,
            vtable.InitializeExt,
            vtable.Uninitialize,
            vtable.SetOption,
        ) else {
            return Err(std::io::Error::other("OpenH264's encoder lacks a function"));
        };
        let mut p = SEncParamExt::default();
        // SAFETY: each call gets the live encoder and a valid parameter
        // struct that outlives it.
        unsafe {
            if self.size.is_some() {
                uninit(self.raw);
            }
            check("defaults", defaults(self.raw, &mut p))?;
        }
        let bitrate_c = bitrate.min(i32::MAX as u32) as i32;
        p.iUsageType = SCREEN_CONTENT_REAL_TIME;
        p.iPicWidth = width as i32;
        p.iPicHeight = height as i32;
        p.iRCMode = RC_TIMESTAMP_MODE;
        p.iTargetBitrate = bitrate_c;
        p.iMaxBitrate = bitrate_c;
        p.bEnableFrameSkip = true;
        p.bFixRCOverShoot = true;
        p.fMaxFrameRate = 60.0;
        p.iTemporalLayerNum = 1;
        p.iSpatialLayerNum = 1;
        p.iComplexityMode = LOW_COMPLEXITY;
        p.uiIntraPeriod = 0;
        p.eSpsPpsIdStrategy = CONSTANT_ID;
        p.iEntropyCodingModeFlag = 0;
        p.bEnableSceneChangeDetect = true;
        p.bEnableBackgroundDetection = false;
        p.bEnableAdaptiveQuant = false;
        p.bEnableDenoise = false;
        p.bPrefixNalAddingCtrl = false;
        p.iLoopFilterDisableIdc = 0;
        let threads = if width * height > 1920 * 1080 { 2 } else { 1 };
        p.iMultipleThreadIdc = threads;
        let layer = &mut p.sSpatialLayers[0];
        layer.iVideoWidth = width as i32;
        layer.iVideoHeight = height as i32;
        layer.fFrameRate = 60.0;
        layer.iSpatialBitrate = bitrate_c;
        layer.iMaxSpatialBitrate = bitrate_c;
        layer.uiProfileIdc = PRO_BASELINE;
        layer.uiLevelIdc = LEVEL_5_1;
        layer.sSliceArgument.uiSliceMode = match threads {
            1 => SM_SINGLE_SLICE,
            _ => SM_FIXEDSLCNUM_SLICE,
        };
        layer.sSliceArgument.uiSliceNum = u32::from(threads);
        // sRGB pixels converted with BT.709 coefficients into limited range,
        // as Picture does.
        layer.bVideoSignalTypePresent = true;
        layer.uiVideoFormat = 5;
        layer.bFullRange = false;
        layer.bColorDescriptionPresent = true;
        layer.uiColorPrimaries = CP_BT709 as u8;
        layer.uiTransferCharacteristics = TRC_IEC61966_2_1 as u8;
        layer.uiColorMatrix = CM_BT709 as u8;
        let mut format = videoFormatI420;
        // SAFETY: as above.
        unsafe {
            check("initialize", init(self.raw, &p))?;
            check(
                "set the data format",
                set(
                    self.raw,
                    ENCODER_OPTION_DATAFORMAT,
                    (&raw mut format).cast(),
                ),
            )?;
        }
        self.size = Some((width, height));
        self.bitrate = bitrate;
        Ok(())
    }

    fn set_bitrate(&mut self, bitrate: u32) -> std::io::Result<()> {
        let Some(set) = self.vtable().SetOption else {
            return Err(std::io::Error::other("OpenH264's encoder lacks SetOption"));
        };
        // The ceiling moves first, so the target never exceeds it.
        let options = match bitrate > self.bitrate {
            true => [ENCODER_OPTION_MAX_BITRATE, ENCODER_OPTION_BITRATE],
            false => [ENCODER_OPTION_BITRATE, ENCODER_OPTION_MAX_BITRATE],
        };
        for option in options {
            let mut info = SBitrateInfo {
                iLayer: SPATIAL_LAYER_0,
                iBitrate: bitrate.min(i32::MAX as u32) as i32,
            };
            // SAFETY: both options take a pointer to an SBitrateInfo, which
            // lives across the call.
            let code = unsafe { set(self.raw, option, (&raw mut info).cast()) };
            check("set the bitrate", code)?;
        }
        self.bitrate = bitrate;
        Ok(())
    }

    /// Encodes one picture at `at_ms`, an IDR when `is_key` or the size
    /// changed.
    pub fn encode(
        &mut self,
        planes: &Planes,
        at_ms: i64,
        is_key: bool,
        bitrate: u32,
    ) -> std::io::Result<Encoded> {
        let size = (planes.width, planes.height);
        if self.size != Some(size) {
            self.start(planes.width, planes.height, bitrate)?;
        } else if bitrate != self.bitrate {
            self.set_bitrate(bitrate)?;
        }
        let vtable = self.vtable();
        let (Some(force), Some(encode)) = (vtable.ForceIntraFrame, vtable.EncodeFrame) else {
            return Err(std::io::Error::other("OpenH264's encoder lacks a function"));
        };
        self.timestamp = at_ms.max(self.timestamp + 1);
        let chroma = planes.width / 2;
        let picture = SSourcePicture {
            iColorFormat: videoFormatI420,
            iStride: [planes.width as i32, chroma as i32, chroma as i32, 0],
            pData: [
                planes.y.as_ptr().cast_mut(),
                planes.u.as_ptr().cast_mut(),
                planes.v.as_ptr().cast_mut(),
                null_mut(),
            ],
            iPicWidth: planes.width as i32,
            iPicHeight: planes.height as i32,
            uiTimeStamp: self.timestamp,
            bPsnrY: false,
            bPsnrU: false,
            bPsnrV: false,
        };
        // SAFETY: the planes outlive the call and are only read; the
        // bitstream info is ours and the encoder fills it.
        unsafe {
            if is_key {
                force(self.raw, true);
            }
            check("encode", encode(self.raw, &picture, &mut *self.info))?;
        }
        let info = &*self.info;
        if info.eFrameType == videoFrameTypeSkip {
            return Ok(Encoded {
                is_key: false,
                data: Vec::new(),
            });
        }
        let mut data = Vec::with_capacity(info.iFrameSizeInBytes.max(0) as usize);
        for layer in &info.sLayerInfo[..info.iLayerNum.clamp(0, 128) as usize] {
            // SAFETY: the encoder sets iNalCount lengths and a buffer that
            // holds them all, valid until the next encode.
            let len: i32 = unsafe {
                std::slice::from_raw_parts(layer.pNalLengthInByte, layer.iNalCount.max(0) as usize)
            }
            .iter()
            .sum();
            // SAFETY: as above.
            data.extend_from_slice(unsafe {
                std::slice::from_raw_parts(layer.pBsBuf, len.max(0) as usize)
            });
        }
        Ok(Encoded {
            is_key: info.eFrameType == videoFrameTypeIDR,
            data,
        })
    }
}

impl Drop for Encoder {
    fn drop(&mut self) {
        // SAFETY: tearing down the encoder `new` created, once.
        unsafe {
            if self.size.is_some()
                && let Some(uninit) = self.vtable().Uninitialize
            {
                uninit(self.raw);
            }
            self.api.WelsDestroySVCEncoder(self.raw);
        }
    }
}
