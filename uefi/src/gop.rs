//! `EFI_GRAPHICS_OUTPUT_PROTOCOL` for the framebuffer the VPU lit on HDMI0: one
//! mode, which an OS draws in directly (`efifb`, `simpledrm`), and `Blt` for a
//! boot loader that draws through it.

use core::ffi::c_void;

use r_efi::efi;
use r_efi::protocols::graphics_output as gop;

use crate::util::{Global, Hex};
use crate::{info, mailbox};

static MODE_INFO: Global<gop::ModeInformation> = Global::new(gop::ModeInformation {
    version: 0,
    horizontal_resolution: 0,
    vertical_resolution: 0,
    pixel_format: gop::PIXEL_BLUE_GREEN_RED_RESERVED_8_BIT_PER_COLOR,
    pixel_information: gop::PixelBitmask { red_mask: 0, green_mask: 0, blue_mask: 0, reserved_mask: 0 },
    pixels_per_scan_line: 0,
});

static MODE: Global<gop::Mode> = Global::new(gop::Mode {
    max_mode: 1,
    mode: 0,
    info: core::ptr::null_mut(),
    size_of_info: core::mem::size_of::<gop::ModeInformation>(),
    frame_buffer_base: 0,
    frame_buffer_size: 0,
});

static PROTOCOL: Global<gop::Protocol> =
    Global::new(gop::Protocol { query_mode, set_mode, blt, mode: core::ptr::null_mut() });

extern "efiapi" fn query_mode(
    _this: *mut gop::Protocol,
    mode: u32,
    size: *mut usize,
    info: *mut *mut gop::ModeInformation,
) -> efi::Status {
    if size.is_null() || info.is_null() || mode != 0 {
        return efi::Status::INVALID_PARAMETER;
    }
    unsafe {
        *size = core::mem::size_of::<gop::ModeInformation>();
        *info = MODE_INFO.get();
    }
    efi::Status::SUCCESS
}

extern "efiapi" fn set_mode(_this: *mut gop::Protocol, mode: u32) -> efi::Status {
    if mode == 0 { efi::Status::SUCCESS } else { efi::Status::UNSUPPORTED }
}

extern "efiapi" fn blt(
    _this: *mut gop::Protocol,
    buffer: *mut gop::BltPixel,
    operation: gop::BltOperation,
    sx: usize,
    sy: usize,
    dx: usize,
    dy: usize,
    width: usize,
    height: usize,
    delta: usize,
) -> efi::Status {
    let mode_info = MODE_INFO.get();
    let (screen_w, screen_h) = (mode_info.horizontal_resolution as usize, mode_info.vertical_resolution as usize);
    let stride = mode_info.pixels_per_scan_line as usize;
    let screen = MODE.get().frame_buffer_base as *mut u32;
    if width == 0 || height == 0 {
        return efi::Status::SUCCESS;
    }
    let inside = |start: usize, length: usize, limit: usize| start.checked_add(length).is_some_and(|end| end <= limit);
    let video = |x: usize, y: usize| unsafe { screen.add(y * stride + x) };
    let buffer_row = |y: usize, x: usize| {
        let bytes = if delta == 0 { width * 4 } else { delta };
        unsafe { (buffer as *mut u8).add(y * bytes + x * 4) as *mut u32 }
    };
    match operation {
        gop::BLT_VIDEO_FILL => {
            if buffer.is_null() || !inside(dx, width, screen_w) || !inside(dy, height, screen_h) {
                return efi::Status::INVALID_PARAMETER;
            }
            let pixel = unsafe { core::ptr::read_unaligned(buffer as *const u32) };
            for y in 0..height {
                for x in 0..width {
                    unsafe { core::ptr::write_volatile(video(dx + x, dy + y), pixel) };
                }
            }
        }
        gop::BLT_VIDEO_TO_BLT_BUFFER => {
            if buffer.is_null() || !inside(sx, width, screen_w) || !inside(sy, height, screen_h) {
                return efi::Status::INVALID_PARAMETER;
            }
            for y in 0..height {
                for x in 0..width {
                    let pixel = unsafe { core::ptr::read_volatile(video(sx + x, sy + y)) };
                    unsafe { core::ptr::write_unaligned(buffer_row(dy + y, dx + x), pixel) };
                }
            }
        }
        gop::BLT_BUFFER_TO_VIDEO => {
            if buffer.is_null() || !inside(dx, width, screen_w) || !inside(dy, height, screen_h) {
                return efi::Status::INVALID_PARAMETER;
            }
            for y in 0..height {
                for x in 0..width {
                    let pixel = unsafe { core::ptr::read_unaligned(buffer_row(sy + y, sx + x)) };
                    unsafe { core::ptr::write_volatile(video(dx + x, dy + y), pixel) };
                }
            }
        }
        gop::BLT_VIDEO_TO_VIDEO => {
            if !(inside(sx, width, screen_w) && inside(sy, height, screen_h) && inside(dx, width, screen_w) && inside(dy, height, screen_h)) {
                return efi::Status::INVALID_PARAMETER;
            }
            let backwards = (sy, sx) < (dy, dx);
            for i in 0..height {
                let y = if backwards { height - 1 - i } else { i };
                for j in 0..width {
                    let x = if backwards { width - 1 - j } else { j };
                    let pixel = unsafe { core::ptr::read_volatile(video(sx + x, sy + y)) };
                    unsafe { core::ptr::write_volatile(video(dx + x, dy + y), pixel) };
                }
            }
        }
        _ => return efi::Status::INVALID_PARAMETER,
    }
    efi::Status::SUCCESS
}

/// `VenHw(<display>)`: what names the display on the console handle, which a
/// loader that matches the handle's path to its console variables needs.
static DEVICE_PATH: [u8; 24] = [
    1, 4, 20, 0, //
    0x3a, 0x8f, 0x1c, 0x6b, 0x2d, 0x44, 0x4e, 0x71, 0x9a, 0x05, 0x7c, 0x31, 0xe0, 0x58, 0x2b, 0x91, //
    0x7f, 0xff, 4, 0,
];

/// Install the protocol on the console handle, as a loader that finds it
/// through the system table expects, when the VPU has lit HDMI0.
pub fn install(console: efi::Handle) {
    let Some(fb) = mailbox::framebuffer() else { return };
    let mode_info = MODE_INFO.get();
    mode_info.horizontal_resolution = fb.width;
    mode_info.vertical_resolution = fb.height;
    mode_info.pixels_per_scan_line = fb.pitch / 4;
    let mode = MODE.get();
    mode.info = mode_info;
    mode.frame_buffer_base = fb.base;
    mode.frame_buffer_size = fb.pitch as usize * fb.height as usize;
    let protocol = PROTOCOL.get();
    protocol.mode = mode;
    let p = protocol as *mut gop::Protocol as *mut c_void;
    let _ = crate::proto::install(console, &r_efi::protocols::device_path::PROTOCOL_GUID, DEVICE_PATH.as_ptr() as *mut c_void);
    if crate::proto::install(console, &gop::PROTOCOL_GUID, p).is_ok() {
        info!("gop", "framebuffer"; at = Hex(fb.base), width = fb.width, height = fb.height);
    }
}
