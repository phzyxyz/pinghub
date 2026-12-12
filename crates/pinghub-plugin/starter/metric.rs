// Optional transform for the first panel. See docs/plugins.md.
#![no_std]
#[panic_handler]
fn fail(_: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop()
    }
}

#[no_mangle]
pub extern "C" fn metric(_index: i32, used: f64, total: f64, _: f64, _: f64) -> f64 {
    if total > 0.0 {
        100.0 * used / total
    } else {
        f64::NAN
    }
}
