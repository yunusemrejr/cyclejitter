//! cyclejitter: finds the rhythmic conversations in a network recording and
//! shows which devices talk late, lose messages or stall.

mod analyze;
mod capture;
mod cli;
mod demo;
// The wrappers cover the whole C and C++ interface; the application uses part of it.
#[allow(dead_code)]
mod ffi;
mod json;
mod meaning;
mod output;
mod render;
mod summary;
mod words;

fn main() {
    std::process::exit(cli::run());
}
