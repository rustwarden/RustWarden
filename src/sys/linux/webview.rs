//! The thinkbroadband sign-in browser. Windows uses WebView2; Linux will use WebKitGTK.

pub const HOST: &str = "https://www.thinkbroadband.com";
pub const NEED_LOGIN: &str = "Sign in to thinkbroadband again.";
pub static CHECK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn on_site(url: &str) -> bool {
    url == HOST || url.strip_prefix(HOST).is_some_and(|rest| rest.starts_with(['/', '?', '#']))
}

pub fn sign_out() -> std::io::Result<()> {
    Ok(())
}

pub fn run(_args: &[String]) -> i32 {
    1
}

pub fn sign_in() -> Result<(), String> {
    Err("Signing in to thinkbroadband isn't supported on Linux yet".into())
}

pub fn fetch(_urls: &[String]) -> Result<Vec<(u16, String)>, String> {
    Err("thinkbroadband isn't supported on Linux yet".into())
}

/// Where the sign-in browser keeps its profile.
pub fn profile_dir() -> std::path::PathBuf {
    crate::settings::data_dir().join("webview")
}
