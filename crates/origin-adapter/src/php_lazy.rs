//! Lazy `dlopen` loader for `libphp.so` with in-process PHP Embed SAPI + `php-cgi` fallback.
//!
//! Zero startup cost and zero memory overhead when no route uses `handler = "php-embed"`.

use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::BodyExt;
use tokio::io::AsyncWriteExt;
use unysrv_edge_ingress::{BoxHttpBody, IsHttps, full_body};

use crate::config::PhpConfig;

#[cfg(feature = "php-embed")]
mod embed_ffi {
    use std::collections::HashMap;
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int, c_uchar, c_uint, c_void};
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::{Mutex, OnceLock, mpsc};

    use anyhow::anyhow;
    use bytes::Bytes;
    use http::header::{HeaderName, HeaderValue};
    use http::{HeaderMap, StatusCode};
    use libloading::Library;
    use std::sync::Arc;

    #[repr(C)]
    pub struct ZendLlist {
        pub head: *mut c_void,
        pub tail: *mut c_void,
        pub count: usize,
        pub size: usize,
        pub dtor: *const c_void,
        pub persistent: c_uchar,
        pub traverse_ptr: *mut c_void,
    }

    #[repr(C)]
    pub struct SapiHeaderStruct {
        pub header: *mut c_char,
        pub header_len: usize,
    }

    #[repr(C)]
    pub struct SapiHeadersStruct {
        pub headers: ZendLlist,
        pub http_response_code: c_int,
        pub send_default_content_type: c_uchar,
        pub mimetype: *mut c_char,
        pub http_status_line: *mut c_char,
    }

    #[repr(C)]
    pub struct SapiRequestInfo {
        pub request_method: *const c_char,
        pub query_string: *mut c_char,
        pub cookie_data: *mut c_char,
        pub content_length: i64,
        pub path_translated: *mut c_char,
        pub request_uri: *mut c_char,
        pub request_body: *mut c_void,
        pub content_type: *const c_char,
        pub headers_only: bool,
        pub no_headers: bool,
        pub headers_read: bool,
        pub post_entry: *mut c_void,
        pub content_type_dup: *mut c_char,
        pub auth_user: *mut c_char,
        pub auth_password: *mut c_char,
        pub auth_digest: *mut c_char,
        pub argv0: *mut c_char,
        pub current_user: *mut c_char,
        pub current_user_length: c_int,
        pub argc: c_int,
        pub argv: *mut *mut c_char,
        pub proto_num: c_int,
    }

    #[repr(C)]
    pub struct SapiRequestParseBodyOptionCache {
        pub set: bool,
        pub value: i64,
    }

    #[repr(C)]
    pub struct SapiRequestParseBodyContext {
        pub throw_exceptions: bool,
        pub options_cache: [SapiRequestParseBodyOptionCache; 5],
    }

    #[repr(C)]
    pub struct SapiGlobalsStruct {
        pub server_context: *mut c_void,
        pub request_info: SapiRequestInfo,
        pub sapi_headers: SapiHeadersStruct,
        pub read_post_bytes: i64,
        pub post_read: c_uchar,
        pub headers_sent: c_uchar,
        pub global_stat: [u8; 144], // struct stat on x86_64 Linux (144 bytes)
        pub default_mimetype: *mut c_char,
        pub default_charset: *mut c_char,
        pub rfc1867_uploaded_files: *mut c_void,
        pub post_max_size: i64,
        pub options: c_int,
        pub sapi_started: bool,
        pub global_request_time: f64,
        pub known_post_content_types: [u8; 56], // HashTable (56 bytes on 64-bit)
        pub callback_func: [u8; 16],            // zval (16 bytes)
        pub fci_cache: [u8; 24],                // zend_fcall_info_cache
        pub request_parse_body_context: SapiRequestParseBodyContext,
    }

    #[repr(C)]
    pub struct SapiModuleStruct {
        pub name: *mut c_char,
        pub pretty_name: *mut c_char,
        pub startup: Option<unsafe extern "C" fn(*mut SapiModuleStruct) -> c_int>,
        pub shutdown: Option<unsafe extern "C" fn(*mut SapiModuleStruct) -> c_int>,
        pub activate: Option<unsafe extern "C" fn() -> c_int>,
        pub deactivate: Option<unsafe extern "C" fn() -> c_int>,
        pub ub_write: Option<unsafe extern "C" fn(*const c_char, usize) -> usize>,
        pub flush: Option<unsafe extern "C" fn(*mut c_void)>,
        pub get_stat: Option<unsafe extern "C" fn() -> *mut c_void>,
        pub getenv: Option<unsafe extern "C" fn(*const c_char, usize) -> *mut c_char>,
        pub sapi_error: *const c_void,
        pub header_handler:
            Option<unsafe extern "C" fn(*mut SapiHeaderStruct, c_uint, *mut SapiHeadersStruct) -> c_int>,
        pub send_headers: Option<unsafe extern "C" fn(*mut SapiHeadersStruct) -> c_int>,
        pub send_header: Option<unsafe extern "C" fn(*mut SapiHeaderStruct, *mut c_void)>,
        pub read_post: Option<unsafe extern "C" fn(*mut c_char, usize) -> usize>,
        pub read_cookies: Option<unsafe extern "C" fn() -> *mut c_char>,
        pub register_server_variables: Option<unsafe extern "C" fn(*mut c_void)>,
        pub log_message: Option<unsafe extern "C" fn(*const c_char, c_int)>,
        pub get_request_time: Option<unsafe extern "C" fn(*mut f64) -> c_int>,
        pub terminate_process: Option<unsafe extern "C" fn()>,
        pub php_ini_path_override: *mut c_char,
        pub default_post_reader: Option<unsafe extern "C" fn()>,
        pub treat_data: Option<unsafe extern "C" fn(c_int, *mut c_char, *mut c_void)>,
        pub executable_location: *mut c_char,
        pub php_ini_ignore: c_int,
        pub php_ini_ignore_cwd: c_int,
        pub get_fd: Option<unsafe extern "C" fn(*mut c_int) -> c_int>,
        pub force_http_10: Option<unsafe extern "C" fn() -> c_int>,
        pub get_target_uid: Option<unsafe extern "C" fn(*mut u32) -> c_int>,
        pub get_target_gid: Option<unsafe extern "C" fn(*mut u32) -> c_int>,
        pub input_filter:
            Option<unsafe extern "C" fn(c_int, *const c_char, *mut *mut c_char, usize, *mut usize) -> c_uint>,
        pub ini_defaults: Option<unsafe extern "C" fn(*mut c_void)>,
        pub phpinfo_as_text: c_int,
        pub ini_entries: *const c_char,
        pub additional_functions: *const c_void,
        pub input_filter_init: Option<unsafe extern "C" fn() -> c_uint>,
    }

    #[repr(C)]
    pub struct ZendFileHandle {
        pub handle: [u8; 40], // union { FILE *fp; zend_stream stream; } (40 bytes on 64-bit)
        pub filename: *mut c_void,
        pub opened_path: *mut c_void,
        pub type_: u8,
        pub primary_script: bool,
        pub in_list: bool,
        pub buf: *mut c_char,
        pub len: usize,
    }

    #[derive(Default)]
    struct CaptureState {
        body: Vec<u8>,
        headers: Vec<(String, String)>,
        status: u16,
    }

    #[derive(Default)]
    struct ActiveRequest {
        post_body: Vec<u8>,
        cursor: usize,
        cookie: Option<CString>,
        server_vars: HashMap<String, String>,
    }

    static CAPTURE: OnceLock<Mutex<CaptureState>> = OnceLock::new();
    static ACTIVE_REQ: OnceLock<Mutex<ActiveRequest>> = OnceLock::new();
    static REGISTER_VAR_FN: OnceLock<unsafe extern "C" fn(*const c_char, *const c_char, *mut c_void)> =
        OnceLock::new();

    const SAPI_HEADER_REPLACE: c_uint = 0;
    const SAPI_HEADER_ADD: c_uint = 1;

    unsafe extern "C" fn ub_write_hook(str_: *const c_char, len: usize) -> usize {
        if str_.is_null() || len == 0 {
            return 0;
        }
        if let Some(lock) = CAPTURE.get() {
            let slice = unsafe { std::slice::from_raw_parts(str_ as *const u8, len) };
            if let Ok(mut cap) = lock.lock() {
                cap.body.extend_from_slice(slice);
            }
        }
        len
    }

    unsafe extern "C" fn header_handler_hook(
        sapi_header: *mut SapiHeaderStruct,
        op: c_uint,
        _sapi_headers: *mut SapiHeadersStruct,
    ) -> c_int {
        if sapi_header.is_null() {
            return 0;
        }
        if op == SAPI_HEADER_ADD || op == SAPI_HEADER_REPLACE {
            let bytes = unsafe {
                std::slice::from_raw_parts((*sapi_header).header as *const u8, (*sapi_header).header_len)
            };
            if let Ok(s) = std::str::from_utf8(bytes) {
                let trimmed = s.trim_matches(|c| c == '\r' || c == '\n');
                if let Some(rest) = trimmed
                    .strip_prefix("Status:")
                    .or_else(|| trimmed.strip_prefix("status:"))
                {
                    if let Some(code) = rest.trim().split_whitespace().next()
                        && let Ok(code) = code.parse::<u16>()
                        && let Some(lock) = CAPTURE.get()
                        && let Ok(mut cap) = lock.lock()
                    {
                        cap.status = code;
                    }
                } else if let Some((name, val)) = trimmed.split_once(':')
                    && let Some(lock) = CAPTURE.get()
                    && let Ok(mut cap) = lock.lock()
                {
                    let hname = name.trim().to_string();
                    let hval = val.trim().to_string();
                    if op == SAPI_HEADER_REPLACE && !hname.eq_ignore_ascii_case("set-cookie") {
                        cap.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(&hname));
                    }
                    cap.headers.push((hname, hval));
                }
            }
        }
        0
    }

    unsafe extern "C" fn send_headers_hook(sapi_headers: *mut SapiHeadersStruct) -> c_int {
        if !sapi_headers.is_null()
            && let Some(lock) = CAPTURE.get()
            && let Ok(mut cap) = lock.lock()
        {
            let code = unsafe { (*sapi_headers).http_response_code };
            if code > 0 {
                cap.status = code as u16;
            }
        }
        0
    }

    unsafe extern "C" fn read_post_hook(buf: *mut c_char, count: usize) -> usize {
        if buf.is_null() || count == 0 {
            return 0;
        }
        if let Some(lock) = ACTIVE_REQ.get()
            && let Ok(mut req) = lock.lock()
        {
            if req.cursor >= req.post_body.len() {
                return 0;
            }
            let n = (req.post_body.len() - req.cursor).min(count);
            unsafe {
                ptr::copy_nonoverlapping(req.post_body.as_ptr().add(req.cursor), buf as *mut u8, n);
            }
            req.cursor += n;
            return n;
        }
        0
    }

    unsafe extern "C" fn read_cookies_hook() -> *mut c_char {
        if let Some(lock) = ACTIVE_REQ.get()
            && let Ok(req) = lock.lock()
            && let Some(ref cookie) = req.cookie
        {
            return cookie.as_ptr() as *mut c_char;
        }
        ptr::null_mut()
    }

    unsafe extern "C" fn register_server_variables_hook(track_vars: *mut c_void) {
        if track_vars.is_null() {
            return;
        }
        let Some(&reg_fn) = REGISTER_VAR_FN.get() else {
            return;
        };
        if let Some(lock) = ACTIVE_REQ.get()
            && let Ok(req) = lock.lock()
        {
            for (k, v) in &req.server_vars {
                if let (Ok(ck), Ok(cv)) = (CString::new(k.as_str()), CString::new(v.as_str())) {
                    unsafe { reg_fn(ck.as_ptr(), cv.as_ptr(), track_vars) };
                }
            }
        }
    }

    unsafe extern "C" fn log_message_hook(msg: *const c_char, _syslog_type: c_int) {
        if msg.is_null() {
            return;
        }
        if let Ok(s) = unsafe { CStr::from_ptr(msg) }.to_str() {
            tracing::warn!(target: "php", "{s}");
        }
    }

    pub struct EmbedJob {
        pub script_path: PathBuf,
        pub server_vars: HashMap<String, String>,
        pub post_body: Vec<u8>,
        pub content_type: String,
        pub cookie: Option<String>,
        pub reply: mpsc::SyncSender<Result<(StatusCode, HeaderMap, Bytes), String>>,
    }

    pub fn spawn_embed_worker(lib: Arc<Library>) -> anyhow::Result<mpsc::SyncSender<EmbedJob>> {
        let (tx, rx) = mpsc::sync_channel::<EmbedJob>(64);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);

        std::thread::Builder::new()
            .name("unysrv-php-embed".to_string())
            .spawn(move || unsafe {
                let Ok(php_embed_init) = lib.get::<unsafe extern "C" fn(c_int, *mut *mut c_char) -> c_int>(b"php_embed_init\0") else {
                    let _ = init_tx.send(Err("missing symbol php_embed_init".into()));
                    return;
                };
                let Ok(php_embed_shutdown) = lib.get::<unsafe extern "C" fn()>(b"php_embed_shutdown\0") else {
                    let _ = init_tx.send(Err("missing symbol php_embed_shutdown".into()));
                    return;
                };
                let Ok(php_request_startup) = lib.get::<unsafe extern "C" fn() -> c_int>(b"php_request_startup\0") else {
                    let _ = init_tx.send(Err("missing symbol php_request_startup".into()));
                    return;
                };
                let Ok(php_request_shutdown) = lib.get::<unsafe extern "C" fn(*mut c_void)>(b"php_request_shutdown\0") else {
                    let _ = init_tx.send(Err("missing symbol php_request_shutdown".into()));
                    return;
                };
                let Ok(php_output_start_default) = lib.get::<unsafe extern "C" fn() -> c_int>(b"php_output_start_default\0") else {
                    let _ = init_tx.send(Err("missing symbol php_output_start_default".into()));
                    return;
                };
                let Ok(php_output_get_contents) = lib.get::<unsafe extern "C" fn(*mut [u64; 2]) -> c_int>(b"php_output_get_contents\0") else {
                    let _ = init_tx.send(Err("missing symbol php_output_get_contents".into()));
                    return;
                };
                let Ok(php_output_end) = lib.get::<unsafe extern "C" fn() -> c_int>(b"php_output_end\0") else {
                    let _ = init_tx.send(Err("missing symbol php_output_end".into()));
                    return;
                };
                let Ok(php_execute_script) = lib.get::<unsafe extern "C" fn(*mut ZendFileHandle) -> bool>(b"php_execute_script\0") else {
                    let _ = init_tx.send(Err("missing symbol php_execute_script".into()));
                    return;
                };
                let Ok(zend_stream_init_filename) = lib.get::<unsafe extern "C" fn(*mut ZendFileHandle, *const c_char)>(b"zend_stream_init_filename\0") else {
                    let _ = init_tx.send(Err("missing symbol zend_stream_init_filename".into()));
                    return;
                };
                let Ok(zend_destroy_file_handle) = lib.get::<unsafe extern "C" fn(*mut ZendFileHandle)>(b"zend_destroy_file_handle\0") else {
                    let _ = init_tx.send(Err("missing symbol zend_destroy_file_handle".into()));
                    return;
                };
                let Ok(zend_eval_string) = lib.get::<unsafe extern "C" fn(*const c_char, *mut c_void, *const c_char) -> c_int>(b"zend_eval_string\0") else {
                    let _ = init_tx.send(Err("missing symbol zend_eval_string".into()));
                    return;
                };
                let Ok(php_register_variable) = lib.get::<unsafe extern "C" fn(*const c_char, *const c_char, *mut c_void)>(b"php_register_variable\0") else {
                    let _ = init_tx.send(Err("missing symbol php_register_variable".into()));
                    return;
                };
                let embed_module = match lib.get::<*mut SapiModuleStruct>(b"php_embed_module\0") {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = init_tx.send(Err(format!("missing symbol php_embed_module: {e}")));
                        return;
                    }
                };
                let sapi_globals = match lib.get::<*mut SapiGlobalsStruct>(b"sapi_globals\0") {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = init_tx.send(Err(format!("missing symbol sapi_globals: {e}")));
                        return;
                    }
                };

                let _ = CAPTURE.get_or_init(|| Mutex::new(CaptureState::default()));
                let _ = ACTIVE_REQ.get_or_init(|| Mutex::new(ActiveRequest::default()));
                let _ = REGISTER_VAR_FN.set(*php_register_variable);

                let module: *mut SapiModuleStruct = embed_module.into_raw().into_raw() as *mut SapiModuleStruct;
                let sg: *mut SapiGlobalsStruct = sapi_globals.into_raw().into_raw() as *mut SapiGlobalsStruct;
                (*module).ub_write = Some(ub_write_hook);
                (*module).header_handler = Some(header_handler_hook);
                (*module).send_headers = Some(send_headers_hook);
                (*module).read_post = Some(read_post_hook);
                (*module).read_cookies = Some(read_cookies_hook);
                (*module).register_server_variables = Some(register_server_variables_hook);
                (*module).log_message = Some(log_message_hook);

                let ini = CString::new("display_errors=0\nlog_errors=1\nimplicit_flush=0\nopcache.enable=1\nopcache.enable_cli=1\n").unwrap();
                (*module).ini_entries = ini.as_ptr();

                let arg0 = CString::new("unysrv").unwrap();
                let mut argv = [arg0.as_ptr() as *mut c_char, ptr::null_mut()];
                if php_embed_init(1, argv.as_mut_ptr()) != 0 {
                    let _ = init_tx.send(Err("php_embed_init returned non-zero".into()));
                    return;
                }
                // Shut down the initial boot request created by php_embed_init.
                php_request_shutdown(ptr::null_mut());
                let _ = init_tx.send(Ok(()));

                while let Ok(job) = rx.recv() {
                    let res = (|| -> Result<(StatusCode, HeaderMap, Bytes), String> {
                        if let Ok(mut cap) = CAPTURE.get().unwrap().lock() {
                            cap.body.clear();
                            cap.headers.clear();
                            cap.status = 200;
                        }
                        let cookie_c = job.cookie.as_deref().and_then(|c| CString::new(c).ok());
                        if let Ok(mut active) = ACTIVE_REQ.get().unwrap().lock() {
                            active.post_body = job.post_body;
                            active.cursor = 0;
                            active.cookie = cookie_c.clone();
                            active.server_vars = job.server_vars.clone();
                        }

                        let method_c = CString::new(
                            job.server_vars.get("REQUEST_METHOD").map(|s| s.as_str()).unwrap_or("GET"),
                        ).unwrap();
                        let uri_c = CString::new(
                            job.server_vars.get("REQUEST_URI").map(|s| s.as_str()).unwrap_or("/"),
                        ).unwrap();
                        let query_c = CString::new(
                            job.server_vars.get("QUERY_STRING").map(|s| s.as_str()).unwrap_or(""),
                        ).unwrap();
                        let script_str = job.script_path.to_string_lossy().into_owned();
                        let script_c = CString::new(script_str.as_str())
                            .map_err(|e| format!("invalid script path: {e}"))?;
                        let ct_c = CString::new(job.content_type.as_str()).unwrap();
                        let argv0_c = CString::new("unysrv").unwrap();

                        // sg is already resolved from sapi_globals.into_raw().into_raw()
                        (*sg).request_info.request_method = method_c.as_ptr();
                        (*sg).request_info.query_string = query_c.as_ptr() as *mut c_char;
                        (*sg).request_info.request_uri = uri_c.as_ptr() as *mut c_char;
                        (*sg).request_info.path_translated = script_c.as_ptr() as *mut c_char;
                        (*sg).request_info.content_type = ct_c.as_ptr();
                        (*sg).request_info.content_length = ACTIVE_REQ.get().unwrap().lock().unwrap().post_body.len() as i64;
                        (*sg).request_info.cookie_data = cookie_c
                            .as_ref()
                            .map(|c| c.as_ptr() as *mut c_char)
                            .unwrap_or(ptr::null_mut());
                        (*sg).read_post_bytes = 0;
                        (*sg).post_read = 0;

                        if php_request_startup() != 0 {
                            return Err("php_request_startup failed".into());
                        }

                        (*sg).request_info.headers_only = false;
                        (*sg).request_info.no_headers = false;
                        (*sg).request_info.headers_read = false;
                        (*sg).request_info.argv0 = argv0_c.as_ptr() as *mut c_char;
                        (*sg).request_info.proto_num = 1001;
                        (*sg).sapi_headers.http_response_code = 200;

                        if let Some(parent) = job.script_path.parent() {
                            let _ = std::env::set_current_dir(parent);
                        }

                        php_output_start_default();

                        // Ensure $_GET, $_POST, and $_REQUEST are populated in Embed SAPI.
                        let bootstrap = CString::new(concat!(
                            "if (isset($_SERVER['QUERY_STRING']) && $_SERVER['QUERY_STRING'] !== '' && empty($_GET)) { parse_str($_SERVER['QUERY_STRING'], $_GET); }",
                            "if (($_SERVER['REQUEST_METHOD'] ?? '') === 'POST' && empty($_POST) && stripos($_SERVER['CONTENT_TYPE'] ?? '', 'application/x-www-form-urlencoded') !== false) { $raw = file_get_contents('php://input'); if ($raw !== false && $raw !== '') { parse_str($raw, $_POST); } }",
                            "$_REQUEST = array_merge($_GET ?? [], $_POST ?? [], $_COOKIE ?? []);"
                        )).unwrap();
                        let bootstrap_name = CString::new("unysrv_bootstrap").unwrap();
                        zend_eval_string(bootstrap.as_ptr(), ptr::null_mut(), bootstrap_name.as_ptr());

                        let mut fh = std::mem::zeroed::<ZendFileHandle>();
                        zend_stream_init_filename(&mut fh, script_c.as_ptr());
                        fh.primary_script = true;
                        let ok = php_execute_script(&mut fh);

                        let mut zval_buf: [u64; 2] = [0; 2];
                        let got = php_output_get_contents(&mut zval_buf);
                        let mut out_body = Vec::new();
                        if got == 0 && zval_buf[0] != 0 {
                            #[repr(C)]
                            struct ZendStringHdr {
                                _gc: u64,
                                _h: u64,
                                len: usize,
                                val: [u8; 1],
                            }
                            let zs = zval_buf[0] as *const ZendStringHdr;
                            let len = (*zs).len;
                            if len > 0 && len < 64 * 1024 * 1024 {
                                let ptr = (*zs).val.as_ptr();
                                out_body.extend_from_slice(std::slice::from_raw_parts(ptr, len));
                            }
                        }
                        php_output_end();
                        zend_destroy_file_handle(&mut fh);

                        php_request_shutdown(ptr::null_mut());

                        let cap = CAPTURE.get().unwrap().lock().unwrap();
                        if !cap.body.is_empty() {
                            out_body = cap.body.clone();
                        }
                        tracing::debug!(ok, got, body_len = out_body.len(), headers = cap.headers.len(), "php_execute_script finished");
                        let status = StatusCode::from_u16(cap.status).unwrap_or(StatusCode::OK);
                        let mut headers = HeaderMap::new();
                        for (k, v) in &cap.headers {
                            if let (Ok(hn), Ok(hv)) = (
                                HeaderName::from_bytes(k.as_bytes()),
                                HeaderValue::from_str(v),
                            ) {
                                headers.append(hn, hv);
                            }
                        }
                        if !headers.contains_key(http::header::CONTENT_TYPE) {
                            headers.insert(
                                http::header::CONTENT_TYPE,
                                HeaderValue::from_static("text/html; charset=UTF-8"),
                            );
                        }
                        Ok((status, headers, Bytes::from(out_body)))
                    })();
                    let _ = job.reply.send(res);
                }

                php_embed_shutdown();
            })?;

        init_rx
            .recv()
            .map_err(|_| anyhow!("PHP embed worker thread exited during init"))?
            .map_err(|e| anyhow!(e))?;

        Ok(tx)
    }
}

/// Lazily loaded PHP embed runtime (`libphp.so` via `libloading::Library`) or `php-cgi` fallback.
pub struct LazyPhpRuntime {
    config: PhpConfig,
    #[cfg(feature = "php-embed")]
    _library: Option<Arc<libloading::Library>>,
    #[cfg(feature = "php-embed")]
    embed_tx: Option<std::sync::mpsc::SyncSender<embed_ffi::EmbedJob>>,
}

impl LazyPhpRuntime {
    /// Loads `libphp.so` via `dlopen` ONLY when `handler = "php-embed"` is configured.
    pub fn load(config: &PhpConfig) -> Result<Arc<Self>> {
        #[cfg(not(feature = "php-embed"))]
        {
            if config.cgi_binary.is_some() {
                tracing::info!("php-embed feature disabled; using [php].cgi_binary fallback");
                return Ok(Arc::new(Self {
                    config: config.clone(),
                }));
            }
            Err(anyhow!(
                "handler = \"php-embed\" configured, but binary was compiled without `php-embed` feature and no [php].cgi_binary is set"
            ))
        }

        #[cfg(feature = "php-embed")]
        {
            if config.library_path.exists() {
                // SAFETY: Loading a shared library path explicitly configured by the operator.
                let lib = Arc::new(
                    unsafe { libloading::Library::new(&config.library_path) }.with_context(
                        || {
                            format!(
                                "failed to dlopen libphp from {}",
                                config.library_path.display()
                            )
                        },
                    )?,
                );
                let tx = embed_ffi::spawn_embed_worker(lib.clone())?;
                tracing::info!(
                    path = %config.library_path.display(),
                    "dynamically loaded libphp.so and initialized in-process Embed SAPI"
                );
                return Ok(Arc::new(Self {
                    config: config.clone(),
                    _library: Some(lib),
                    embed_tx: Some(tx),
                }));
            }

            if config.cgi_binary.is_some() {
                tracing::warn!(
                    path = %config.library_path.display(),
                    "libphp.so not found; falling back to php-cgi"
                );
                return Ok(Arc::new(Self {
                    config: config.clone(),
                    _library: None,
                    embed_tx: None,
                }));
            }

            Err(anyhow!(
                "libphp.so not found at {} and no [php].cgi_binary fallback configured",
                config.library_path.display()
            ))
        }
    }

    /// Returns `true` if `libphp.so` is currently loaded in memory via `dlopen`.
    pub fn is_library_loaded(&self) -> bool {
        #[cfg(feature = "php-embed")]
        {
            self._library.is_some()
        }
        #[cfg(not(feature = "php-embed"))]
        {
            false
        }
    }

    /// Executes a PHP request against `doc_root` via in-process `libphp.so` SAPI (or `php-cgi` fallback).
    pub async fn execute(
        &self,
        req: Request<BoxHttpBody>,
        doc_root: &Path,
        script_path: &Path,
        remote_addr: &str,
    ) -> Result<Response<BoxHttpBody>> {
        let (parts, body) = req.into_parts();
        let body_bytes = body
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();

        let method = parts.method.as_str().to_string();
        let path = parts.uri.path().to_string();
        let query = parts.uri.query().unwrap_or("").to_string();
        let request_uri = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| path.clone());
        let host = parts
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("localhost")
            .to_string();
        let content_type = parts
            .headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/x-www-form-urlencoded")
            .to_string();
        let cookie = parts
            .headers
            .get(http::header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let is_https = parts.extensions.get::<IsHttps>().is_some_and(|v| v.0)
            || parts
                .headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.eq_ignore_ascii_case("https"));
        let server_port = host
            .split(':')
            .nth(1)
            .unwrap_or(if is_https { "443" } else { "80" })
            .to_string();

        #[cfg(feature = "php-embed")]
        if let Some(ref tx) = self.embed_tx {
            let mut server_vars = HashMap::new();
            server_vars.insert("GATEWAY_INTERFACE".into(), "CGI/1.1".into());
            server_vars.insert("SERVER_PROTOCOL".into(), "HTTP/1.1".into());
            server_vars.insert("REQUEST_METHOD".into(), method.clone());
            server_vars.insert("REQUEST_URI".into(), request_uri.clone());
            server_vars.insert("SCRIPT_NAME".into(), path.clone());
            server_vars.insert("PHP_SELF".into(), path.clone());
            server_vars.insert(
                "SCRIPT_FILENAME".into(),
                script_path.to_string_lossy().into_owned(),
            );
            server_vars.insert(
                "DOCUMENT_ROOT".into(),
                doc_root.to_string_lossy().into_owned(),
            );
            server_vars.insert("QUERY_STRING".into(), query.clone());
            server_vars.insert("REMOTE_ADDR".into(), remote_addr.to_string());
            server_vars.insert("HTTP_HOST".into(), host.clone());
            server_vars.insert(
                "SERVER_NAME".into(),
                host.split(':').next().unwrap_or("localhost").to_string(),
            );
            server_vars.insert("SERVER_PORT".into(), server_port.clone());
            if is_https {
                server_vars.insert("HTTPS".into(), "on".into());
            }
            server_vars.insert("CONTENT_LENGTH".into(), body_bytes.len().to_string());
            server_vars.insert("CONTENT_TYPE".into(), content_type.clone());
            for (k, v) in parts.headers.iter() {
                if let Ok(val) = v.to_str() {
                    let key = format!("HTTP_{}", k.as_str().to_ascii_uppercase().replace('-', "_"));
                    server_vars.insert(key, val.to_string());
                }
            }

            let tx = tx.clone();
            let script = script_path.to_path_buf();
            let post = body_bytes.to_vec();
            let res = tokio::task::spawn_blocking(move || {
                let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
                tx.send(embed_ffi::EmbedJob {
                    script_path: script,
                    server_vars,
                    post_body: post,
                    content_type,
                    cookie,
                    reply: reply_tx,
                })
                .map_err(|_| "PHP embed worker channel closed".to_string())?;
                reply_rx
                    .recv()
                    .map_err(|_| "PHP embed worker dropped reply".to_string())?
            })
            .await
            .context("PHP embed blocking task panicked")?;

            return match res {
                Ok((status, headers, out_bytes)) => {
                    let mut resp = Response::new(full_body(out_bytes));
                    *resp.status_mut() = status;
                    *resp.headers_mut() = headers;
                    Ok(resp)
                }
                Err(err) => {
                    tracing::error!(error = %err, "in-process PHP execution error");
                    let mut resp = Response::new(full_body(
                        format!("500 Internal Server Error: {err}\n").into_bytes(),
                    ));
                    *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                    Ok(resp)
                }
            };
        }

        if let Some(ref cgi_bin) = self.config.cgi_binary {
            let mut cmd = tokio::process::Command::new(cgi_bin);
            cmd.env("REDIRECT_STATUS", "200")
                .env("GATEWAY_INTERFACE", "CGI/1.1")
                .env("SERVER_PROTOCOL", "HTTP/1.1")
                .env("REQUEST_METHOD", &method)
                .env("REQUEST_URI", &request_uri)
                .env("SCRIPT_NAME", &path)
                .env("SCRIPT_FILENAME", script_path)
                .env("DOCUMENT_ROOT", doc_root)
                .env("QUERY_STRING", &query)
                .env("REMOTE_ADDR", remote_addr)
                .env("HTTP_HOST", &host)
                .env("SERVER_NAME", host.split(':').next().unwrap_or("localhost"))
                .env("SERVER_PORT", &server_port)
                .env("CONTENT_LENGTH", body_bytes.len().to_string())
                .env("CONTENT_TYPE", &content_type)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if is_https {
                cmd.env("HTTPS", "on");
            }

            if let Some(ref cookie_val) = cookie {
                cmd.env("HTTP_COOKIE", cookie_val);
            }

            let mut child = cmd
                .spawn()
                .with_context(|| format!("failed to spawn php-cgi at {}", cgi_bin.display()))?;

            if !body_bytes.is_empty()
                && let Some(mut stdin) = child.stdin.take()
            {
                stdin.write_all(&body_bytes).await?;
            }

            let output = child.wait_with_output().await?;
            if !output.status.success() && output.stdout.is_empty() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                tracing::error!(stderr = %stderr, "php-cgi exited with failure");
                let mut resp = Response::new(full_body(
                    format!("502 Bad Gateway: php-cgi failed: {stderr}\n").into_bytes(),
                ));
                *resp.status_mut() = StatusCode::BAD_GATEWAY;
                return Ok(resp);
            }

            return Ok(parse_cgi_response(&output.stdout));
        }

        let mut resp = Response::new(full_body(
            format!(
                "501 Not Implemented: no libphp.so or cgi_binary available for {}\n",
                script_path.display()
            )
            .into_bytes(),
        ));
        *resp.status_mut() = StatusCode::NOT_IMPLEMENTED;
        Ok(resp)
    }
}

/// Parses CGI stdout (`Status:` + headers + blank line + body) into an `http::Response`.
pub fn parse_cgi_response(raw: &[u8]) -> Response<BoxHttpBody> {
    let (header_bytes, body_bytes) = if let Some(pos) = find_subslice(raw, b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = find_subslice(raw, b"\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (&[][..], raw)
    };

    let mut status = StatusCode::OK;
    let mut headers = HeaderMap::new();

    if !header_bytes.is_empty() {
        let header_str = String::from_utf8_lossy(header_bytes);
        for line in header_str.lines() {
            let line = line.trim_end_matches('\r');
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("status") {
                if let Some(code_str) = value.split_whitespace().next()
                    && let Ok(code) = code_str.parse::<u16>()
                    && let Ok(parsed) = StatusCode::from_u16(code)
                {
                    status = parsed;
                }
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                headers.append(hn, hv);
            }
        }
    }

    let mut resp = Response::new(full_body(Bytes::copy_from_slice(body_bytes)));
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cgi_status_and_headers() {
        let raw = b"Status: 302 Found\r\nLocation: /wp-login.php\r\nContent-Type: text/html; charset=UTF-8\r\n\r\nRedirecting";
        let resp = parse_cgi_response(raw);
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(resp.headers().get("location").unwrap(), "/wp-login.php");
        assert_eq!(
            resp.headers().get("content-type").unwrap(),
            "text/html; charset=UTF-8"
        );
    }
}
