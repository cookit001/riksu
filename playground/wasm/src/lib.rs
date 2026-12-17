use riksu::codegen::typescript::json_quote;
use riksu::diagnostics::Diagnostic;
use riksu::{check_source, compile_source};

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = vec![0u8; len];
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let _ = Vec::from_raw_parts(ptr, len, len);
    }
}

fn pack_string(s: String) -> u64 {
    let mut bytes = s.into_bytes();
    bytes.shrink_to_fit();
    let len = bytes.len();
    let ptr = bytes.as_mut_ptr();
    std::mem::forget(bytes);
    ((ptr as u64) << 32) | (len as u64 & 0xFFFF_FFFF)
}

fn diagnostics_to_json(diags: &[Diagnostic], source: &str) -> String {
    let mut out = String::from("[");
    for (idx, d) in diags.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let hint_json = match &d.hint {
            Some(h) => json_quote(h),
            None => "null".to_string(),
        };
        let formatted = d.format_with_source(source);
        out.push_str(&format!(
            "{{\"code\":{},\"severity\":{},\"message\":{},\"line\":{},\"col\":{},\"endLine\":{},\"endCol\":{},\"hint\":{},\"formatted\":{}}}",
            json_quote(&d.code),
            json_quote(&d.severity.to_string()),
            json_quote(&d.message),
            d.span.start_line,
            d.span.start_col,
            d.span.end_line,
            d.span.end_col,
            hint_json,
            json_quote(&formatted)
        ));
    }
    out.push(']');
    out
}

fn utf8_error_json(msg: &str) -> String {
    format!(
        "{{\"ok\":false,\"diagnostics\":[{{\"code\":\"E001\",\"severity\":\"error\",\"message\":{},\"line\":1,\"col\":1,\"endLine\":1,\"endCol\":1,\"hint\":null,\"formatted\":{}}}]}}",
        json_quote(msg),
        json_quote(msg)
    )
}

#[no_mangle]
pub unsafe extern "C" fn wasm_check_source(ptr: *const u8, len: usize) -> u64 {
    if ptr.is_null() {
        return pack_string(utf8_error_json("null source pointer"));
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    let source = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(_) => return pack_string(utf8_error_json("invalid UTF-8 input")),
    };

    let json = match check_source("playground.rk", source) {
        Ok(_) => "{\"ok\":true,\"diagnostics\":[]}".to_string(),
        Err(diags) => format!(
            "{{\"ok\":false,\"diagnostics\":{}}}",
            diagnostics_to_json(&diags, source)
        ),
    };
    pack_string(json)
}

#[no_mangle]
pub unsafe extern "C" fn wasm_compile_source(ptr: *const u8, len: usize) -> u64 {
    if ptr.is_null() {
        return pack_string(utf8_error_json("null source pointer"));
    }
    let slice = std::slice::from_raw_parts(ptr, len);
    let source = match std::str::from_utf8(slice) {
        Ok(s) => s,
        Err(_) => return pack_string(utf8_error_json("invalid UTF-8 input")),
    };

    let json = match compile_source("playground.rk", source) {
        Ok(output) => format!(
            "{{\"ok\":true,\"typescript\":{},\"manifest\":{},\"diagnostics\":[]}}",
            json_quote(&output.typescript),
            json_quote(&output.manifest_json)
        ),
        Err(diags) => format!(
            "{{\"ok\":false,\"typescript\":\"\",\"manifest\":\"\",\"diagnostics\":{}}}",
            diagnostics_to_json(&diags, source)
        ),
    };
    pack_string(json)
}
