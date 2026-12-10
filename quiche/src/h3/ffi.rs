// Copyright (C) 2019, Cloudflare, Inc.
// All rights reserved.
//
// Redistribution and use in source and binary forms, with or without
// modification, are permitted provided that the following conditions are
// met:
//
//     * Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//     * Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
// IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO,
// THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
// PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR
// CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
// EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
// PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
// PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
// LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
// NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
// SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

#[cfg(feature = "sfv")]
use std::convert::TryFrom;

use std::ptr;

use libc::c_int;
use libc::c_void;
use libc::size_t;
use libc::ssize_t;

use crate::Connection;
use crate::h3;

use crate::h3::NameValue;
use crate::h3::Priority;

const H3_FFI_ERR_INVALID_ARGUMENT: i16 = -21;

use crate::ffi::ffi_free;
use crate::ffi::ffi_mut;
use crate::ffi::ffi_out;
use crate::ffi::ffi_ref;
use crate::ffi::ffi_slice;
use crate::ffi::ffi_slice_from_raw_parts;
use crate::ffi::ffi_slice_out;

fn validate_h3_ssize_len(len: size_t) -> Result<(), ssize_t> {
    if len > ssize_t::MAX as usize {
        Err(ssize_t::from(H3_FFI_ERR_INVALID_ARGUMENT))
    } else {
        Ok(())
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_config_new() -> *mut h3::Config {
    Box::into_raw(Box::new(h3::Config::new()))
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_config_set_max_field_section_size(
    config: *mut h3::Config, v: u64,
) {
    let config = ffi_mut!(config);

    config.set_max_field_section_size(v);
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_config_set_qpack_max_table_capacity(
    config: *mut h3::Config, v: u64,
) {
    let config = ffi_mut!(config);

    config.set_qpack_max_table_capacity(v);
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_config_set_qpack_blocked_streams(
    config: *mut h3::Config, v: u64,
) {
    let config = ffi_mut!(config);

    config.set_qpack_blocked_streams(v);
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_config_enable_extended_connect(
    config: *mut h3::Config, enabled: bool,
) {
    let config = ffi_mut!(config);

    config.enable_extended_connect(enabled);
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_config_set_max_priority_update_size(
    config: *mut h3::Config, v: u64,
) {
    let config = ffi_mut!(config);

    config.set_max_priority_update_size(v);
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_config_free(config: *mut h3::Config) {
    ffi_free!(config);
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_conn_new_with_transport(
    quic_conn: *mut Connection, config: *mut h3::Config,
) -> *mut h3::Connection {
    let quic_conn = ffi_mut!(quic_conn, ptr::null_mut());
    let config = ffi_mut!(config, ptr::null_mut());

    crate::ffi::into_raw_or_null(h3::Connection::with_transport(
        quic_conn, config,
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_for_each_setting(
    conn: *const h3::Connection,
    cb: Option<
        extern "C" fn(identifier: u64, value: u64, argp: *mut c_void) -> c_int,
    >,
    argp: *mut c_void,
) -> c_int {
    let Some(cb) = cb else {
        return c_int::from(H3_FFI_ERR_INVALID_ARGUMENT);
    };
    let conn = ffi_ref!(conn, c_int::from(H3_FFI_ERR_INVALID_ARGUMENT));

    match conn.peer_settings_raw() {
        Some(raw) => {
            for setting in raw {
                let rc = cb(setting.0, setting.1, argp);

                if rc != 0 {
                    return rc;
                }
            }

            0
        },

        None => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_conn_poll(
    conn: *mut h3::Connection, quic_conn: *mut Connection,
    ev: *mut *const h3::Event,
) -> i64 {
    let conn = ffi_mut!(conn, i64::from(H3_FFI_ERR_INVALID_ARGUMENT));
    let quic_conn = ffi_mut!(quic_conn, i64::from(H3_FFI_ERR_INVALID_ARGUMENT));
    let ev = ffi_out!(ev, i64::from(H3_FFI_ERR_INVALID_ARGUMENT));

    match conn.poll(quic_conn) {
        Ok((id, v)) => {
            let Ok(id) = i64::try_from(id) else {
                return i64::from(H3_FFI_ERR_INVALID_ARGUMENT);
            };
            ev.write(Box::into_raw(Box::new(v)));
            id
        },

        Err(e) => i64::from(e.to_c()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_event_type(ev: *const h3::Event) -> u32 {
    let ev = ffi_ref!(ev, u32::MAX);

    match ev {
        h3::Event::Headers { .. } => 0,

        h3::Event::Data => 1,

        h3::Event::Finished => 2,

        h3::Event::GoAway => 3,

        h3::Event::Reset { .. } => 4,

        h3::Event::PriorityUpdate => 5,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_event_for_each_header(
    ev: *const h3::Event,
    cb: Option<
        extern "C" fn(
            name: *const u8,
            name_len: size_t,

            value: *const u8,
            value_len: size_t,

            argp: *mut c_void,
        ) -> c_int,
    >,
    argp: *mut c_void,
) -> c_int {
    let Some(cb) = cb else {
        return c_int::from(H3_FFI_ERR_INVALID_ARGUMENT);
    };
    let ev = ffi_ref!(ev, c_int::from(H3_FFI_ERR_INVALID_ARGUMENT));

    match ev {
        h3::Event::Headers { list, .. } =>
            for h in list {
                let rc = cb(
                    h.name().as_ptr(),
                    h.name().len(),
                    h.value().as_ptr(),
                    h.value().len(),
                    argp,
                );

                if rc != 0 {
                    return rc;
                }
            },

        _ => return c_int::from(H3_FFI_ERR_INVALID_ARGUMENT),
    }

    0
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_event_headers_has_more_frames(
    ev: *const h3::Event,
) -> bool {
    let ev = ffi_ref!(ev, false);

    match ev {
        h3::Event::Headers { more_frames, .. } => *more_frames,

        _ => false,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_extended_connect_enabled_by_peer(
    conn: *const h3::Connection,
) -> bool {
    let conn = ffi_ref!(conn, false);

    conn.extended_connect_enabled_by_peer()
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_event_free(ev: *mut h3::Event) {
    ffi_free!(ev);
}

#[repr(C)]
pub struct Header {
    name: *mut u8,
    name_len: usize,

    value: *mut u8,
    value_len: usize,
}

// The header-sending C entry points all validate the same two connection
// pointers and borrowed header array before invoking their Rust operation.
fn header_operation<T>(
    conn: *mut h3::Connection, quic_conn: *mut Connection,
    headers: *const Header, headers_len: size_t,
    op: impl FnOnce(
        &mut h3::Connection,
        &mut Connection,
        &[h3::HeaderRef<'_>],
    ) -> h3::Result<T>,
) -> Result<T, i16> {
    let conn = ffi_mut!(conn, Err(H3_FFI_ERR_INVALID_ARGUMENT));
    let quic_conn = ffi_mut!(quic_conn, Err(H3_FFI_ERR_INVALID_ARGUMENT));
    // SAFETY: the C entry points require the header array and its fields
    // to remain readable for this call; no borrow escapes the operation.
    let headers = unsafe { headers_from_ptr(headers, headers_len) }
        .map_err(|()| H3_FFI_ERR_INVALID_ARGUMENT)?;
    op(conn, quic_conn, &headers).map_err(h3::Error::to_c)
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_send_request(
    conn: *mut h3::Connection, quic_conn: *mut Connection,
    headers: *const Header, headers_len: size_t, fin: bool,
) -> i64 {
    header_operation(
        conn,
        quic_conn,
        headers,
        headers_len,
        |conn, quic_conn, headers| conn.send_request(quic_conn, headers, fin),
    )
    .map_or_else(i64::from, |v| {
        i64::try_from(v)
            .unwrap_or_else(|_| i64::from(H3_FFI_ERR_INVALID_ARGUMENT))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_send_response(
    conn: *mut h3::Connection, quic_conn: *mut Connection, stream_id: u64,
    headers: *const Header, headers_len: size_t, fin: bool,
) -> c_int {
    header_operation(
        conn,
        quic_conn,
        headers,
        headers_len,
        |conn, quic_conn, headers| {
            conn.send_response(quic_conn, stream_id, headers, fin)
        },
    )
    .map_or_else(c_int::from, |()| 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_send_response_with_priority(
    conn: *mut h3::Connection, quic_conn: *mut Connection, stream_id: u64,
    headers: *const Header, headers_len: size_t, priority: *const Priority,
    fin: bool,
) -> c_int {
    let priority = ffi_ref!(priority, c_int::from(H3_FFI_ERR_INVALID_ARGUMENT));
    header_operation(
        conn,
        quic_conn,
        headers,
        headers_len,
        |conn, quic_conn, headers| {
            conn.send_response_with_priority(
                quic_conn, stream_id, headers, *priority, fin,
            )
        },
    )
    .map_or_else(c_int::from, |()| 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_send_additional_headers(
    conn: *mut h3::Connection, quic_conn: *mut Connection, stream_id: u64,
    headers: *const Header, headers_len: size_t, is_trailer_section: bool,
    fin: bool,
) -> c_int {
    header_operation(
        conn,
        quic_conn,
        headers,
        headers_len,
        |conn, quic_conn, headers| {
            conn.send_additional_headers(
                quic_conn,
                stream_id,
                headers,
                is_trailer_section,
                fin,
            )
        },
    )
    .map_or_else(c_int::from, |()| 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_send_body(
    conn: *mut h3::Connection, quic_conn: *mut Connection, stream_id: u64,
    body: *const u8, body_len: size_t, fin: bool,
) -> ssize_t {
    let conn = ffi_mut!(conn, ssize_t::from(H3_FFI_ERR_INVALID_ARGUMENT));
    let quic_conn =
        ffi_mut!(quic_conn, ssize_t::from(H3_FFI_ERR_INVALID_ARGUMENT));

    if let Err(e) = validate_h3_ssize_len(body_len) {
        return e;
    }

    let body =
        ffi_slice!(body, body_len, ssize_t::from(H3_FFI_ERR_INVALID_ARGUMENT));

    match conn.send_body(quic_conn, stream_id, body, fin) {
        Ok(v) => ssize_t::try_from(v).unwrap_or(ssize_t::MAX),

        Err(e) => ssize_t::from(e.to_c()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_recv_body(
    conn: *mut h3::Connection, quic_conn: *mut Connection, stream_id: u64,
    out: *mut u8, out_len: size_t,
) -> ssize_t {
    let conn = ffi_mut!(conn, ssize_t::from(H3_FFI_ERR_INVALID_ARGUMENT));
    let quic_conn =
        ffi_mut!(quic_conn, ssize_t::from(H3_FFI_ERR_INVALID_ARGUMENT));

    if let Err(e) = validate_h3_ssize_len(out_len) {
        return e;
    }

    let out =
        ffi_slice_out!(out, out_len, ssize_t::from(H3_FFI_ERR_INVALID_ARGUMENT));

    match conn.recv_body_buf(quic_conn, stream_id, out) {
        Ok(v) => ssize_t::try_from(v).unwrap_or(ssize_t::MAX),

        Err(e) => ssize_t::from(e.to_c()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_send_goaway(
    conn: *mut h3::Connection, quic_conn: *mut Connection, id: u64,
) -> c_int {
    let conn = ffi_mut!(conn, c_int::from(H3_FFI_ERR_INVALID_ARGUMENT));
    let quic_conn = ffi_mut!(quic_conn, c_int::from(H3_FFI_ERR_INVALID_ARGUMENT));

    match conn.send_goaway(quic_conn, id) {
        Ok(()) => 0,

        Err(e) => c_int::from(e.to_c()),
    }
}

#[unsafe(no_mangle)]
#[cfg(feature = "sfv")]
pub extern "C" fn quiche_h3_parse_extensible_priority(
    priority: *const u8, priority_len: size_t, parsed: *mut Priority,
) -> c_int {
    let parsed = ffi_out!(parsed, c_int::from(H3_FFI_ERR_INVALID_ARGUMENT));

    let priority = ffi_slice!(
        priority,
        priority_len,
        c_int::from(H3_FFI_ERR_INVALID_ARGUMENT)
    );

    match Priority::try_from(priority) {
        Ok(v) => {
            parsed.write(v);
            0
        },

        Err(e) => c_int::from(e.to_c()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_send_priority_update_for_request(
    conn: *mut h3::Connection, quic_conn: *mut Connection, stream_id: u64,
    priority: *const Priority,
) -> c_int {
    let conn = ffi_mut!(conn, c_int::from(H3_FFI_ERR_INVALID_ARGUMENT));
    let quic_conn = ffi_mut!(quic_conn, c_int::from(H3_FFI_ERR_INVALID_ARGUMENT));
    let priority = ffi_ref!(priority, c_int::from(H3_FFI_ERR_INVALID_ARGUMENT));

    match conn.send_priority_update_for_request(quic_conn, stream_id, *priority) {
        Ok(()) => 0,

        Err(e) => c_int::from(e.to_c()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_take_last_priority_update(
    conn: *mut h3::Connection, prioritized_element_id: u64,
    cb: Option<
        extern "C" fn(
            priority_field_value: *const u8,
            priority_field_value_len: size_t,
            argp: *mut c_void,
        ) -> c_int,
    >,
    argp: *mut c_void,
) -> c_int {
    let Some(cb) = cb else {
        return c_int::from(H3_FFI_ERR_INVALID_ARGUMENT);
    };
    let conn = ffi_mut!(conn, c_int::from(H3_FFI_ERR_INVALID_ARGUMENT));

    match conn.take_last_priority_update(prioritized_element_id) {
        Ok(priority) => {
            let rc = cb(priority.as_ptr(), priority.len(), argp);

            if rc != 0 {
                return rc;
            }

            0
        },

        Err(e) => c_int::from(e.to_c()),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_dgram_enabled_by_peer(
    conn: *const h3::Connection, quic_conn: *const Connection,
) -> bool {
    let conn = ffi_ref!(conn, false);
    let quic_conn = ffi_ref!(quic_conn, false);

    conn.dgram_enabled_by_peer(quic_conn)
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_conn_free(conn: *mut h3::Connection) {
    ffi_free!(conn);
}

/// # Safety
/// The header array and all nonempty name/value slices must remain readable
/// for the returned borrow; the caller must not mutate them during that time.
unsafe fn headers_from_ptr<'a>(
    ptr: *const Header, len: size_t,
) -> Result<Vec<h3::HeaderRef<'a>>, ()> {
    // SAFETY: the caller supplies the readable header array.
    let headers = unsafe { ffi_slice_from_raw_parts(ptr, len) }.ok_or(())?;

    let mut out = Vec::new();
    out.try_reserve_exact(headers.len()).map_err(|_| ())?;

    for h in headers {
        // SAFETY: each nonempty field is readable for the returned borrow.
        let name =
            unsafe { ffi_slice_from_raw_parts(h.name, h.name_len) }.ok_or(())?;
        // SAFETY: same caller contract for the value field.
        let value =
            unsafe { ffi_slice_from_raw_parts(h.value, h.value_len) }.ok_or(())?;

        out.push(h3::HeaderRef::new(name, value));
    }

    Ok(out)
}

#[repr(C)]
pub struct Stats {
    qpack_encoder_stream_recv_bytes: u64,
    qpack_decoder_stream_recv_bytes: u64,
}

#[unsafe(no_mangle)]
pub extern "C" fn quiche_h3_conn_stats(
    conn: *const h3::Connection, out: *mut Stats,
) {
    let conn = ffi_ref!(conn);
    let out = ffi_out!(out);

    let stats = conn.stats();

    out.write(Stats {
        qpack_encoder_stream_recv_bytes: stats.qpack_encoder_stream_recv_bytes,
        qpack_decoder_stream_recv_bytes: stats.qpack_decoder_stream_recv_bytes,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn count_header(
        _name: *const u8, _name_len: size_t, _value: *const u8,
        _value_len: size_t, _argp: *mut c_void,
    ) -> c_int {
        0
    }

    #[test]
    fn oversized_h3_ffi_length_returns_invalid_argument() {
        assert_eq!(validate_h3_ssize_len(ssize_t::MAX as usize), Ok(()));

        if usize::BITS > ssize_t::BITS {
            assert_eq!(
                validate_h3_ssize_len((ssize_t::MAX as usize) + 1),
                Err(ssize_t::from(H3_FFI_ERR_INVALID_ARGUMENT))
            );
        }
    }

    #[test]
    fn null_callbacks_are_rejected() {
        let ev = h3::Event::Headers {
            list: Vec::new(),
            more_frames: false,
        };
        assert_eq!(
            quiche_h3_event_for_each_header(&raw const ev, None, ptr::null_mut()),
            c_int::from(H3_FFI_ERR_INVALID_ARGUMENT)
        );
        assert_eq!(
            quiche_h3_for_each_setting(ptr::null(), None, ptr::null_mut()),
            c_int::from(H3_FFI_ERR_INVALID_ARGUMENT)
        );
        assert_eq!(
            quiche_h3_take_last_priority_update(
                ptr::null_mut(),
                0,
                None,
                ptr::null_mut()
            ),
            c_int::from(H3_FFI_ERR_INVALID_ARGUMENT)
        );
    }

    #[test]
    fn mismatched_h3_header_event_accessor_is_safe() {
        let ev = h3::Event::Data;

        assert_eq!(
            quiche_h3_event_for_each_header(
                &raw const ev,
                Some(count_header),
                ptr::null_mut(),
            ),
            c_int::from(H3_FFI_ERR_INVALID_ARGUMENT)
        );
        assert!(!quiche_h3_event_headers_has_more_frames(&raw const ev));
    }

    #[test]
    fn null_reference_parameters_are_rejected_at_h3_ffi_boundary() {
        // Void setters become safe no-ops.
        quiche_h3_config_set_max_field_section_size(ptr::null_mut(), 0);

        // Pointer-returning APIs return NULL.
        assert!(
            quiche_h3_conn_new_with_transport(ptr::null_mut(), ptr::null_mut())
                .is_null()
        );

        // APIs with an explicit error channel return the H3 invalid-argument
        // code without touching caller-owned outputs.
        let mut ev: *const h3::Event = ptr::null();
        assert_eq!(
            quiche_h3_conn_poll(ptr::null_mut(), ptr::null_mut(), &raw mut ev),
            i64::from(H3_FFI_ERR_INVALID_ARGUMENT)
        );
        assert!(ev.is_null());
        assert_eq!(
            quiche_h3_event_for_each_header(
                ptr::null(),
                Some(count_header),
                ptr::null_mut(),
            ),
            c_int::from(H3_FFI_ERR_INVALID_ARGUMENT)
        );
        assert_eq!(
            quiche_h3_send_body(
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                ptr::null(),
                0,
                false,
            ),
            ssize_t::from(H3_FFI_ERR_INVALID_ARGUMENT)
        );

        // APIs without an error channel use neutral sentinels.
        assert!(!quiche_h3_extended_connect_enabled_by_peer(ptr::null()));
        assert_eq!(quiche_h3_event_type(ptr::null()), u32::MAX);
    }

    #[test]
    fn h3_ffi_rejects_misaligned_references() {
        let mut config = h3::Config::new();
        let original = config.max_field_section_size;
        assert!(align_of::<h3::Config>() > 1);
        let ptr = &raw mut config;
        let ptr = ptr.with_addr(ptr.addr() + 1);
        quiche_h3_config_set_max_field_section_size(ptr, 42);
        assert_eq!(config.max_field_section_size, original);

        let ev = h3::Event::Data;
        assert!(align_of::<h3::Event>() > 1);
        let ptr = &raw const ev;
        let ptr = ptr.with_addr(ptr.addr() + 1);
        assert_eq!(quiche_h3_event_type(ptr), u32::MAX);
    }

    #[test]
    fn h3_header_slices_accept_null_zero_and_reject_bad_parts() -> Result<(), ()>
    {
        // SAFETY: a null pointer with length zero does not access memory.
        let headers = unsafe { headers_from_ptr(ptr::null(), 0) }?;
        assert_eq!(headers, [] as [h3::HeaderRef<'_>; 0]);
        // SAFETY: valid local storage or null inputs rejected on validation.
        assert!(unsafe { headers_from_ptr(ptr::null(), 1) }.is_err());

        let empty = Header {
            name: ptr::null_mut(),
            name_len: 0,
            value: ptr::null_mut(),
            value_len: 0,
        };
        // SAFETY: valid local storage or null inputs rejected on validation.
        let headers = unsafe { headers_from_ptr(&raw const empty, 1) }?;
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].name(), [] as [u8; 0]);
        assert_eq!(headers[0].value(), [] as [u8; 0]);

        let bad_name = Header {
            name: ptr::null_mut(),
            name_len: 1,
            value: ptr::null_mut(),
            value_len: 0,
        };
        // SAFETY: valid local storage or null inputs rejected on validation.
        assert!(unsafe { headers_from_ptr(&raw const bad_name, 1) }.is_err());

        let bad_value = Header {
            name: ptr::null_mut(),
            name_len: 0,
            value: ptr::null_mut(),
            value_len: 1,
        };
        // SAFETY: valid local storage or null inputs rejected on validation.
        assert!(unsafe { headers_from_ptr(&raw const bad_value, 1) }.is_err());
        Ok(())
    }
}
