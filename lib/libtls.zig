//! The TLS client as a static library, for the reason lib/libc_heap.zig is
//! one: it is compiled once and not again in each program that speaks HTTPS,
//! where RSA and the curves were most of the wait. lib/libc.zig declares the
//! functions below and wraps them; a program that calls none of the wrappers
//! links none of it.

const conn = @import("tls/conn.zig");

/// A slot, or -1.
export fn __tls_connect(ip: *const [4]u8, port: u16, sni: [*]const u8, sni_len: usize, insecure_self_signed: bool) i32 {
    const slot = conn.tlsConnect(ip.*, port, sni[0..sni_len], .{ .insecure_self_signed = insecure_self_signed });
    return if (slot) |s| s else -1;
}

export fn __tls_send(slot: u8, data: [*]const u8, len: usize) isize {
    return conn.tlsSend(slot, data[0..len]);
}

export fn __tls_recv(slot: u8, buf: [*]u8, len: usize) isize {
    return conn.tlsRecv(slot, buf[0..len]);
}

export fn __tls_close(slot: u8) void {
    conn.tlsClose(slot);
}
