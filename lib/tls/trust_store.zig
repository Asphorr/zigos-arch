// Trust store: Mozilla's root CAs, read from the file the image carries.
//
// Chain validation uses this at the TOP of the cert chain: take the
// topmost cert's `issuer_tlv` and call `findRoot(issuer_tlv)`. If found,
// verify the top cert's signature against the returned public key. If
// the top cert is self-signed AND in the store, we end up verifying
// against itself; that's fine because the byte-identical pubkey is
// what's in the trust store.
//
// The bundle is walked anew for each handshake, one certificate decoded at
// a time, and stops at the match: a few milliseconds next to a network
// round trip, and no process keeps 146 decoded roots for it.

const std = @import("std");
const libc = @import("../libc.zig");
const x509 = @import("x509.zig");

/// PEM bundle on the root filesystem; build.zig puts lib/tls/ca-bundle.pem
/// there. It comes from a host's /etc/ssl/certs/ca-certificates.crt. The path
/// is where musl programs look as well.
pub const BUNDLE_PATH = "/etc/ssl/cert.pem";

const MAX_BUNDLE: usize = 4 * 1024 * 1024;

/// The certificate being looked at; a returned key points into it. Guarded
/// by the handshake lock, as is everything here.
var der_buf: [8192]u8 = undefined;

const BEGIN_MARKER: []const u8 = "-----BEGIN CERTIFICATE-----";
const END_MARKER: []const u8 = "-----END CERTIFICATE-----";

pub const Error = error{
    /// The file is missing or unreadable: nobody can be trusted, which is not
    /// the same as a server nobody vouches for.
    NoBundle,
    UnknownRoot,
};

/// Public key of the root whose subject DN bytes equal the given issuer DN
/// bytes. Valid until the next call.
///
/// Byte equality works because RFC 5280 §4.1.2.4 requires Name fields
/// to use DER (canonical) encoding, so a CA's subject as published in
/// the root cert matches byte-for-byte with the issuer field of any
/// cert it signs.
pub fn findRoot(issuer_tlv: []const u8) Error!x509.PublicKey {
    const size = libc.fsize(BUNDLE_PATH) orelse return Error.NoBundle;
    if (size == 0 or size > MAX_BUNDLE) return Error.NoBundle;
    const fd = libc.open(BUNDLE_PATH) orelse return Error.NoBundle;
    defer libc.close(fd);
    const mem = libc.mmap(size) orelse return Error.NoBundle;
    defer _ = libc.munmap(mem);

    var got: usize = 0;
    while (got < size) {
        const n = libc.fread(fd, mem[got..size]);
        if (n == 0 or n > size - got) break; // the end, or an errno
        got += n;
    }
    if (got == 0) return Error.NoBundle;
    return findIn(mem[0..got], issuer_tlv) orelse Error.UnknownRoot;
}

/// The search itself, over a bundle in memory.
pub fn findIn(pem: []const u8, issuer_tlv: []const u8) ?x509.PublicKey {
    const decoder = std.base64.standard.decoderWithIgnore(" \r\n\t");
    var pos: usize = 0;
    while (std.mem.indexOfPos(u8, pem, pos, BEGIN_MARKER)) |begin| {
        const body_start = begin + BEGIN_MARKER.len;
        const body_end = std.mem.indexOfPos(u8, pem, body_start, END_MARKER) orelse return null;
        pos = body_end + END_MARKER.len;

        // A root that is too long, damaged, or of an algorithm we don't know
        // is skipped, not an error.
        const len = decoder.decode(&der_buf, pem[body_start..body_end]) catch continue;
        const root = x509.parse(der_buf[0..len]) catch continue;
        if (std.mem.eql(u8, root.subject_tlv, issuer_tlv)) return root.public_key;
    }
    return null;
}
