// TlsConn — a TLS 1.3 client connection, run by the program that wants it
// over an ordinary TCP fd. libc.tlsConnect/tlsSend/tlsRecv/tlsClose are the
// front door; a connection is named by its slot in a pool of 4 per process.
//
// The kernel sees TCP and random bytes, no certificate and no key. RSA
// verification wants tens of KB of stack: a program has 1 MB.
//
// Lifecycle:
//   tlsConnect() → reserve slot, TCP connect + full TLS handshake; app keys
//   tlsSend()    → encrypt buffer as application_data record(s)
//   tlsRecv()    → drain one ciphertext record, decrypt, return plaintext
//   tlsClose()   → send close_notify alert, drop TCP
//
// Threads: handshakes take turns (hs_lock), as they share scratch buffers.
// After that a connection owns its keys and buffers, those for sending apart
// from those for receiving: one thread may send while another receives.

const std = @import("std");
const libc = @import("../libc.zig");
const messages = @import("messages.zig");
const types = @import("types.zig");
const keys_mod = @import("keys.zig");
const record_mod = @import("record.zig");
const x509 = @import("x509.zig");
const cert_verify = @import("cert_verify.zig");
const trust_store = @import("trust_store.zig");
const kex = @import("kex.zig");

const X25519 = std.crypto.dh.X25519;
const Sha256 = std.crypto.hash.sha2.Sha256;

const MAX_RECORD_PLAINTEXT: usize = 16640; // 2^14 + max padding/inner
const MAX_RECORD_CIPHERTEXT: usize = 16640 + 16;
const POOL_SIZE: usize = 4;

pub const State = enum { idle, established, peer_closed, errored };

pub const TlsConn = struct {
    in_use: bool,
    state: State,
    fd: u32,

    // Negotiated AEAD (selected from ServerHello). Governs key length + which
    // primitive the record layer runs for this conn's app-data direction.
    cipher: record_mod.Cipher,

    // Application traffic keys + per-direction sequence numbers.
    server_key: [32]u8,
    server_iv: [12]u8,
    server_seq: u64,
    client_key: [32]u8,
    client_iv: [12]u8,
    client_seq: u64,

    // Plaintext leftover from the last decrypted record that didn't
    // fit into the user's recv buffer. Up to one record's worth.
    leftover: [MAX_RECORD_PLAINTEXT]u8,
    leftover_pos: usize,
    leftover_len: usize,

    // One record each way, on the wire and in the clear.
    tx_ct: [MAX_RECORD_CIPHERTEXT + 5]u8,
    rx_ct: [MAX_RECORD_CIPHERTEXT + 5]u8,
    rx_pt: [MAX_RECORD_PLAINTEXT]u8,
};

/// All zero is a pool of free slots, so it costs the ELF nothing and memory
/// only where a connection has touched it.
pub var pool: [POOL_SIZE]TlsConn = std.mem.zeroes([POOL_SIZE]TlsConn);

// ---------------------------------------------------------------------
// Shared handshake scratch buffers. Only one handshake runs at a time in a
// process (hs_lock); another thread's waits for it. The post-handshake state
// moves into the conn's own fields.

var hs_lock: bool = false;
var hs_buf: [512]u8 = undefined;
var rec_buf: [600]u8 = undefined;
var body_buf: [4096]u8 = undefined;
// A single TLS 1.3 record can be up to ~16 KiB (2^14 + overhead). RSA cert
// chains routinely exceed 4 KiB and arrive as one Certificate record, so these
// must be full-record-sized — a 4 KiB cap here silently rejected every RSA-
// served site (ECDSA chains are small and slipped through, which is why it
// looked random).
var ct_buf: [MAX_RECORD_CIPHERTEXT + 5]u8 = undefined;
var pt_buf: [MAX_RECORD_PLAINTEXT]u8 = undefined;
var hs_acc: [16384]u8 = undefined;
var tx_record: [128]u8 = undefined;
var cert_msg_buf: [16384]u8 = undefined;
var cv_buf: [1024]u8 = undefined;

// ---------------------------------------------------------------------

/// Why a connection failed goes to the kernel log: the callers have one
/// "failed" to show.
fn log(comptime fmt: []const u8, args: anytype) void {
    libc.klogFmt("[tls] " ++ fmt ++ "\n", args);
}

/// libc.uptime() counts 10 ms ticks.
const SECOND: u32 = 100;

fn alloc() ?u8 {
    for (&pool, 0..) |*c, i| {
        if (@cmpxchgStrong(bool, &c.in_use, false, true, .acquire, .monotonic) == null) {
            c.state = .idle;
            c.leftover_pos = 0;
            c.leftover_len = 0;
            return @intCast(i);
        }
    }
    return null;
}

fn free(slot: u8) void {
    const c = &pool[slot];
    c.state = .idle;
    // The next user of the slot has no business with these.
    std.crypto.secureZero(u8, &c.server_key);
    std.crypto.secureZero(u8, &c.client_key);
    @atomicStore(bool, &c.in_use, false, .release);
}

fn peerClosed(fd: u32) bool {
    return libc.tcpStatus(fd) & libc.TCP_STATUS_PEER_CLOSED != 0;
}

/// Read `want` bytes, or fewer if the peer closes or `ticks` pass.
fn readAtLeast(fd: u32, out: []u8, want: usize, ticks: u32) usize {
    const start = libc.uptime();
    var got: usize = 0;
    while (got < want and libc.uptime() -% start < ticks) {
        var n = libc.tcpRecv(fd, out[got..want]);
        if (n == 0 and peerClosed(fd)) {
            // Its last bytes may have come between the two calls.
            n = libc.tcpRecv(fd, out[got..want]);
            if (n == 0) return got;
        }
        got += n;
        if (n == 0) libc.sleep(10);
    }
    return got;
}

pub const Options = struct {
    /// Accept a self-signed server cert that is not in the trust store,
    /// without hostname or validity checks (what `curl -k` does). For a
    /// development server: libc.tlsConnectInsecure sets it, `httpsget -k` asks.
    insecure_self_signed: bool = false,
};

/// Open a TLS conn to (ip, port) with the given SNI. Returns the conn
/// slot on success, or null on any failure. On failure, neither the
/// conn slot nor a TCP fd is held.
pub fn tlsConnect(ip: [4]u8, port: u16, sni: []const u8, opts: Options) ?u8 {
    while (@cmpxchgStrong(bool, &hs_lock, false, true, .acquire, .monotonic) != null) libc.sleep(10);
    defer @atomicStore(bool, &hs_lock, false, .release);

    // Cleanup keys off `ok`, not errdefer: this returns an optional, so
    // `return null` is not an error return and errdefer would never run.
    var ok = false;
    const slot = alloc() orelse {
        log("all {d} conn slots in use", .{POOL_SIZE});
        return null;
    };
    defer if (!ok) free(slot);

    // 1. Ephemeral key shares (x25519 + P-256) + client_random. We send a
    //    share for both groups so the server picks either in one round trip.
    var x25519_sk: [32]u8 = undefined;
    if (!libc.getRandom(&x25519_sk)) {
        log("no hardware randomness for the key share", .{});
        return null;
    }
    const x25519_pk = X25519.recoverPublicKey(x25519_sk) catch return null;
    const p256 = kex.genP256() orelse {
        log("P-256 key share generation failed", .{});
        return null;
    };
    var client_random: [32]u8 = undefined;
    if (!libc.getRandom(&client_random)) return null;

    // 2. Build ClientHello + record wrap.
    const hs_len = messages.buildClientHello(&hs_buf, .{
        .client_random = client_random,
        .x25519_pub = x25519_pk,
        .p256_pub = p256.public,
        .server_name = sni,
    });
    if (hs_len == 0) {
        log("ClientHello did not fit (SNI {d} B)", .{sni.len});
        return null;
    }
    const rec_len = messages.wrapRecord(&rec_buf, .handshake, hs_buf[0..hs_len]);

    // 3. TCP connect.
    const fd = libc.tcpConnect(ip, port) orelse {
        log("TCP connect to {d}.{d}.{d}.{d}:{d} failed", .{ ip[0], ip[1], ip[2], ip[3], port });
        return null;
    };
    pool[slot].fd = fd;
    defer if (!ok) libc.tcpClose(fd);

    // 4. Send ClientHello.
    if (!libc.tcpSend(fd, rec_buf[0..rec_len])) {
        log("ClientHello send failed", .{});
        return null;
    }

    // 5. Read ServerHello record header + body.
    var hdr: [5]u8 = undefined;
    const hdr_got = readAtLeast(fd, &hdr, 5, 30 * SECOND);
    if (hdr_got != 5) {
        log("no ServerHello: {d}/5 header bytes, peer_closed={}", .{ hdr_got, peerClosed(fd) });
        return null;
    }
    if (hdr[0] != @intFromEnum(types.ContentType.handshake)) {
        // Most common cause: server replied with a TLS Alert (type 21)
        // instead of a Handshake (type 22). Two-byte alert payload =
        // {level, description}. Decode + log so we can tell apart e.g.
        // protocol_version (70), handshake_failure (40), unrecognized_name
        // (112), inappropriate_fallback (86), or close_notify (0).
        if (hdr[0] == @intFromEnum(types.ContentType.alert)) {
            const alen: usize = (@as(usize, hdr[3]) << 8) | @as(usize, hdr[4]);
            if (alen == 2) {
                var ab: [2]u8 = undefined;
                _ = readAtLeast(fd, &ab, 2, 2 * SECOND);
                log("server alert level={d} desc={d}", .{ ab[0], ab[1] });
            } else {
                log("server alert len={d}", .{alen});
            }
        } else {
            log("unexpected record type 0x{x:0>2}", .{hdr[0]});
        }
        return null;
    }
    const body_len: usize = (@as(usize, hdr[3]) << 8) | @as(usize, hdr[4]);
    if (body_len > body_buf.len) {
        log("ServerHello body too big: {d}", .{body_len});
        return null;
    }
    if (readAtLeast(fd, body_buf[0..body_len], body_len, 5 * SECOND) != body_len) {
        log("ServerHello body read timeout", .{});
        return null;
    }

    if (body_buf[0] != @intFromEnum(types.HandshakeType.server_hello)) return null;
    const sh_body_len: usize = (@as(usize, body_buf[1]) << 16) | (@as(usize, body_buf[2]) << 8) | @as(usize, body_buf[3]);
    if (sh_body_len + 4 > body_len) return null;
    const sh = messages.parseServerHello(body_buf[4 .. 4 + sh_body_len]) catch |e| {
        log("parseServerHello failed: {s}", .{@errorName(e)});
        return null;
    };

    // Pin the negotiated AEAD. parseServerHello already rejected anything but
    // the two suites we advertise, so fromSuite can't realistically miss — but
    // fail closed rather than mis-derive if it ever does.
    const cipher = record_mod.Cipher.fromSuite(@intFromEnum(sh.cipher_suite)) orelse {
        log("unsupported cipher suite 0x{x:0>4}", .{@intFromEnum(sh.cipher_suite)});
        return null;
    };
    const key_len = cipher.keyLen();

    // 6. Derive shared secret + handshake keys. Run the ECDH that matches
    //    the group the server selected in its key_share.
    const shared: [32]u8 = switch (sh.kex_group) {
        .x25519 => X25519.scalarmult(x25519_sk, sh.kex_pub[0..32].*) catch return null,
        .secp256r1 => kex.p256Ecdh(p256.secret, sh.kex_pub[0..sh.kex_pub_len]) orelse return null,
        else => {
            log("server chose unsupported group 0x{x:0>4}", .{@intFromEnum(sh.kex_group)});
            return null;
        },
    };
    var transcript = Sha256.init(.{});
    transcript.update(hs_buf[0..hs_len]);
    transcript.update(body_buf[0 .. 4 + sh_body_len]);
    var th: [32]u8 = undefined;
    {
        var snap = transcript;
        snap.final(&th);
    }
    var keys = keys_mod.deriveHandshakeKeys(shared, th, key_len);

    // 7. Walk encrypted records (EE / Cert / CertVerify / Finished).
    var hs_acc_len: usize = 0;
    var saw_server_finished = false;
    var th_before_finished: [32]u8 = undefined;
    var th_before_cv: [32]u8 = undefined;
    var saw_cert = false;
    var saw_cv = false;
    var cert_msg_len: usize = 0;
    var cv_len: usize = 0;
    var record_count: u32 = 0;

    while (!saw_server_finished and record_count < 16) : (record_count += 1) {
        var hdr2: [5]u8 = undefined;
        if (readAtLeast(fd, &hdr2, 5, 5 * SECOND) != 5) {
            log("flight record header read timeout (rec #{d})", .{record_count});
            return null;
        }
        const rec_type = hdr2[0];
        const next_rec_len: usize = (@as(usize, hdr2[3]) << 8) | @as(usize, hdr2[4]);
        if (rec_type == 0x14) {
            var ccs_body: [4]u8 = undefined;
            if (next_rec_len > ccs_body.len) return null;
            _ = readAtLeast(fd, ccs_body[0..next_rec_len], next_rec_len, 5 * SECOND);
            continue;
        }
        if (rec_type != @intFromEnum(types.ContentType.application_data)) {
            log("unexpected flight record type 0x{x:0>2}", .{rec_type});
            return null;
        }
        if (next_rec_len > ct_buf.len) {
            log("record too big: {d} > {d}", .{ next_rec_len, ct_buf.len });
            return null;
        }
        if (readAtLeast(fd, ct_buf[0..next_rec_len], next_rec_len, 5 * SECOND) != next_rec_len) return null;

        const pt_len = record_mod.decrypt(
            &pt_buf,
            ct_buf[0..next_rec_len],
            &hdr2,
            cipher,
            keys.server_key,
            keys.server_iv,
            keys.server_seq,
        ) catch {
            log("record decrypt failed (seq={d})", .{keys.server_seq});
            return null;
        };
        keys.server_seq += 1;

        const stripped = record_mod.stripInnerType(pt_buf[0..pt_len]);
        if (stripped.inner_type != 22) {
            // type 23 = early app_data, 21 = alert mid-handshake; either way
            // we can't proceed. Decode the alert {level, desc} when present so
            // we know *why* the server aborted (40=handshake_failure,
            // 47=illegal_parameter, 70=protocol_version, 109=missing_ext, …).
            if (stripped.inner_type == 21 and stripped.content.len >= 2) {
                log("handshake alert level={d} desc={d}", .{ stripped.content[0], stripped.content[1] });
            } else {
                log("unexpected inner type {d} mid-handshake (len={d})", .{ stripped.inner_type, stripped.content.len });
            }
            return null;
        }
        if (hs_acc_len + stripped.content.len > hs_acc.len) {
            log("handshake accumulator overflow", .{});
            return null;
        }
        @memcpy(hs_acc[hs_acc_len..][0..stripped.content.len], stripped.content);
        hs_acc_len += stripped.content.len;

        var walk: usize = 0;
        while (walk + 4 <= hs_acc_len) {
            const hs_type = hs_acc[walk];
            const hs_body_len_w: usize = (@as(usize, hs_acc[walk + 1]) << 16) |
                (@as(usize, hs_acc[walk + 2]) << 8) | @as(usize, hs_acc[walk + 3]);
            const total = 4 + hs_body_len_w;
            if (walk + total > hs_acc_len) break;

            if (hs_type == 15) {
                var snap = transcript;
                snap.final(&th_before_cv);
            }
            if (hs_type == 20) {
                var snap = transcript;
                snap.final(&th_before_finished);
            }
            transcript.update(hs_acc[walk..][0..total]);

            if (hs_type == 11) {
                if (hs_body_len_w > cert_msg_buf.len) {
                    log("cert message too big: {d}", .{hs_body_len_w});
                    return null;
                }
                @memcpy(cert_msg_buf[0..hs_body_len_w], hs_acc[walk + 4 .. walk + 4 + hs_body_len_w]);
                cert_msg_len = hs_body_len_w;
                saw_cert = true;
            }
            if (hs_type == 15) {
                if (hs_body_len_w > cv_buf.len) return null;
                @memcpy(cv_buf[0..hs_body_len_w], hs_acc[walk + 4 .. walk + 4 + hs_body_len_w]);
                cv_len = hs_body_len_w;
                saw_cv = true;
            }

            if (hs_type == 20) {
                if (hs_body_len_w != 32) return null;
                var expected: [32]u8 = undefined;
                keys_mod.computeFinishedMac(&expected, keys.server_hs_traffic_secret, th_before_finished);
                const actual = hs_acc[walk + 4 .. walk + 4 + 32];
                if (!std.mem.eql(u8, &expected, actual)) {
                    log("server Finished MAC mismatch", .{});
                    return null;
                }
                saw_server_finished = true;
            }
            walk += total;
        }
        if (walk > 0) {
            const remaining = hs_acc_len - walk;
            if (remaining > 0) @memcpy(hs_acc[0..remaining], hs_acc[walk..][0..remaining]);
            hs_acc_len = remaining;
        }
    }

    if (!saw_server_finished or !saw_cert or !saw_cv) {
        log("incomplete flight: fin={} cert={} cv={} records={d}", .{ saw_server_finished, saw_cert, saw_cv, record_count });
        return null;
    }

    // 8. Verify CertificateVerify.
    const leaf_der = cert_verify.extractLeafDer(cert_msg_buf[0..cert_msg_len]) catch return null;
    const leaf = x509.parse(leaf_der) catch return null;

    if (cv_len < 4) return null;
    const cv_scheme: u16 = (@as(u16, cv_buf[0]) << 8) | @as(u16, cv_buf[1]);
    const cv_sig_len: usize = (@as(usize, cv_buf[2]) << 8) | @as(usize, cv_buf[3]);
    if (4 + cv_sig_len > cv_len) return null;
    const cv_sig = cv_buf[4 .. 4 + cv_sig_len];

    cert_verify.verifyServer(cv_scheme, cv_sig, &th_before_cv, leaf.public_key) catch |e| {
        log("CertificateVerify failed: {s}", .{@errorName(e)});
        return null;
    };

    // 9. Chain walk + trust anchor lookup.
    var chain_iter = cert_verify.CertChainIter.init(cert_msg_buf[0..cert_msg_len]) catch return null;
    var have_prev = false;
    var prev_cert: x509.Certificate = undefined;
    while (true) {
        const maybe_der = chain_iter.next() catch return null;
        const der = maybe_der orelse break;
        const c = x509.parse(der) catch return null;
        if (have_prev) {
            if (!cert_verify.isCa(c)) {
                log("chain cert signs another but is not a CA; refusing", .{});
                return null;
            }
            cert_verify.verifyCert(prev_cert, c.public_key) catch |e| {
                log("chain link sig failed: {s}", .{@errorName(e)});
                return null;
            };
        }
        prev_cert = c;
        have_prev = true;
    }
    if (!have_prev) return null;

    const top_self_signed = std.mem.eql(u8, prev_cert.subject_tlv, prev_cert.issuer_tlv);
    var trusted = false;
    if (trust_store.findRoot(prev_cert.issuer_tlv)) |root_pk| {
        cert_verify.verifyCert(prev_cert, root_pk) catch {
            log("trust anchor sig FAILED", .{});
            return null;
        };
        trusted = true;
    } else |e| if (top_self_signed and opts.insecure_self_signed) {
        cert_verify.verifyCert(prev_cert, prev_cert.public_key) catch |sig_err| {
            log("self-signed cert sig failed: {s}", .{@errorName(sig_err)});
            return null;
        };
        log("WARN: untrusted self-signed cert accepted (insecure mode)", .{});
    } else if (top_self_signed) {
        log("self-signed cert not in trust store ({s}); refusing", .{@errorName(e)});
        return null;
    } else {
        log("no trust anchor for top cert ({s}); refusing", .{@errorName(e)});
        return null;
    }

    // 9b. SAN / hostname match against the LEAF cert, then 9c, its
    //     validity window. Skipped only in insecure mode, where nothing
    //     vouches for the name anyway.
    if (trusted) {
        if (!cert_verify.matchHostname(leaf, sni)) {
            log("hostname mismatch: leaf cert does not cover SNI", .{});
            return null;
        }

        // The RTC supplies the time; with the RTC unset checkValidity
        // passes.
        if (!cert_verify.checkValidity(leaf)) {
            log("leaf cert NOT in validity window — refusing", .{});
            return null;
        }
    }

    // 10. Capture transcript hash after server Finished, build + send
    //     client Finished, derive application traffic keys.
    var th_after_sfin: [32]u8 = undefined;
    {
        var snap = transcript;
        snap.final(&th_after_sfin);
    }
    var client_verify_data: [32]u8 = undefined;
    keys_mod.computeFinishedMac(&client_verify_data, keys.client_hs_traffic_secret, th_after_sfin);

    var fin_msg: [4 + 32]u8 = undefined;
    fin_msg[0] = 20;
    fin_msg[1] = 0;
    fin_msg[2] = 0;
    fin_msg[3] = 32;
    @memcpy(fin_msg[4..], &client_verify_data);

    const tx_len = record_mod.encrypt(
        &tx_record,
        &fin_msg,
        22,
        cipher,
        keys.client_key,
        keys.client_iv,
        keys.client_seq,
    ) catch return null;
    keys.client_seq += 1;
    if (!libc.tcpSend(fd, tx_record[0..tx_len])) return null;

    const app_keys = keys_mod.deriveApplicationKeys(keys.handshake_secret, th_after_sfin, key_len);

    // 11. Move app keys into the conn. Sequence numbers reset to 0 for
    //     the application_data direction (different traffic-secret).
    pool[slot].cipher = cipher;
    pool[slot].server_key = app_keys.server_key;
    pool[slot].server_iv = app_keys.server_iv;
    pool[slot].server_seq = 0;
    pool[slot].client_key = app_keys.client_key;
    pool[slot].client_iv = app_keys.client_iv;
    pool[slot].client_seq = 0;
    pool[slot].state = .established;

    log("{s}: connected, {s}", .{ sni, if (cipher == .aes128_gcm) "AES-128-GCM" else "ChaCha20-Poly1305" });
    ok = true;
    return slot;
}

/// Encrypt `data` as one TLS 1.3 application_data record and send it
/// over the conn's TCP fd. Returns bytes consumed from `data` (= the
/// whole buffer on success, since one call = one record up to 16 KiB).
pub fn tlsSend(slot: u8, data: []const u8) isize {
    if (slot >= POOL_SIZE) return -1;
    const c = &pool[slot];
    if (!c.in_use or c.state != .established) return -1;
    if (data.len > MAX_RECORD_PLAINTEXT - 1) return -1; // -1 for inner type byte

    const total = record_mod.encrypt(
        &c.tx_ct,
        data,
        23, // application_data inner type
        c.cipher,
        c.client_key,
        c.client_iv,
        c.client_seq,
    ) catch return -1;
    c.client_seq += 1;
    if (!libc.tcpSend(c.fd, c.tx_ct[0..total])) return -1;
    return @intCast(data.len);
}

/// Read into `out` from the conn's plaintext stream. Returns:
///   > 0  bytes read
///   = 0  peer signalled close_notify (graceful EOF)
///   < 0  error
pub fn tlsRecv(slot: u8, out: []u8) isize {
    if (slot >= POOL_SIZE) return -1;
    const c = &pool[slot];
    if (!c.in_use) return -1;

    // Serve any leftover from a previous record.
    if (c.leftover_pos < c.leftover_len) {
        const avail = c.leftover_len - c.leftover_pos;
        const n = if (avail < out.len) avail else out.len;
        @memcpy(out[0..n], c.leftover[c.leftover_pos .. c.leftover_pos + n]);
        c.leftover_pos += n;
        return @intCast(n);
    }
    c.leftover_pos = 0;
    c.leftover_len = 0;

    if (c.state == .peer_closed) return 0;
    if (c.state != .established) return -1;

    // Loop until we get application data, an alert, or a hard error.
    // TLS 1.3 servers commonly send post-handshake messages (typically
    // NewSessionTicket, inner type 22) interleaved with app data; those
    // are NOT errors and must be skipped silently.
    var record_attempts: u32 = 0;
    while (record_attempts < 8) : (record_attempts += 1) {
        var hdr: [5]u8 = undefined;
        if (readAtLeast(c.fd, &hdr, 5, 30 * SECOND) != 5) {
            if (peerClosed(c.fd)) {
                c.state = .peer_closed;
                return 0;
            }
            return -1;
        }
        const rec_type = hdr[0];
        const rec_len: usize = (@as(usize, hdr[3]) << 8) | @as(usize, hdr[4]);
        if (rec_len > c.rx_ct.len) return -1;
        if (readAtLeast(c.fd, c.rx_ct[0..rec_len], rec_len, 30 * SECOND) != rec_len) return -1;

        if (rec_type != @intFromEnum(types.ContentType.application_data)) {
            // Anything not in application_data record framing this late is
            // a protocol violation under TLS 1.3 (all real records use the
            // app_data outer type after server Finished). Close hard.
            c.state = .errored;
            return -1;
        }

        const pt_len = record_mod.decrypt(
            &c.rx_pt,
            c.rx_ct[0..rec_len],
            &hdr,
            c.cipher,
            c.server_key,
            c.server_iv,
            c.server_seq,
        ) catch {
            c.state = .errored;
            return -1;
        };
        c.server_seq += 1;

        const stripped = record_mod.stripInnerType(c.rx_pt[0..pt_len]);
        switch (stripped.inner_type) {
            23 => { // application_data
                const content = stripped.content;
                if (content.len <= out.len) {
                    @memcpy(out[0..content.len], content);
                    return @intCast(content.len);
                }
                @memcpy(out[0..out.len], content[0..out.len]);
                const remaining = content[out.len..];
                @memcpy(c.leftover[0..remaining.len], remaining);
                c.leftover_pos = 0;
                c.leftover_len = remaining.len;
                return @intCast(out.len);
            },
            21 => { // alert (close_notify or any other)
                c.state = .peer_closed;
                return 0;
            },
            22 => {
                // Post-handshake message — NewSessionTicket, KeyUpdate,
                // CertificateRequest (for mTLS, rare). We don't act on
                // any of them yet; skip the record and try again. Looping
                // is bounded so a malicious peer can't keep us forever.
                continue;
            },
            else => {
                c.state = .errored;
                return -1;
            },
        }
    }
    // Exhausted the post-handshake skip budget without any app data.
    return -1;
}

/// Send a close_notify alert and tear down the TCP. Always frees the
/// slot, even if the alert fails.
pub fn tlsClose(slot: u8) void {
    if (slot >= POOL_SIZE) return;
    const c = &pool[slot];
    if (!c.in_use) return;

    if (c.state == .established) {
        // Alert: level=warning (1), description=close_notify (0).
        const alert = [_]u8{ 1, 0 };
        const total = record_mod.encrypt(
            &c.tx_ct,
            &alert,
            21, // alert inner type
            c.cipher,
            c.client_key,
            c.client_iv,
            c.client_seq,
        ) catch {
            libc.tcpClose(c.fd);
            free(slot);
            return;
        };
        c.client_seq += 1;
        _ = libc.tcpSend(c.fd, c.tx_ct[0..total]);
    }
    libc.tcpClose(c.fd);
    free(slot);
}
