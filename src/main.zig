const std = @import("std");
const c = @cImport({
    @cInclude("secp256k1.h");
});

fn makeContext() ?*c.secp256k1_context {
    // Context flags are deprecated/invalid in current libsecp256k1 builds → pass 0
    return c.secp256k1_context_create(0);
}

fn randomPrivKey(ctx: *c.secp256k1_context) ![32]u8 {
    var sk: [32]u8 = undefined;
    while (true) {
        // Fill with CSPRNG bytes
        std.crypto.random.bytes(&sk);
        // Verify the 32-byte scalar is valid
        if (c.secp256k1_ec_seckey_verify(ctx, &sk[0]) == 1) break;
    }
    return sk;
}

fn pubkeyFromSecret(ctx: *c.secp256k1_context, sk: *const [32]u8) ![33]u8 {
    var pk: c.secp256k1_pubkey = undefined;
    if (c.secp256k1_ec_pubkey_create(ctx, &pk, &sk[0]) != 1)
        return error.PubkeyCreateFailed;

    var out_len: usize = 33;
    var out_buf: [33]u8 = undefined;
    if (c.secp256k1_ec_pubkey_serialize(
        ctx,
        &out_buf,
        &out_len,
        &pk,
        c.SECP256K1_EC_COMPRESSED, // 33-byte compressed
    ) != 1 or out_len != 33) return error.SerializeFailed;

    return out_buf;
}

fn signAndVerify(ctx: *c.secp256k1_context, sk: *const [32]u8, pk: *const c.secp256k1_pubkey) !bool {
    // Demo: 32-byte “message hash”. In real code: hash your msg to 32 bytes (e.g., SHA-256).
    const msg32 = [_]u8{0x42} ** 32;

    var sig: c.secp256k1_ecdsa_signature = undefined;
    if (c.secp256k1_ecdsa_sign(ctx, &sig, &msg32, &sk[0], null, null) != 1)
        return error.SignFailed;

    // 1 = valid, 0 = invalid
    return c.secp256k1_ecdsa_verify(ctx, &sig, &msg32, pk) == 1;
}

pub fn main() !void {
    const ctx = makeContext() orelse return error.ContextInit;
    defer c.secp256k1_context_destroy(ctx);

    // 32-byte private key
    const sk = try randomPrivKey(ctx);

    // pubkey object (needed for verify) + 33-byte compressed serialization
    var pk_obj: c.secp256k1_pubkey = undefined;
    if (c.secp256k1_ec_pubkey_create(ctx, &pk_obj, &sk[0]) != 1)
        return error.PubkeyCreateFailed;

    const pk33 = blk: {
        const buf = try pubkeyFromSecret(ctx, &sk);
        break :blk buf;
    };

    const ok = try signAndVerify(ctx, &sk, &pk_obj);
    const verdict: []const u8 = if (ok) "YES" else "NO";

    std.debug.print("Privkey (32B hex): {s}\n", .{std.fmt.bytesToHex(&sk, .lower)});
    std.debug.print("Pubkey (33B hex): {s}\n", .{std.fmt.bytesToHex(&pk33, .lower)});
    std.debug.print("Signature valid? {s}\n", .{verdict});
}
