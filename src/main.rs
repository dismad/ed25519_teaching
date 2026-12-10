use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use hex;
use std::io::{self, Write};

// ANSI colors
const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const BLUE: &str = "\x1b[34m";
const MAGENTA: &str = "\x1b[35m";
const CYAN: &str = "\x1b[36m";

fn pause(msg: &str) {
    println!("\n{}{}{}", YELLOW, msg, RESET);
    print!("{}Press Enter to continue...{}", CYAN, RESET);
    io::stdout().flush().unwrap();
    let mut input = String::new();
    io::stdin().read_line(&mut input).unwrap();
    println!();
}

fn section(title: &str) {
    println!("\n{}{}{}", BOLD, BLUE, "=".repeat(70));
    println!("  {}", title);
    println!("{}{}", "=".repeat(70), RESET);
}

fn show_bytes(label: &str, bytes: &[u8]) {
    println!("{}{}:{}", BOLD, label, RESET);
    println!("  {}{}{}", GREEN, hex::encode(bytes), RESET);
}

fn show_point(label: &str, p: &EdwardsPoint) {
    let c = p.compress().to_bytes();
    println!("{}{} (compressed):{} {}{}{}", BOLD, label, RESET, MAGENTA, hex::encode(c), RESET);
}

fn main() {
    println!("{}{}{}", BOLD, CYAN, "=".repeat(70));
    println!("  Ed25519 Step-by-Step Teaching Program");
    println!("  RFC 8032 Test Vector 1  —  with curve addition demo");
    println!("{}{}", "=".repeat(70), RESET);

    // ---------- CURVE ADDITION DEMO ----------
    section("CURVE ADDITION (Edwards form used by Ed25519)");

    println!("Ed25519 uses a twisted Edwards curve:");
    println!("  {}-x² + y² = 1 + d x² y²{}", YELLOW, RESET);
    println!("with {}d = -121665/121666{} over {}F_p, p = 2^255 - 19{}.", YELLOW, RESET, YELLOW, RESET);
    println!();
    println!("The group law is given by an explicit rational formula ({}complete, no special cases{}):", GREEN, RESET);
    println!();
    println!("  {}(x₁, y₁) + (x₂, y₂) = ({}", CYAN, RESET);
    println!("      {}   x₁y₂ + y₁x₂             y₁y₂ − x₁x₂{}", CYAN, RESET);
    println!("      {}  ─────────────    ,    ─────────────{}", CYAN, RESET);
    println!("      {}  1 + d x₁x₂y₁y₂        1 − d x₁x₂y₁y₂{}", CYAN, RESET);
    println!("  {}){}", CYAN, RESET);
    println!();
    println!("This is the algebraic replacement for the chord-and-tangent construction on Weierstrass curves.");
    pause("The formula always works; there is no 'point at infinity' special case.");

    println!("Concrete example with the base point B:");
    let b = ED25519_BASEPOINT_POINT;
    show_point("B", &b);

    let two_b = b + b;
    show_point("2B = B + B", &two_b);

    let three_b = two_b + b;
    show_point("3B = 2B + B", &three_b);

    println!();
    println!("Each of these additions used the Edwards formula above.");
    println!("Scalar multiplication [a]B is just repeated application");
    println!("of this addition (via double-and-add or a ladder).");
    pause("You have now seen the actual group operation that Ed25519 uses.");

    // ---------- Original flow ----------
    let private_key_bytes: [u8; 32] = hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        .unwrap()
        .try_into()
        .unwrap();
    let message: &[u8] = b"";

    section("INPUTS");
    show_bytes("Private key k (32 bytes)", &private_key_bytes);
    println!("Message M: (empty)");
    pause("We start with a fixed 32-byte secret and an empty message.");

    section("KEY GENERATION");

    println!("{}Step 1 — Expand the private key{}", BOLD, RESET);
    println!("Compute h = SHA-512(k).  This gives 64 bytes of pseudorandom data.");
    let mut hasher = Sha512::new();
    hasher.update(&private_key_bytes);
    let h = hasher.finalize();
    show_bytes("h = SHA-512(k)", &h);

    let mut h_l = [0u8; 32];
    h_l.copy_from_slice(&h[..32]);
    let h_r = &h[32..];
    show_bytes("h_L (bytes 0..31)", &h_l);
    show_bytes("h_R (bytes 32..63)", h_r);
    pause("The left half will become the secret scalar; the right half seeds the nonce.");

    println!("{}Step 2 — Clamp h_L  (show the bit operations){}", BOLD, RESET);
    println!("We must force the scalar into the prime-order subgroup and clear the cofactor.");
    println!();
    println!("Original h_L[0]  = {}{:08b}{}  (binary)", YELLOW, h_l[0], RESET);
    println!("Original h_L[31] = {}{:08b}{}  (binary)", YELLOW, h_l[31], RESET);
    println!();
    println!("Operation 1: h_L[0] &= 248");
    println!("  248 = {}0b11111000{}", YELLOW, RESET);
    println!("  This clears the lowest 3 bits (makes the scalar a multiple of 8).");
    h_l[0] &= 248;
    println!("  After: h_L[0] = {}{:08b}{}", GREEN, h_l[0], RESET);
    println!();
    println!("Operation 2: h_L[31] &= 63");
    println!("  63  = {}0b00111111{}", YELLOW, RESET);
    println!("  This clears the highest bit.");
    h_l[31] &= 63;
    println!("  After: h_L[31] = {}{:08b}{}", GREEN, h_l[31], RESET);
    println!();
    println!("Operation 3: h_L[31] |= 64");
    println!("  64  = {}0b01000000{}", YELLOW, RESET);
    println!("  This sets the second-highest bit (so the scalar is at least 2^254).");
    h_l[31] |= 64;
    println!("  After: h_L[31] = {}{:08b}{}", GREEN, h_l[31], RESET);
    println!();
    show_bytes("Clamped h_L", &h_l);
    pause("Clamping is finished. The scalar is now safe for multiplication.");

    let a = Scalar::from_bytes_mod_order(h_l);
    show_bytes("Secret scalar a = clamped_h_L  (mod ℓ)", &a.to_bytes());
    pause("a is the secret integer we will multiply by the base point.");

    println!("{}Step 3 — Public key{}", BOLD, RESET);
    println!("Compute A = [a] · B   (repeated Edwards additions)");
    let public_point = &a * ED25519_BASEPOINT_POINT;
    let public_key = public_point.compress().to_bytes();
    show_bytes("Public key A (compressed)", &public_key);
    pause("Anyone can now verify signatures with this 32-byte public key.");

    section("SIGNING");

    println!("{}Step 4 — Deterministic nonce{}", BOLD, RESET);
    println!("r_hash = SHA-512(h_R || M)");
    println!("r      = r_hash interpreted as a 512-bit integer, reduced mod ℓ");
    let mut nonce_hasher = Sha512::new();
    nonce_hasher.update(h_r);
    nonce_hasher.update(message);
    let r_hash = nonce_hasher.finalize();
    show_bytes("SHA-512(h_R || M)", &r_hash);
    let r = Scalar::from_bytes_mod_order_wide(&r_hash.into());
    show_bytes("Nonce scalar r", &r.to_bytes());
    pause("Because the nonce comes from the private key and the message, it is deterministic.");

    println!("{}Step 5 — Commitment point R{}", BOLD, RESET);
    println!("R = [r] · B   (again, repeated Edwards additions)");
    let r_point = &r * ED25519_BASEPOINT_POINT;
    let r_bytes = r_point.compress().to_bytes();
    show_bytes("R (compressed)", &r_bytes);
    pause("R is the first 32 bytes of the signature.");

    println!("{}Step 6 — Challenge{}", BOLD, RESET);
    println!("k_hash = SHA-512(R || A || M)");
    println!("k      = k_hash reduced mod ℓ");
    let mut k_hasher = Sha512::new();
    k_hasher.update(&r_bytes);
    k_hasher.update(&public_key);
    k_hasher.update(message);
    let k_hash = k_hasher.finalize();
    show_bytes("SHA-512(R || A || M)", &k_hash);
    let k = Scalar::from_bytes_mod_order_wide(&k_hash.into());
    show_bytes("Challenge scalar k", &k.to_bytes());
    pause("The challenge cryptographically binds R, A, and the message.");

    println!("{}Step 7 — Response{}", BOLD, RESET);
    println!("S = (r + k · a)  mod ℓ");
    let s = r + k * a;
    show_bytes("Response scalar S", &s.to_bytes());

    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&r_bytes);
    signature[32..].copy_from_slice(&s.to_bytes());
    show_bytes("Signature = R || S", &signature);
    pause("The 64-byte signature is complete.");

    section("VERIFICATION");

    println!("{}Step 8 — Verifier recomputes the challenge{}", BOLD, RESET);
    let r_point_v = CompressedEdwardsY(r_bytes).decompress().unwrap();
    let a_point_v = CompressedEdwardsY(public_key).decompress().unwrap();

    let mut k_hasher_v = Sha512::new();
    k_hasher_v.update(&r_bytes);
    k_hasher_v.update(&public_key);
    k_hasher_v.update(message);
    let k_hash_v = k_hasher_v.finalize();
    let k_v = Scalar::from_bytes_mod_order_wide(&k_hash_v.into());
    show_bytes("Verifier's k", &k_v.to_bytes());
    pause("This must match the k the signer used.");

    println!("{}Step 9 — Check the group equation{}", BOLD, RESET);
    println!("Left  side: [S] · B");
    println!("Right side: R + [k] · A");
    println!("(both sides computed with Edwards addition)");
    let left = &s * ED25519_BASEPOINT_POINT;
    let right = r_point_v + &k_v * a_point_v;

    show_bytes("Left  [S]B", &left.compress().to_bytes());
    show_bytes("Right R + [k]A", &right.compress().to_bytes());
    println!("\nEqual? {}", left == right);

    if left == right {
        println!("\n{}{}*** VERIFICATION SUCCESS ***{}", BOLD, GREEN, RESET);
    } else {
        println!("\n{}{}*** VERIFICATION FAILED ***{}", BOLD, RED, RESET);
    }

    section("DONE");
    println!("Every arithmetic step of Ed25519 has been shown,");
    println!("including the Edwards addition law that replaces");
    println!("the classical chord-and-tangent picture.");
}