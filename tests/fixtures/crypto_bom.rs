// Crypto-BOM fixture — classical asymmetric key generation (Rust).
fn key_gen() {
    let k = Rsa::generate(2048).unwrap();
    let p = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    // Benign: Rsa::generate in a comment / string must not fire.
    let note = "Rsa::generate and RsaPrivateKey::new";
    let x = Foo::generate();
    let y = RsaPrivateKey::default();
}
