<?php
// Crypto-BOM fixture — classical asymmetric key generation (PHP).
$a = \phpseclib3\Crypt\RSA::createKey(2048);
$b = EC::createKey("secp256r1");
$c = DSA::createKey(2048);
$d = openssl_pkey_new(array("private_key_type" => OPENSSL_KEYTYPE_RSA));
$e = openssl_pkey_new(array("private_key_type" => OPENSSL_KEYTYPE_DSA));
// Benign: RSA::createKey in a comment / string must not fire.
$note = "RSA::createKey and openssl_pkey_new OPENSSL_KEYTYPE_RSA";
$x = Foo::bar();
$y = RSA::other();
