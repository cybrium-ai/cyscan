"""Fixture for the CBR-CRYPTO-* crypto-BOM pack — classical (quantum-vulnerable)
key material. Every call below is a real inventory target; none is a 'bug'."""
from cryptography.hazmat.primitives.asymmetric import rsa, dsa, ec, dh
from Crypto.PublicKey import RSA

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
dsa_key = dsa.generate_private_key(key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
dh_params = dh.generate_parameters(generator=2, key_size=2048)
legacy = RSA.generate(2048)
