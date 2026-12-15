# Crypto-BOM extended fixture (T007-T010, Python). Positive + deprecated + benign.
import oqs                                    # PQC +1
from pqcrypto.kem import mlkem768             # PQC +1
from Crypto.Cipher import DES, ARC4
from cryptography.hazmat.primitives.ciphers import algorithms
c = DES.new(k)                                # weak cipher +1
d = ARC4.new(k)                               # weak cipher +1
e = algorithms.TripleDES(k)                   # weak cipher +1
from cryptography.hazmat.primitives.asymmetric import ec
a = ec.SECP256R1()                            # classical curve +1
b = ec.SECP384R1()                            # classical curve +1
# Benign: oqs DES.new ec.SECP256R1 mlkem768 in a comment must not fire.
s = "import oqs DES.new ec.SECP256R1 mlkem768"
import os
import json
