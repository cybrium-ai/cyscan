c = OpenSSL::Cipher.new("DES-CBC")   # weak cipher +1
d = OpenSSL::Cipher.new("RC4")       # weak cipher +1
ok = OpenSSL::Cipher.new("aes-256-gcm")  # 0
# OpenSSL::Cipher.new("DES") in a comment must not fire
s = "OpenSSL::Cipher.new DES RC4"
