# Crypto-BOM fixture — classical asymmetric key generation (Ruby).
k = OpenSSL::PKey::RSA.new(2048)
e = OpenSSL::PKey::EC.generate("prime256v1")
d = OpenSSL::PKey::DSA.new(2048)
# Benign: OpenSSL::PKey::RSA.new in a comment / string must not fire.
note = "OpenSSL::PKey::RSA.new and DSA.generate"
s = Struct.new(:bits)
u = Foo::Bar.new
x = OpenSSL::PKey::RSA.export   # RSA but method export, not new/generate
