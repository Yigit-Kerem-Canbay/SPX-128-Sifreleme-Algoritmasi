# ===============================================
# SPX-128 - Basit Eğitimsel Blok Şifreleme Algoritması
# Dil: Python 3
# Blok boyutu: 16 byte (128 bit)
# Anahtar boyutu: 8 byte (64 bit)
# ===============================================

def rotl64(x, r):
    """64-bit sola dairesel döndürme"""
    return ((x << r) & ((1 << 64) - 1)) | (x >> (64 - r))

# ---------------- S-Box ve tersi ----------------

def S_byte(x: int) -> int:
    # S(x) = (17x + 43) mod 256
    return (17 * x + 43) % 256

def S_inv_byte(y: int) -> int:
    # S⁻¹(y) = 241(y - 43) mod 256
    return (241 * (y - 43)) % 256

# -------------- Bit/byte dönüştürücüler -------------

def bytes_to_bits(b: bytes):
    bits = []
    for byte in b:
        for i in range(8):
            bits.append((byte >> (7 - i)) & 1)  # MSB-first
    return bits

def bits_to_bytes(bits):
    assert len(bits) % 8 == 0
    out = bytearray()
    for i in range(0, len(bits), 8):
        v = 0
        for j in range(8):
            v = (v << 1) | bits[i + j]
        out.append(v)
    return bytes(out)

# -------------- Permütasyon ve tersi ----------------

def permute_bits(bits):
    n = len(bits)
    out = [0] * n
    for i in range(n):
        newpos = (5 * i) % n
        out[newpos] = bits[i]
    return out

def permute_bits_inv(bits):
    n = len(bits)
    out = [0] * n
    for i in range(n):
        newpos = (77 * i) % n
        out[newpos] = bits[i]
    return out

# -------------- Anahtar genişletme -------------------

def key_schedule(key_bytes: bytes):
    # 64 bit anahtardan 3 tur anahtarı üretir
    assert len(key_bytes) == 8
    k = int.from_bytes(key_bytes, "big")
    Ks = []
    for r in (13, 29, 47):
        Ks.append(rotl64(k, r))
    return Ks  # [K1, K2, K3]

def expand_key_128(k64: int) -> bytes:
    b = k64.to_bytes(8, "big")
    return b + b  # 8 + 8 = 16 byte

# -------------- SPX-128: Tek blok şifreleme ----------

def spx128_encrypt_block(block16: bytes, key8: bytes) -> bytes:
    assert len(block16) == 16
    assert len(key8) == 8

    Ks = key_schedule(key8)
    B = bytearray(block16)

    for i in range(3):
        # 1) Byte dönüşümü
        B = bytearray(S_byte(x) for x in B)
        # 2) Bit karıştırma
        bits = bytes_to_bits(B)
        bits = permute_bits(bits)
        B = bytearray(bits_to_bytes(bits))
        # 3) Anahtar ile karıştırma
        Ki128 = expand_key_128(Ks[i])
        B = bytearray(a ^ b for a, b in zip(B, Ki128))

    return bytes(B)

def spx128_decrypt_block(block16: bytes, key8: bytes) -> bytes:
    assert len(block16) == 16
    assert len(key8) == 8

    Ks = key_schedule(key8)
    B = bytearray(block16)

    for i in range(2, -1, -1):
        # 1) Anahtarı geri al
        Ki128 = expand_key_128(Ks[i])
        B = bytearray(a ^ b for a, b in zip(B, Ki128))
        # 2) Bitleri eski yerine getir
        bits = bytes_to_bits(B)
        bits = permute_bits_inv(bits)
        B = bytearray(bits_to_bytes(bits))
        # 3) Byte'ları eski haline getir
        B = bytearray(S_inv_byte(x) for x in B)

    return bytes(B)

# -------------- Terminal arayüzü ----------------------

def main():
    print("=== SPX-128 Metin Şifreleme Aracı ===\n")

    text = input("Şifrelenecek metni gir (en fazla 16 karakter dikkate alınır): ")

    # Metni baytlara çevir
    pt_bytes = text.encode("utf-8")

    # 16 byte'lık blok oluştur: uzun ise kes, kısa ise 0x00 ile doldur
    block = pt_bytes[:16].ljust(16, b"\x00")

    # Sabit bir 64 bit anahtar (değiştirebilirsin ama ekrana yazmıyoruz)
    key = b"\x01\x23\x45\x67\x89\xab\xcd\xef"

    # Şifreleme
    ct = spx128_encrypt_block(block, key)

    # İçeride kontrol için deşifre edelim (kullanıcıya detay vermeden)
    recovered = spx128_decrypt_block(ct, key)

    print("\n--- SONUÇ ---")
    print("Girilen düz metin  : ", text)
    print("Kullanılan blok    : ", block.rstrip(b'\x00').decode("utf-8", errors="replace"))
    print("Şifrelenmiş çıktı  : ", ct.hex())

    # İç kontrol: şifrelemenin tersinin doğru çalıştığını test edelim
    try:
        recovered_text = recovered.rstrip(b"\x00").decode("utf-8", errors="replace")
        if recovered_text == text[:16]:
            print("Durum              : Şifreleme ve çözme testi başarıyla geçti.")
        else:
            print("Durum              : İç doğrulama testi başarısız (blok uyumsuzluğu).")
    except Exception:
        print("Durum              : İç doğrulamada hata oluştu.")

    print("\nNot: Şifreli çıktı, yukarıda hex formatında gösterilmiştir.")

if __name__ == "__main__":
    main()
