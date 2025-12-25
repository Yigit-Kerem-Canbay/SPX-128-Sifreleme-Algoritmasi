# 🛡️ SPX-128 Block Cipher

SPX-128, eğitim amaçlı geliştirilmiş basit bir blok şifreleme algoritmasıdır.  
Algoritma; **ikame (substitution)**, **permütasyon (permutation)** ve **XOR** işlemlerini birleştirerek
128-bit veri blokları üzerinde şifreleme gerçekleştirir.

Bu proje, kriptografi prensiplerini anlamayı kolaylaştırmak ve blok şifre yapısını uygulamalı göstermek için tasarlanmıştır.

---

## 🔧 Özellikler
- **Blok Boyutu:** 128-bit (16 byte)
- **Anahtar Boyutu:** 64-bit (8 byte)
- **Turlar:** 3 tur şifreleme
- **Kullanılan Yapılar:**
  - S-Box tabanlı ikame
  - Bit düzeyinde permütasyon
  - XOR tabanlı anahtar karıştırma
- Eğitim amaçlıdır, gerçek dünyada güvenlik amacıyla kullanılmamalıdır.

---

## 🚀 Çalıştırma

### 1️⃣ Gereksinimler
- Python 3.8 veya üstü

### 2️⃣ Çalıştırma Adımları

```bash
git clone https://github.com/KULLANICI_ADIN/SPX-128-Block-Cipher.git
cd SPX-128-Block-Cipher
python spx128.py
