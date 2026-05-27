---
name: misc
description: General CTF methodology covering flag format recognition, common encodings, cryptography basics, and miscellaneous challenge patterns.
---

# Miscellaneous CTF Methodology

## Flag Formats

Recognize and extract flags matching these patterns:

```
flag{...}
CTF{...}
picoCTF{...}
HTB{...}
THM{...}
flag{...}
PCTF{...}
DCTF{...}
```

Regex for broad flag hunting: `[A-Za-z]+CTF\{[^}]+\}|flag\{[^}]+\}|HTB\{[^}]+\}`

When searching files, logs, or output for flags:

```bash
grep -rE "flag\{|CTF\{|picoCTF\{|HTB\{" /path/
strings target_file | grep -i flag
```

## Common Encodings

### Base64

```
# Encode
echo -n "payload" | base64

# Decode
echo "cGF5bG9hZA==" | base64 -d

# Multiple layers: decode repeatedly until readable
echo "Wm1GclF..." | base64 -d | base64 -d | base64 -d
```

Identify by: alphanumeric + `/+`, padded with `=`. Length is always a multiple of 4.

### Hex

```
# Decode
echo "666c6167" | xxd -r -p

# Encode
echo -n "flag" | xxd -p
```

Identify by: only characters `0-9a-fA-F`. Even-length string.

### URL Encoding

```
%48%65%6c%6c%6f → Hello

# Decode
python3 -c "from urllib.parse import unquote; print(unquote('%48%65%6c%6c%6f'))"
```

### ROT13

```
# Decode
echo "synt" | tr 'A-Za-z' 'N-ZA-Mn-za-m'
# synt → flag
```

### Binary

```
# Decode binary string to ASCII
python3 -c "print(''.join(chr(int(b,2)) for b in ['01000110','01001100','01000001','01000111']))"
```

### Morse Code

```
..-. .-.. .- --. → FLAG
# Separator: spaces between letters, / or | between words
```

### Base32

```
# Decode
echo "IZUW====" | base32 -d
# Uses A-Z, 2-7, padded with =
```

### Base85/Ascii85

```
# Decode
python3 -c "import base64; print(base64.a85decode(b'<~...~>').decode())"
```

## Cryptography Basics

### Caesar Cipher

Brute force all 26 shifts:

```bash
for i in $(seq 0 25); do
  echo "CIPHERTEXT" | caesar $i
done
```

### Vigenere Cipher

Determine key length with Kasiski examination or index of coincidence, then frequency analysis per position.

Online tools: dcode.fr/vigenere-cipher

### XOR

```python
# Single-byte XOR brute force
def xor_decrypt(ciphertext, key):
    return bytes([b ^ key for b in ciphertext])

for key in range(256):
    result = xor_decrypt(ciphertext_bytes, key)
    if b'flag' in result or b'CTF' in result:
        print(f"Key: {key}, Plaintext: {result}")
```

Common XOR key patterns: single byte, repeating key (the key string cycles), key derived from a known plaintext fragment.

### RSA

Common attacks:

```
# Small exponent (e=3) with short message: cube root the ciphertext
python3 -c "import gmpy2; print(gmpy2.iroot(C, 3))"

# Factor N when p and q are close: Fermat factorization
python3 -c "import sympy; print(sympy.factorint(N))"

# Common factor between two moduli: GCD attack
python3 -c "import math; print(math.gcd(N1, N2))"

# Wiener attack (small d): use RsaCtfTool
python3 RsaCtfTool.py -n N -e e --attack wiener
```

### Hash Identification

```
# Identify hash type by length and format
MD5:     32 hex chars
SHA1:    40 hex chars
SHA256:  64 hex chars
SHA512:  128 hex chars
bcrypt:  $2b$... or $2a$...
```

Crack with hashcat or john:

```bash
# MD5
hashcat -m 0 hash.txt rockyou.txt

# SHA256
hashcat -m 1400 hash.txt rockyou.txt

# bcrypt
hashcat -m 3200 hash.txt rockyou.txt

# John
john --wordlist=/usr/share/wordlists/rockyou.txt hash.txt
```

## Steganography

```bash
# Image metadata
exiftool image.png
exiftool image.jpg

# Strings in binary
strings -n 8 image.png | grep -i flag

# Binwalk: extract embedded files
binwalk -e image.png

# Steghide (JPEG, BMP, WAV, AU)
steghide extract -sf image.jpg

# Zsteg (PNG, BMP)
zsteg image.png

# Stegsolve: analyze color planes, LSB

# Check for appended data after image end marker
xxd image.png | tail -20
```

## Network Analysis (PCAP)

```bash
# Basic info
tshark -r capture.pcap

# HTTP requests
tshark -r capture.pcap -Y "http.request" -T fields -e http.request.method -e http.request.uri

# Extract HTTP objects
tshark -r capture.pcap --export-objects http,output_dir

# DNS queries
tshark -r capture.pcap -Y "dns.qr==0" -T fields -e dns.qry.name

# Follow TCP stream
tshark -r capture.pcap -z "follow,tcp,ascii,0"

# Filter by IP
tshark -r capture.pcap -Y "ip.addr==10.0.0.1"
```

## Forensics Basics

```bash
# File type identification
file mystery_file

# Entropy analysis (detect encryption/compression)
python3 -c "import math; data=open('file','rb').read(); print(-sum(data.count(b)/len(data)*math.log2(data.count(b)/len(data)) for b in set(data)))"

# Partition/table recovery
testdisk

# Memory forensics (Volatility)
volatility -f memory.dmp imageinfo
volatility -f memory.dmp --profile=PROFILE pslist
volatility -f memory.dmp --profile=PROFILE filescan | grep -i flag

# Disk forensics
binwalk firmware.bin
foremost -i disk_image.raw -o output/
```
