#!/usr/bin/env python3

# Read encrypted data
with open("out.txt", "r") as f:
    data = [
        tuple(map(int, line.split()))
        for line in f if line.strip()
    ]

# Known plaintext
prefix = "HTB{"

# Recover the 4-byte encryption key
key = []

for i, char in enumerate(prefix):

    high = ord(char) >> 4
    low = ord(char) & 0xF

    output1, output2 = data[i]

    k1 = output1 ^ (1 << high)
    k2 = output2 ^ (1 << low)

    assert k1 == k2

    key.append(k1)

print("[+] Key:", bytes(key).decode())

# Decrypt the encrypted data
flag = ""

for i, (output1, output2) in enumerate(data):

    k = key[i % len(key)]

    # Reverse XOR
    decoder1 = output1 ^ k
    decoder2 = output2 ^ k

    # Reverse the decoder
    high = decoder1.bit_length() - 1
    low = decoder2.bit_length() - 1

    # Reconstruct ASCII character
    char = chr((high << 4) | low)

    flag += char

print("[+] FLAG:", flag)