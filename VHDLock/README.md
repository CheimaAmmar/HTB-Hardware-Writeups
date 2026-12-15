# VHDLock — Hack The Box

## Challenge Information

| Field | Details |
|---|---|
| Platform | Hack The Box |
| Challenge | VHDLock |
| Category | Hardware |
| Techniques | VHDL Reverse Engineering, XOR Cryptanalysis |

## Challenge Description

The challenge takes place in an escape room where the objective is to recover an encrypted password in order to unlock the final door.

The main clue is that the encryption key consists of a 4-byte sequence.

## 1. File Analysis

The challenge provides two files:

- [lock.vhd](./lock.vhd): Original VHDL source code implementing the encryption circuit.
- [out.txt](./out.txt): Encrypted output values.

The first step is to inspect the provided files:

```bash
file *
cat lock.vhd
cat out.txt
```

The objective is to understand the encryption mechanism before attempting to recover the key.

## 2. VHDL Reverse Engineering

The VHDL source code contains three main components:

- A 16-bit XOR component.
- A 4-to-16 decoder.
- A main component connecting the decoders and the XOR operations.

The complete VHDL implementation is available in [lock.vhd](./lock.vhd).

### 2.1. XOR Component

The first component implements a bitwise XOR operation between two 16-bit inputs.

```vhdl
entity xor_get is
    port(
        input1, input2 : in std_logic_vector(15 downto 0);
        output : out std_logic_vector(15 downto 0)
    );
end xor_get;

architecture Behavioral of xor_get is
begin
    output <= input1 xor input2;
end Behavioral;
```

XOR is a reversible logical operation.

Its truth table is:

| A | B | A XOR B |
|---|---|---|
| 0 | 0 | 0 |
| 0 | 1 | 1 |
| 1 | 0 | 1 |
| 1 | 1 | 0 |

Its main property is:

```text
A XOR K = C
C XOR K = A
```

Therefore, if the encryption key is known, the original value can be recovered by applying the XOR operation again.

Similarly, if both the plaintext and ciphertext are known, the key can be recovered:

```text
K = A XOR C
```

This property is used later to recover the encryption key.

### 2.2. 4-to-16 Decoder

The second component implements a 4-to-16 decoder.

It receives a 4-bit input and generates a 16-bit output where exactly one bit is set to 1.

This representation is known as one-hot encoding.

| Input | Binary Input | Decimal Output |
|---|---|---:|
| 0 | 0000 | 1 |
| 1 | 0001 | 2 |
| 2 | 0010 | 4 |
| 3 | 0011 | 8 |
| 4 | 0100 | 16 |
| 5 | 0101 | 32 |
| 6 | 0110 | 64 |
| 7 | 0111 | 128 |
| 8 | 1000 | 256 |
| 9 | 1001 | 512 |
| 10 | 1010 | 1024 |
| 11 | 1011 | 2048 |
| 12 | 1100 | 4096 |
| 13 | 1101 | 8192 |
| 14 | 1110 | 16384 |
| 15 | 1111 | 32768 |

The decoder can be mathematically represented as:

```text
D(x) = 2^x = 1 << x
```

For example:

```text
Input  = 0100 (4)
Output = 0000000000010000 (16)
```

In this example, the decoder activates bit number 4.

The decoder operation is reversible because the position of the active bit identifies the original input.

The inverse operation is:

```text
x = log2(D)
```

For example:

```text
D = 16

x = log2(16) = 4
```

### 2.3. Main Component

The main component connects the two decoders to two XOR components.

```vhdl
L0 : decoder_4x16 port map(input_1,decoder1);
L1 : decoder_4x16 port map(input_2,decoder2);

L2 : xor_get port map(decoder1,xorKey,output1);
L3 : xor_get port map(decoder2,xorKey,output2);
```

The design receives:

- Two 4-bit inputs.
- One 16-bit XOR key input.

Each 8-bit ASCII character is divided into two parts:

- High nibble: the four most significant bits.
- Low nibble: the four least significant bits.

Both nibbles pass through their respective decoders before being XORed with the same key value.

The encryption architecture can be represented as follows:

```text
              ASCII Character (8 bits)
                        |
              +---------+---------+
              |                   |
         High nibble          Low nibble
           (4 bits)            (4 bits)
              |                   |
        Decoder 4x16        Decoder 4x16
              |                   |
           XOR <---- Key ----> XOR
              |                   |
          output1             output2
           (16 bits)           (16 bits)
```

The encryption equations are:

```text
output1 = (1 << high_nibble) XOR key
output2 = (1 << low_nibble) XOR key
```

Although the VHDL component accepts a 16-bit key input, the encrypted data reveals that individual bytes from the four-byte password key are supplied cyclically as 16-bit values.

The cyclic key scheduling is not explicitly implemented in the provided VHDL source. It is inferred from the encrypted output.

## 3. Encrypted Output Analysis

The [out.txt](./out.txt) file contains pairs of decimal values.

The first four lines are:

```text
35 307
17 33
33 53
183 2103
```

Each line represents the two encrypted nibbles of a single ASCII character.

The challenge description indicates that the encryption key consists of four bytes.

A four-byte key theoretically provides:

```text
2^32 = 4,294,967,296 possible keys
```

Instead of performing a brute-force attack against all possible 32-bit keys, the known structure of HTB flags can be exploited.

## 4. Known-Plaintext Attack

Hack The Box flags start with the known prefix:

```text
HTB{
```

Since the first four plaintext characters are known, their encrypted representations can be used to recover the four key bytes.

The attack relies on the reversible property of XOR:

```text
Ciphertext = Decoded_Value XOR Key

Key = Ciphertext XOR Decoded_Value
```

### 4.1. Recovering the First Key Byte

The first character is `H`.

Its ASCII representation is:

```text
Decimal:      72
Hexadecimal:  0x48
Binary:       01001000
```

Dividing the character into two nibbles:

```text
High nibble = 0100 = 4
Low nibble  = 1000 = 8
```

Applying the decoder:

```text
decoder1 = 1 << 4 = 16
decoder2 = 1 << 8 = 256
```

The first encrypted pair is:

```text
35 307
```

The key can therefore be recovered:

```text
key1 = 35 XOR 16
     = 51
```

Binary representation:

```text
35 = 00100011
16 = 00010000
     --------
51 = 00110011
```

The second output confirms the result:

```text
key1 = 307 XOR 256
     = 51
```

Both operations return the same key value.

The decimal value 51 corresponds to:

```text
Hexadecimal: 0x33
ASCII:       3
```

The first byte of the encryption key is `3`.

### 4.2. Recovering the Second Key Byte

The second character is `T`.

```text
ASCII Hex   = 0x54
High nibble = 5
Low nibble  = 4
```

Decoder outputs:

```text
decoder1 = 1 << 5 = 32
decoder2 = 1 << 4 = 16
```

The second encrypted pair is:

```text
17 33
```

Recover the key:

```text
key2 = 17 XOR 32 = 49
key2 = 33 XOR 16 = 49
```

The second key byte is:

```text
49 = 0x31 = '1'
```

### 4.3. Recovering the Third Key Byte

The third character is `B`.

```text
ASCII Hex   = 0x42
High nibble = 4
Low nibble  = 2
```

Decoder outputs:

```text
decoder1 = 1 << 4 = 16
decoder2 = 1 << 2 = 4
```

The third encrypted pair is:

```text
33 53
```

Recover the key:

```text
key3 = 33 XOR 16 = 49
key3 = 53 XOR 4  = 49
```

The third key byte is:

```text
49 = 0x31 = '1'
```

### 4.4. Recovering the Fourth Key Byte

The fourth character is `{`.

```text
ASCII Hex   = 0x7B
High nibble = 7
Low nibble  = 11
```

Decoder outputs:

```text
decoder1 = 1 << 7  = 128
decoder2 = 1 << 11 = 2048
```

The fourth encrypted pair is:

```text
183 2103
```

Recover the key:

```text
key4 = 183 XOR 128   = 55
key4 = 2103 XOR 2048 = 55
```

The fourth key byte is:

```text
55 = 0x37 = '7'
```

### 4.5. Complete Encryption Key

| Character | ASCII Hex | High Nibble | Low Nibble | Key Decimal | Key ASCII |
|---|---|---:|---:|---:|---|
| H | 0x48 | 4 | 8 | 51 | 3 |
| T | 0x54 | 5 | 4 | 49 | 1 |
| B | 0x42 | 4 | 2 | 49 | 1 |
| { | 0x7B | 7 | 11 | 55 | 7 |

The recovered four-byte encryption key is:

```text
ASCII:       3117
Hexadecimal: 33 31 31 37
Decimal:     51 49 49 55
```

The key is applied cyclically to the remaining characters:

```text
3 1 1 7 3 1 1 7 3 1 1 7 ...
```

## 5. Decryption Process

Once the complete key is recovered, the encryption process can be reversed.

The decryption consists of four steps:

1. Select the corresponding key byte.
2. Reverse the XOR operation.
3. Reverse the one-hot encoding.
4. Reconstruct the original ASCII character.

### Example

Consider the fifth encrypted pair:

```text
35 563
```

The fifth character uses the first key byte again because the key repeats every four bytes.

```text
key = 51
```

Reverse the XOR operation:

```text
decoder1 = 35 XOR 51  = 16
decoder2 = 563 XOR 51 = 512
```

Reverse the decoder:

```text
high_nibble = log2(16)  = 4
low_nibble  = log2(512) = 9
```

Reconstruct the ASCII character:

```text
High nibble = 0100
Low nibble  = 1001

ASCII Binary = 01001001
ASCII Hex    = 0x49
```

Using bitwise operations:

```text
ASCII = (4 << 4) | 9
      = 73
      = 'I'
```

The same operation is repeated for every encrypted pair in the file.

## 6. Python Automation

A Python script was developed to automate the key recovery and decryption process.

The complete implementation is available in [solve.py](./solve.py).

### 6.1. Reading the Encrypted Data

```python
with open("out.txt", "r") as f:
    data = [
        tuple(map(int, line.split()))
        for line in f if line.strip()
    ]
```

This code reads the encrypted file and converts each line into a pair of integers.

### 6.2. Extracting the Nibbles

```python
high = ord(char) >> 4
low = ord(char) & 0xF
```

- `ord(char)` returns the ASCII value of a character.
- `>> 4` extracts the high nibble.
- `& 0xF` extracts the low nibble.

### 6.3. Recovering the Key

```python
k1 = output1 ^ (1 << high)
k2 = output2 ^ (1 << low)

assert k1 == k2

key.append(k1)
```

The decoder outputs are reconstructed and XORed with the encrypted values.

The assertion verifies that both operations return the same key byte.

### 6.4. Repeating the Key

```python
k = key[i % len(key)]
```

The modulo operation ensures that the four-byte key is reused cyclically.

### 6.5. Reversing the Encryption

```python
decoder1 = output1 ^ k
decoder2 = output2 ^ k

high = decoder1.bit_length() - 1
low = decoder2.bit_length() - 1
```

The XOR operation recovers the original decoder outputs.

For valid one-hot values, the `bit_length()` method identifies the position of the active bit, allowing the original nibble to be recovered.

### 6.6. Reconstructing the ASCII Character

```python
char = chr((high << 4) | low)
flag += char
```

The high nibble is shifted left by four positions and combined with the low nibble using a bitwise OR.

The resulting ASCII value is converted back into a character.

### 6.7. Running the Script

From the VHDLock directory:

```bash
python3 solve.py
```

No external Python libraries are required.

## 7. Flag Recovery

After executing the Python script, the encryption key and the complete flag are successfully recovered.

![Flag Recovery](images/01_flag.png)


## Conclusion

This challenge demonstrates how hardware implementations can contain cryptographic weaknesses.

By analyzing the VHDL architecture and exploiting the properties of XOR, repeated keys, and one-hot encoding, the encryption key and the original password were successfully recovered without brute force.
