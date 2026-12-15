\# VHDLock — Hack The Box



\## Challenge Information



| Field | Details |

|---|---|

| Platform | Hack The Box |

| Challenge | VHDLock |

| Category | Hardware |

| Techniques | VHDL Reverse Engineering, XOR Cryptanalysis |



\## Challenge Description



The challenge takes place in an escape room where

the objective is to recover an encrypted password

in order to unlock the final door.



The main clue is that the encryption key consists

of a 4-byte sequence.



\## 1. File Analysis



The challenge provides two files:



\- `lock.vhd`: Contains the hardware implementation

&#x20; of the encryption algorithm using VHDL.

\- `out.txt`: Contains the encrypted output values.



The first step is to inspect the provided files:



```bash

file \*

cat lock.vhd

cat out.txt

```



The objective is to understand the encryption

mechanism before attempting to recover the key.



\## 2. VHDL Reverse Engineering



The VHDL source code contains three main components:



\- A 16-bit XOR component.

\- A 4-to-16 decoder.

\- A main component connecting the decoders and

&#x20; the XOR operations.



!\[VHDL Source Code](images/01\_vhdl\_code.png)



\### 2.1. XOR Component



The first component implements a bitwise XOR

operation between two 16-bit inputs.



```vhdl

entity xor\_get is

&#x20;   port(

&#x20;       input1, input2 : in std\_logic\_vector(15 downto 0);

&#x20;       output : out std\_logic\_vector(15 downto 0)

&#x20;   );

end xor\_get;



architecture Behavioral of xor\_get is

begin

&#x20;   output <= input1 xor input2;

end Behavioral;

```



XOR is a reversible logical operation.



Its main property is:



```text

A XOR K = C

C XOR K = A

```



Therefore, if the encryption key is known,

the original value can be recovered by applying

the XOR operation again.



\### 2.2. 4-to-16 Decoder



The second component implements a 4-to-16 decoder.



It receives a 4-bit input and generates a 16-bit

output where exactly one bit is set to 1.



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



The decoder operation is reversible because

the position of the active bit identifies

the original input.



\### 2.3. Main Component



The main component connects the two decoders

to two XOR components.



```vhdl

L0 : decoder\_4x16 port map(input\_1,decoder1);

L1 : decoder\_4x16 port map(input\_2,decoder2);



L2 : xor\_get port map(decoder1,xorKey,output1);

L3 : xor\_get port map(decoder2,xorKey,output2);

```



The design receives two 4-bit inputs and

a 16-bit XOR key.



Each 8-bit ASCII character is divided into

two parts:



\- High nibble: the four most significant bits.

\- Low nibble: the four least significant bits.



Both nibbles pass through their respective

decoders before being XORed with the same key.



The encryption architecture can be represented

as follows:



```text

&#x20;             ASCII Character (8 bits)

&#x20;                       |

&#x20;             +---------+---------+

&#x20;             |                   |

&#x20;        High nibble          Low nibble

&#x20;          (4 bits)            (4 bits)

&#x20;             |                   |

&#x20;       Decoder 4x16        Decoder 4x16

&#x20;             |                   |

&#x20;         XOR Key             XOR Key

&#x20;             |                   |

&#x20;         output1             output2

```



The encryption equations are:



```text

output1 = (1 << high\_nibble) XOR key



output2 = (1 << low\_nibble) XOR key

```



\## 3. Encrypted Output Analysis



The `out.txt` file contains pairs of decimal

values.



The first four lines are:



```text

35 307

17 33

33 53

183 2103

```



Each line represents the two encrypted nibbles

of a single ASCII character.



The challenge description indicates that the

encryption key consists of four bytes.



Instead of performing a brute-force attack

against all possible 32-bit keys, the known

structure of HTB flags can be exploited.



\## 4. Known-Plaintext Attack



Hack The Box flags start with the known prefix:



```text

HTB{

```



Since the first four plaintext characters

are known, their encrypted representations

can be used to recover the four key bytes.



The attack relies on the reversible

property of XOR:



```text

Ciphertext = Decoded\_Value XOR Key



Key = Ciphertext XOR Decoded\_Value

```



\### 4.1. Recovering the First Key Byte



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

&#x20;    = 51

```



The second output confirms the result:



```text

key1 = 307 XOR 256

&#x20;    = 51

```



The decimal value 51 corresponds to:



```text

Hexadecimal: 0x33

ASCII:       3

```



The first byte of the encryption key is `3`.



\### 4.2. Recovering the Complete Key



The same process is applied to the remaining

known characters.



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

```



The key is applied cyclically to the

remaining characters.



\## 5. Decryption Process



Once the complete key is recovered,

the encryption process can be reversed.



The decryption consists of four steps:



1\. Select the corresponding key byte.

2\. Reverse the XOR operation.

3\. Reverse the one-hot encoding.

4\. Reconstruct the original ASCII character.



\### Example



Consider the fifth encrypted pair:



```text

35 563

```



The fifth character uses the first key byte

again because the key repeats every four bytes.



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

high\_nibble = log2(16)  = 4

low\_nibble  = log2(512) = 9

```



Reconstruct the ASCII character:



```text

ASCII = (4 << 4) | 9

&#x20;     = 73

&#x20;     = 'I'

```



The same operation is repeated for every

encrypted pair in the file.



\## 6. Python Automation



A Python script was developed to automate

the key recovery and decryption process.



The script performs the following operations:



\- Reads the encrypted decimal values.

\- Uses the known `HTB{` prefix.

\- Recovers the four-byte key.

\- Verifies the key using both encrypted outputs.

\- Reverses the XOR operation.

\- Recovers the original nibbles.

\- Reconstructs the plaintext.



The complete implementation is available

in \[solve.py](./solve.py).



To execute the script:



```bash

python3 solve.py

```



\## 7. Flag Recovery



After executing the Python script, the

encryption key and the complete flag are

successfully recovered.



!\[Flag Recovery](images/02\_flag.png)



\## 8. Vulnerability Analysis



The encryption implementation contains several

weaknesses:



\### Repeated XOR Key



The four-byte key is reused cyclically

throughout the encrypted message.



\### Reversible XOR Operation



XOR does not provide sufficient security

when used with a short, repeated key.



\### Predictable Plaintext



The known flag prefix makes it possible

to recover the encryption key directly.



\### Reversible One-Hot Encoding



The 4-to-16 decoder does not provide

cryptographic protection, as its output

can easily be reversed.



These weaknesses allow the encrypted message

to be recovered without performing a

brute-force attack.



\## Skills Developed



\- VHDL Reverse Engineering

\- Digital Logic Analysis

\- Combinational Circuits

\- Hardware Security

\- Known-Plaintext Attacks

\- XOR Cryptanalysis

\- One-Hot Encoding

\- ASCII and Binary Manipulation

\- Python Automation



\## Conclusion



This challenge demonstrates how hardware

implementations can contain cryptographic

weaknesses.



By analyzing the VHDL architecture and

exploiting the properties of XOR and

one-hot encoding, the encryption key and

the original password were successfully

recovered without brute force.



