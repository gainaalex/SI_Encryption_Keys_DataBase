from enum import Enum
#ex1
class Block_size(Enum):
    B512 = 512
    B1024 = 1024

#H_values for sha_1
H_sha1_values={
    0:0x67452301,
    1:0xefcdab89,
    2:0x98badcfe,
    3:0x10325476,
    4:0xc3d2e1f0
}
#Kt vals for sha-1 algo
Kt_sha1=[0x5a827999,0x6ed9eba1,0x8f1bbcdc,0xca62c1d6]

def get_K(t):
    if t<=19:
        return Kt_sha1[0]
    if t<=39:
        return Kt_sha1[1]
    if t<=59:
        return Kt_sha1[2]
    if t<=79:
        return Kt_sha1[3]

def ch_fct(x,y,z):
    return (x&y) ^ (~(x)&z)

def parity_fct(x,y,z):
    return x ^ y ^ z

def maj_fct(x,y,z):
    return (x & y) ^(x & z)^(z & y)

def get_ft(x,y,z,t):
    if t<=19:
        return ch_fct(x,y,z)
    if t<=39:
        return parity_fct(x,y,z)
    if t<=59:
        return maj_fct(x,y,z)
    if t<=79:
        return parity_fct(x,y,z)

def sha_padding(binary_text,block_size=Block_size.B512):
    len_bits = 64 if block_size==Block_size.B512 else 128

    length = len(binary_text)
    binary_length = bin(length)[2:].zfill(len_bits)
    k = (block_size.value - (length + 1 + len_bits) % block_size.value) % block_size.value

    result=binary_text+'1'+"0"*k+binary_length

    return result

def text_to_binary(data_bytes):
    return "".join(f"{ord(c):08b}" for c in data_bytes)

def ROTL(no,n_shifts,dim=32):
    mask = (1 << dim) - 1
    return ((no<<n_shifts) | (no >> (dim-n_shifts))) & mask

def sha_1(binary_data):
    result=""
    full_padded_msg=sha_padding(binary_data)
    Mt=[full_padded_msg[i:i+512] for i in range(0, len(full_padded_msg), 512)]

    H_copy=[H_sha1_values[m] for m in range(5)]

    for m in Mt:
        Wt=[]
        if len(m)!=512:
            raise Exception("ERR la dimensiunea blocului")
        #aici creez Wt cu t apartine [0,15]
        while len(m)>0:
            Wt.append(int(m[:32],2))
            m=m[32:]
        # aici creez Wt cu t apartine [16,79]
        for s in range (16,80):
            rez=ROTL(Wt[s-3]^Wt[s-8]^Wt[s-14]^Wt[s-16],1,32)
            Wt.append(rez)
        a=H_copy[0]
        b=H_copy[1]
        c=H_copy[2]
        d=H_copy[3]
        e=H_copy[4]

        for t in range (80):
            T=(ROTL(a,5,32)+get_ft(b,c,d,t)+e+get_K(t)+Wt[t]) & 0xFFFFFFFF
            e=d
            d=c
            c=ROTL(b,30,32)
            b=a
            a=T

        H_copy[0]=(a+H_copy[0])& 0xFFFFFFFF
        H_copy[1]=(b+H_copy[1])& 0xFFFFFFFF
        H_copy[2]=(c+H_copy[2])& 0xFFFFFFFF
        H_copy[3]=(d+H_copy[3])& 0xFFFFFFFF
        H_copy[4]=(e+H_copy[4])& 0xFFFFFFFF

    result="".join(f"{val:08x}" for val in H_copy)
    return result


def sha_1_over_file(path):
    with open(path,"rb") as f:
        data=f.read()
    binary_data="".join(f"{b:08b}" for b in data)

    return sha_1(binary_data)

#ex 2: HMAC
IPAD=0x36
OPAD=0x5C

def hex_to_binary(hex_string):
    return "".join(format(int(c, 16), '04b') for c in hex_string)

def xor_strings(s1, s2):
    return "".join('1' if s1[i] != s2[i] else '0' for i in range(len(s1)))

def hmac_sha(K_text,message,block_type=Block_size.B512):
    block_size=block_type.value #nr de biti
    K_bin = text_to_binary(K_text)
    if len(K_bin)>block_size:
        K_hex = sha_1(K_bin)
        K_bin = hex_to_binary(K_hex)
    if len(K_bin) < block_size:
        K_bin = K_bin.ljust(block_size, "0")

    #mastile pt xor urile urmatoare
    ipad_bin = format(IPAD, '08b') * 64
    opad_bin = format(OPAD, '08b') * 64

    k_ipad = xor_strings(K_bin, ipad_bin)
    k_opad = xor_strings(K_bin, opad_bin)

    inner_hash = sha_1(k_ipad + text_to_binary(message))
    final_hmac = sha_1(k_opad + hex_to_binary(inner_hash))

    return final_hmac

#ex 3: sha_2
#ch_fct deja implementat
#maj_fct deja implementat

def ROTR(no,n_shifts,dim=32):
    mask = (1 << dim) - 1
    return ((no>>n_shifts) | (no << (dim-n_shifts))) & mask

def SHR(no,n_shifts,dim=32):
    mask = (1 << dim) - 1
    return  (no>>n_shifts) & mask

#functii pentru sha_2 (SHA-224 si SHA-256)
def sigma_Mare_0_256(x):
    return ROTR(x,2,32)^ROTR(x,13,32)^ROTR(x,22,32)

def sigma_Mare_1_256(x):
    return ROTR(x, 6, 32) ^ ROTR(x, 11, 32) ^ ROTR(x, 25, 32)

def sigma_Mic_0_256(x):
    return ROTR(x, 7, 32) ^ ROTR(x, 18, 32) ^ SHR(x, 3, 32)

def sigma_Mic_1_256(x):
    return ROTR(x, 17, 32) ^ ROTR(x, 19, 32) ^ SHR(x, 10, 32)

#functii pentru sha_2 (SHA-224 si SHA-256)
def sigma_Mare_0_512(x):
    return ROTR(x,28,64)^ROTR(x,34,64)^ROTR(x,34,64)

def sigma_Mare_1_512(x):
    return ROTR(x, 14, 64) ^ ROTR(x, 18, 64) ^ ROTR(x, 41, 64)

def sigma_Mic_0_512(x):
    return ROTR(x, 1, 64) ^ ROTR(x, 8, 64) ^ SHR(x, 7, 64)

def sigma_Mic_1_512(x):
    return ROTR(x, 19, 64) ^ ROTR(x, 61, 64) ^ SHR(x, 6, 64)


Kt_sha224_sha_256=[0x428a2f98,0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

Kt_sha384_sha512=[0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817]

H_sha256_values=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]
H_sha512_values=[0x6a09e667f3bcc908,0xbb67ae8584caa73b,0x3c6ef372fe94f82b,0xa54ff53a5f1d36f1,0x510e527fade682d1,0x9b05688c2b3e6c1f,0x1f83d9abfb41bd6b,0x5be0cd19137e2179]
#sha 256
def sha_256(binary_data):
    result = ""
    full_padded_msg = sha_padding(binary_data)
    Mt = [full_padded_msg[i:i + 512] for i in range(0, len(full_padded_msg), 512)]

    H_copy = [H_sha256_values[m] for m in range(8)]

    for m in Mt:
        Wt = []
        if len(m) != 512:
            raise Exception("ERR la dimensiunea blocului")
        # aici creez Wt cu t apartine [0,15]
        while len(m) > 0:
            Wt.append(int(m[:32], 2))
            m = m[32:]
        # aici creez Wt cu t apartine [16,79]
        for s in range(16, 64):
            rez = (sigma_Mic_1_256(Wt[s - 2]) + Wt[s - 7] + sigma_Mic_0_256(Wt[s-15]) + Wt[s - 16]) & 0xFFFFFFFF
            Wt.append(rez)

        a = H_copy[0]
        b = H_copy[1]
        c = H_copy[2]
        d = H_copy[3]
        e = H_copy[4]
        f = H_copy[5]
        g = H_copy[6]
        h = H_copy[7]


        for t in range(64):
            T1 = (h+sigma_Mare_1_256(e)+ch_fct(e,f,g)+Kt_sha224_sha_256[t]+Wt[t]) & 0xFFFFFFFF
            T2 = (sigma_Mare_0_256(a)+maj_fct(a,b,c)) & 0xFFFFFFFF
            h=g
            g=f
            f=e
            e=(d+T1)& 0xFFFFFFFF
            d=c
            c=b
            b=a
            a=(T1+T2) & 0xFFFFFFFF

        H_copy[0] = (a + H_copy[0]) & 0xFFFFFFFF
        H_copy[1] = (b + H_copy[1]) & 0xFFFFFFFF
        H_copy[2] = (c + H_copy[2]) & 0xFFFFFFFF
        H_copy[3] = (d + H_copy[3]) & 0xFFFFFFFF
        H_copy[4] = (e + H_copy[4]) & 0xFFFFFFFF
        H_copy[5] = (f + H_copy[5]) & 0xFFFFFFFF
        H_copy[6] = (g + H_copy[6]) & 0xFFFFFFFF
        H_copy[7] = (h + H_copy[7]) & 0xFFFFFFFF

    result = "".join(f"{val:08x}" for val in H_copy)
    return result

#sha 512
def sha_512(binary_data):
    result = ""
    full_padded_msg = sha_padding(binary_data,Block_size.B1024)
    Mt = [full_padded_msg[i:i + 1024] for i in range(0, len(full_padded_msg), 1024)]

    H_copy = [H_sha512_values[m] for m in range(8)]

    for m in Mt:
        Wt = []
        if len(m) != 1024:
            raise Exception("ERR la dimensiunea blocului")
        # aici creez Wt cu t apartine [0,15]
        while len(m) > 0:
            Wt.append(int(m[:64], 2))
            m = m[64:]
        # aici creez Wt cu t apartine [16,79]
        for s in range(16, 80):
            rez = (sigma_Mic_1_512(Wt[s - 2]) + Wt[s - 7] + sigma_Mic_0_512(Wt[s-15]) + Wt[s - 16]) & 0xFFFFFFFFFFFFFFFF
            Wt.append(rez)

        a = H_copy[0]
        b = H_copy[1]
        c = H_copy[2]
        d = H_copy[3]
        e = H_copy[4]
        f = H_copy[5]
        g = H_copy[6]
        h = H_copy[7]


        for t in range(80):
            T1 = (h+sigma_Mare_1_512(e)+ch_fct(e,f,g)+Kt_sha384_sha512[t]+Wt[t]) & 0xFFFFFFFFFFFFFFFF
            T2 = (sigma_Mare_0_512(a)+maj_fct(a,b,c)) & 0xFFFFFFFFFFFFFFFF
            h=g
            g=f
            f=e
            e=(d+T1)& 0xFFFFFFFFFFFFFFFF
            d=c
            c=b
            b=a
            a=(T1+T2) & 0xFFFFFFFFFFFFFFFF

        H_copy[0] = (a + H_copy[0]) & 0xFFFFFFFFFFFFFFFF
        H_copy[1] = (b + H_copy[1]) & 0xFFFFFFFFFFFFFFFF
        H_copy[2] = (c + H_copy[2]) & 0xFFFFFFFFFFFFFFFF
        H_copy[3] = (d + H_copy[3]) & 0xFFFFFFFFFFFFFFFF
        H_copy[4] = (e + H_copy[4]) & 0xFFFFFFFFFFFFFFFF
        H_copy[5] = (f + H_copy[5]) & 0xFFFFFFFFFFFFFFFF
        H_copy[6] = (g + H_copy[6]) & 0xFFFFFFFFFFFFFFFF
        H_copy[7] = (h + H_copy[7]) & 0xFFFFFFFFFFFFFFFF

    result = "".join(f"{val:016x}" for val in H_copy)
    return result





if __name__ == '__main__':
    data="am mers la magazin acum 2 luni de zile si nu am gasit ce cautam . aia e, acum ma voi intoarce acasa cu mana goala si cu sperante de viitor"
    file_path="test.txt"
    binary_data=text_to_binary(data)
    hashed_data=sha_1(binary_data)
    print(f"data:{data}\nhashed_data(sha_1): {hashed_data}\n")
    hashed_data = sha_1_over_file(file_path)
    print(f"file_path:/{file_path}\nhashed_data: {hashed_data}\n")

    #ex 2
    key = "cheie_privata"
    msg = "abcd"
    print(f"HMAC: {hmac_sha(key, msg)}")

    #ex3
    hashed_data = sha_256(binary_data)
    print(f"data:{data}\nhashed_data(sha-256): {hashed_data}\n")

    hashed_data = sha_512(binary_data)
    print(f"data:{data}\nhashed_data(sha-512): {hashed_data}\n")





