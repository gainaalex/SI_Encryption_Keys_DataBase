import random

from my_framework.mybase64 import *
import os

def modulo_n_calculator(no,pow,n):
    result=1
    while pow:
        if pow%2:
            result=(result*no)%n

        no=(no**2)%n
        pow=pow//2

    return result%n

def is_prime_miller_rabin(n,k=40):
    if n<=1: return False
    if n<=3: return True
    if n%2==0: return False

    #aflam 2^r cu r maxim pt care 2^r<n
    r,d=0,n-1
    while d%2==0:
        r+=1
        d//=2

    for _ in range(k):
        a = random.randint(2,n-2)
        x =modulo_n_calculator(a,d,n)
        if x==1 or x==n-1:
            continue
        for _ in range(r-1): #executam x^(2*r) (mod n) secvential
            x=modulo_n_calculator(x,2,n) #facem x= x^2 (mod n)
            if x==n-1:
                break
        else:
            return False
    return True

def generate_prime_number(nbits):
    while True:
        p=random.getrandbits(nbits)
        p|= (1<<(nbits-1)) | 1
        if is_prime_miller_rabin(p):
            return p

#folosind ciurul lui eratostene
def get_vec_of_prime_no(length):
    primes=[]
    init_primes=[True]*(length+1)
    init_primes[0]=False
    init_primes[1]=False
    for i in range(2,int(length**0.5)+1):
        if init_primes[i]:
            for j in range(i*i,length+1,i):
                init_primes[j] = False

    for i in range(2,length+1):
        if init_primes[i]:
            primes.append(i)

    return primes

def cmmdc(a,b):
    while b!=0:
        a,b=b,a%b
    return a



def euclid_extins(e, fi):
    b,a=e,fi
    x0,x1=0,1
    while b!=0:
        q=a//b
        a,b=b,a%b
        x0,x1=x1,x0-q*x1
    if x0<0:
        x0+=fi
    return x0



def get_rsa_params(n_bits=3072): #e 3072
    # 1)cautam 2 numere prime diferite
    #vector=get_vec_of_prime_no(range)
    #p=random.choice(vector)
    #q=random.choice(vector)
    #while p==q:
    #    p=random.choice(vector)
    p=generate_prime_number(n_bits//2)
    q=generate_prime_number(n_bits//2)
    while p==q:
        q = generate_prime_number(n_bits)

    #print (f"p={p} | q={q}")
    n=p*q
    fi=(p-1)*(q-1)
    #print(f"n={n} | fi={fi}")
    # 2)alegem cheia e (public key)
    e=0
    ok=True
    while ok:
        e=random.randint(2,fi-1)
        div=cmmdc(e,fi)
        if div==1:
            ok=False
    #print(f"e={e}")

    d=euclid_extins(e,fi)


    return n,e,d #n,public_key,private_key

def serializare_date(cypher_list,n_bits):
    #teoretic n_bits e multiplu de 8 dar daca nu:
    block_size=(n_bits+7)//8
    result=b""
    for num in cypher_list:
        result+=num.to_bytes(block_size,byteorder='big')
    return result

def deserializare_date(binary_data,n_bits):
    block_size = (n_bits + 7) // 8
    cypher_list=[]
    for i in range (0,len(binary_data),block_size):
        block=binary_data[i:i+block_size]
        cypher_list.append(int.from_bytes(block,byteorder='big'))
    return cypher_list



def criptare_rsa(plainText,n,e,n_bits):
    cypherData=[]
    for i in range(len(plainText)):
        caracter=ord(plainText[i])
        cyphercaracter=modulo_n_calculator(caracter,e,n)
        cypherData.append(cyphercaracter)

    serialised_data=serializare_date(cypherData,n_bits)
    string_data=serialised_data.decode('latin-1')
    # in bytes 12 e codificat "\x01\x02" deci cand fac str voi avea si \ si x, latin rezolva asta
    return codif_base64(string_data)

def decriptare_rsa(cypherTextBase64,n,d,n_bits):
    stringLatin1=decodif_base64(cypherTextBase64)
    binaryData=stringLatin1.encode('latin-1')

    cypherList=deserializare_date(binaryData,n_bits)
    plainText=""
    for num in cypherList:
        plainCaracter=modulo_n_calculator(num,d,n)
        plainText+=chr(plainCaracter)

    return plainText


def decriptare_brute_force(n, cypherText, original_plainText):
    print(f"\nIncepem brute-force pentru n={n}")
    list_of_all_private_keys=[]

    primul_c_criptat = cypherText[0]
    primul_char_original = ord(original_plainText[0])

    for d_test in range(1, n):
        decripted_val = modulo_n_calculator(primul_c_criptat, d_test, n)

        if decripted_val==primul_char_original:
            is_correct=True
            for i in range(len(cypherText)):
                if modulo_n_calculator(cypherText[i], d_test, n) != ord(original_plainText[i]):
                    is_correct=False
                    break

            if is_correct:
                list_of_all_private_keys.append(d_test)

    return list_of_all_private_keys
#pana aicea


def read_rsa_params(encrypt_fileKeyPath,decrypt_fileKeyPath,bits_n=3072):
    if os.path.exists(encrypt_fileKeyPath) and os.path.exists(decrypt_fileKeyPath):
        with open(encrypt_fileKeyPath,'r') as encrypt_file, open(decrypt_fileKeyPath,'r') as decrypt_file:
            enc_lines=encrypt_file.read().splitlines()
            dec_lines=decrypt_file.read().splitlines()
            if len(enc_lines)==2 and len(dec_lines)==2:
                n,e=enc_lines[0],enc_lines[1]
                n2,d=dec_lines[0],dec_lines[1]
                if n==n2:
                    return int(decodif_base64(n)),int(decodif_base64(e)),int(decodif_base64(d))

    n,e,d=get_rsa_params(bits_n)
    with open(encrypt_fileKeyPath,'w') as encrypt_file, open(decrypt_fileKeyPath,'w') as decrypt_file:
         encrypt_file.write(codif_base64(str(n))+"\n")
         decrypt_file.write(codif_base64(str(n)) + "\n")
         encrypt_file.write(codif_base64(str(e)))
         decrypt_file.write(codif_base64(str(d)))

    return n,e,d #n,public_key,private_key







if __name__ == '__main__':
    #modulo=modulo_n_calculator(289,11,1363)
    #print(modulo)

    plainText="Salut, azi am fost la iarba verde. A fost frumos.\nAm mancat cirese si ne-am jucat septica."
    print(f"plaintext={plainText}")
    n,public_key,private_key=read_rsa_params("public_key.txt","private_key.txt",48)
    print(f"n={n} | public_key={public_key} | private_key={private_key}")

    cypherText=criptare_rsa(plainText,n,public_key,48)
    print(f"cypherText={cypherText}")
    decripted_text=decriptare_rsa(cypherText,n,private_key,48)
    print(f"decripted_text={decripted_text}")

    #brute_force_obtained_d=decriptare_brute_force(n,cypherText,decripted_text)
    #print(f"brute_force_obtained_d's={brute_force_obtained_d}")

    #if private_key in brute_force_obtained_d:
    #    print(f"cheia privata a fost gasita prin brute force, {private_key} in list")
