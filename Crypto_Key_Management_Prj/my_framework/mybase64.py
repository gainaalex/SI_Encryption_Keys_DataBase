from enum import Enum


class CipherType(Enum):
    ENCRYPT = 0
    DECRYPT = 1

base64_map="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/ "

def codif_in_base_2(input: str):
    result=""
    for ch in input:
        ch_base_10=ord(ch)
        ch_base_2=f"{ch_base_10:08b}"
        result+=ch_base_2
    return result


def codif_base64(input: str):
    result=""
    base_2_codif=codif_in_base_2(input)
    if len(base_2_codif)%6!=0:
        offset=6-(len(base_2_codif)%6)
        base_2_codif=base_2_codif+('0'* offset)

    len_of_bits=len(base_2_codif)
    #print(len_of_bits)

    while len(base_2_codif)>0:
        bivalue=base_2_codif[:6]
        base_2_codif = base_2_codif[6:]
        decimal_value=int(bivalue,2)
        #print(f"b{bivalue}=d{decimal_value}")
        result+=base64_map[decimal_value]

    no_of_pad_to_add=0
    if len_of_bits%24!=0:
        no_of_pad_to_add= int((24-(len_of_bits%24))/6)
    result+=('=' * no_of_pad_to_add)

    return result

def decodif_base64(input: str):
    result=""
    base_2_codif=""
    for ch in input:
        if ch=='=':
            continue
        poz=base64_map.find(ch)
        base_2_codif+=f"{poz:06b}"

    while len(base_2_codif) >= 8:
        letter = base_2_codif[:8]
        base_2_codif = base_2_codif[8:]

        letter_base_10_codif=int(letter,2)

        result+=chr(letter_base_10_codif)


    return result

def apply_base64_cipher(text,mode=CipherType.ENCRYPT):
    if mode==CipherType.ENCRYPT:
        return codif_base64(text)
    elif mode==CipherType.DECRYPT:
        return decodif_base64(text)
    else:
        raise Exception("Invalid mode")


if __name__=='__main__':

    result=codif_base64("ORACLE")
    print(f"ORACLE->{result}")

    result=codif_base64("MENON")
    print(f"MENON->{result}")

    result=codif_base64("ana")
    print(f"ana->{result}")


    result=decodif_base64("T1JBQ0xF")
    print(f"\nT1JBQ0xF->{result}")


    result=decodif_base64("TUVOT04=")
    print(f"TUVOT04=->{result}")


    result=decodif_base64("YW5h")
    print(f"YW5h=->{result}")

