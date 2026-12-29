import os
import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric import ec, x25519, mlkem, mldsa

MENSAJE = "Contrato 2026-0457, tarifa preferencial por 20 años, cláusulas reservadas".encode()
MENSAJE_FALSO = "Contrato 2026-0457, se anula la tarifa y se transfiere el saldo a otra cuenta".encode()
REPETICIONES = 50

POLITICAS = (
    ("P0 Actual", {"kem": "ECDH P-256", "firma": "ECDSA P-256", "cifrado": "AES-128-GCM"}),
    ("P1 Transición", {"kem": "X25519 + ML-KEM-768", "firma": "ECDSA P-256", "cifrado": "AES-256-GCM"}),
    ("P2 Objetivo", {"kem": "X25519 + ML-KEM-768", "firma": "ML-DSA-65", "cifrado": "AES-256-GCM"}),
    ("P3 Solo PQC", {"kem": "ML-KEM-1024", "firma": "ML-DSA-87", "cifrado": "AES-256-GCM"}),
)

CLAVES_QUE_SHOR_CALCULA = {}
CLAVES_SI_ML_KEM_FALLARA = {}


def bytes_ec(publica):
    return publica.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def generar_receptor(kem):
    if kem == "ECDH P-256":
        privada = ec.generate_private_key(ec.SECP256R1())
        publica = bytes_ec(privada.public_key())
        CLAVES_QUE_SHOR_CALCULA[publica] = privada
        return privada, publica
    elif kem == "X25519 + ML-KEM-768":
        clasica = x25519.X25519PrivateKey.generate()
        cuantica = mlkem.MLKEM768PrivateKey.generate()
        publica_clasica = clasica.public_key().public_bytes_raw()
        publica_cuantica = cuantica.public_key().public_bytes_raw()
        CLAVES_QUE_SHOR_CALCULA[publica_clasica] = clasica
        CLAVES_SI_ML_KEM_FALLARA[publica_cuantica] = cuantica
        return (clasica, cuantica), publica_cuantica + publica_clasica
    else:
        privada = mlkem.MLKEM1024PrivateKey.generate()
        publica = privada.public_key().public_bytes_raw()
        CLAVES_SI_ML_KEM_FALLARA[publica] = privada
        return privada, publica


def generar_firmante(firma):
    if firma == "ECDSA P-256":
        privada = ec.generate_private_key(ec.SECP256R1())
        publica = bytes_ec(privada.public_key())
        CLAVES_QUE_SHOR_CALCULA[publica] = privada
    elif firma == "ML-DSA-65":
        privada = mldsa.MLDSA65PrivateKey.generate()
        publica = privada.public_key().public_bytes_raw()
    else:
        privada = mldsa.MLDSA87PrivateKey.generate()
        publica = privada.public_key().public_bytes_raw()
    return privada, publica


def encapsular(kem, publica):
    if kem == "ECDH P-256":
        receptor = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), publica)
        efimera = ec.generate_private_key(ec.SECP256R1())
        secreto = efimera.exchange(ec.ECDH(), receptor)
        return secreto, bytes_ec(efimera.public_key())
    elif kem == "X25519 + ML-KEM-768":
        publica_cuantica = mlkem.MLKEM768PublicKey.from_public_bytes(publica[:-32])
        publica_clasica = x25519.X25519PublicKey.from_public_bytes(publica[-32:])
        efimera = x25519.X25519PrivateKey.generate()
        secreto_cuantico, cifrado = publica_cuantica.encapsulate()
        secreto_clasico = efimera.exchange(publica_clasica)
        return secreto_cuantico + secreto_clasico, cifrado + efimera.public_key().public_bytes_raw()
    else:
        return mlkem.MLKEM1024PublicKey.from_public_bytes(publica).encapsulate()


def decapsular(kem, privada, enviado):
    if kem == "ECDH P-256":
        efimera = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), enviado)
        return privada.exchange(ec.ECDH(), efimera)
    elif kem == "X25519 + ML-KEM-768":
        clasica, cuantica = privada
        efimera = x25519.X25519PublicKey.from_public_bytes(enviado[-32:])
        return cuantica.decapsulate(enviado[:-32]) + clasica.exchange(efimera)
    else:
        return privada.decapsulate(enviado)


def derivar_llave(secreto, cifrado):
    if cifrado == "AES-128-GCM":
        largo = 16
    else:
        largo = 32
    hkdf = HKDF(algorithm=hashes.SHA256(), length=largo, salt=None, info="TB2 preparación post-cuántica".encode())
    return hkdf.derive(secreto)


def firmar(firma, privada, datos):
    if firma == "ECDSA P-256":
        return privada.sign(datos, ec.ECDSA(hashes.SHA256()))
    else:
        return privada.sign(datos)


def verificar(firma, publica, valor_firma, datos):
    try:
        if firma == "ECDSA P-256":
            receptor = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), publica)
            receptor.verify(valor_firma, datos, ec.ECDSA(hashes.SHA256()))
        elif firma == "ML-DSA-65":
            mldsa.MLDSA65PublicKey.from_public_bytes(publica).verify(valor_firma, datos)
        else:
            mldsa.MLDSA87PublicKey.from_public_bytes(publica).verify(valor_firma, datos)
        return True
    except Exception:
        return False


def enviar(politica, publica_receptor, privada_firmante, texto):
    secreto, enviado = encapsular(politica["kem"], publica_receptor)
    llave = derivar_llave(secreto, politica["cifrado"])
    nonce = os.urandom(12)
    cifrado = AESGCM(llave).encrypt(nonce, texto, None)
    firma = firmar(politica["firma"], privada_firmante, enviado + nonce + cifrado)
    return {"enviado": enviado, "nonce": nonce, "cifrado": cifrado, "firma": firma}


def recibir(politica, privada_receptor, publica_firmante, paquete):
    datos = paquete["enviado"] + paquete["nonce"] + paquete["cifrado"]
    if not verificar(politica["firma"], publica_firmante, paquete["firma"], datos):
        return None
    secreto = decapsular(politica["kem"], privada_receptor, paquete["enviado"])
    llave = derivar_llave(secreto, politica["cifrado"])
    return AESGCM(llave).decrypt(paquete["nonce"], paquete["cifrado"], None)


def obtener_privada(publica, capacidad):
    if capacidad == "Shor" and publica in CLAVES_QUE_SHOR_CALCULA:
        return CLAVES_QUE_SHOR_CALCULA[publica]
    elif capacidad == "Falla en ML-KEM" and publica in CLAVES_SI_ML_KEM_FALLARA:
        return CLAVES_SI_ML_KEM_FALLARA[publica]
    else:
        return None


def descifrar_capturado(politica, publica_receptor, paquete, capacidad):
    kem = politica["kem"]
    if kem == "X25519 + ML-KEM-768":
        privada_clasica = obtener_privada(publica_receptor[-32:], capacidad)
        privada_cuantica = obtener_privada(publica_receptor[:-32], capacidad)
        if privada_clasica is None or privada_cuantica is None:
            return None
        privada = (privada_clasica, privada_cuantica)
    else:
        privada = obtener_privada(publica_receptor, capacidad)
        if privada is None:
            return None
    secreto = decapsular(kem, privada, paquete["enviado"])
    llave = derivar_llave(secreto, politica["cifrado"])
    return AESGCM(llave).decrypt(paquete["nonce"], paquete["cifrado"], None)


def suplantar(politica, publica_receptor, publica_firmante, texto_falso):
    privada_robada = obtener_privada(publica_firmante, "Shor")
    if privada_robada is None:
        return None
    return enviar(politica, publica_receptor, privada_robada, texto_falso)


def cambios_de_politica(anterior, nueva):
    cambios = []
    for clave in nueva:
        if anterior[clave] != nueva[clave]:
            cambios.append(clave)
    return cambios


def estado(resultado):
    if resultado is None:
        return "PROTEGIDO"
    else:
        return "DESCIFRADO"


def main():
    print("=== Simulación de migración con crypto-agility ===")
    print(f"Mensaje de prueba de {len(MENSAJE)} bytes. Las funciones enviar() y recibir() son las mismas en todas las fases.")
    print()
    print(f"{'Política':<14} {'KEM':<20} {'Firma':<12} {'Cifrado':<12} {'Pública':>7} {'Enviado':>8} "
          f"{'Firma':>6} {'Total':>6} {'ms':>6}  Recepción")
    capturas = []
    anterior = None
    cambios_totales = []
    for nombre, politica in POLITICAS:
        privada_receptor, publica_receptor = generar_receptor(politica["kem"])
        privada_firmante, publica_firmante = generar_firmante(politica["firma"])
        tiempos = []
        for vuelta in range(REPETICIONES):
            inicio = time.perf_counter()
            paquete = enviar(politica, publica_receptor, privada_firmante, MENSAJE)
            recibido = recibir(politica, privada_receptor, publica_firmante, paquete)
            tiempos.append((time.perf_counter() - inicio) * 1000)
        tiempos.sort()
        if recibido == MENSAJE:
            recepcion = "Íntegra"
        else:
            recepcion = "Error"
        total = len(paquete["enviado"]) + len(paquete["nonce"]) + len(paquete["cifrado"]) + len(paquete["firma"])
        print(f"{nombre:<14} {politica['kem']:<20} {politica['firma']:<12} {politica['cifrado']:<12} "
              f"{len(publica_receptor):>7} {len(paquete['enviado']):>8} {len(paquete['firma']):>6} {total:>6} "
              f"{tiempos[len(tiempos) // 2]:>6.2f}  {recepcion}")
        capturas.append((nombre, politica, publica_receptor, publica_firmante, privada_receptor, paquete))
        if anterior is not None:
            cambios_totales.append((anterior[0], nombre, cambios_de_politica(anterior[1], politica)))
        anterior = (nombre, politica)
    print()
    print("Cambios necesarios para migrar (solo en la política, sin tocar el código de la aplicación)")
    for origen, destino, cambios in cambios_totales:
        print(f"   {origen} -> {destino}: {', '.join(cambios)} ({len(cambios)} de 3 entradas)")
    print()

    print("=== Ataque HNDL simulado: se captura en 2026 y se intenta descifrar después ===")
    print(f"{'Política':<14} {'Con un CRQC (Shor)':<22} {'Si ML-KEM tuviera una falla':<29} Firma falsificable con Shor")
    for nombre, politica, publica_receptor, publica_firmante, privada_receptor, paquete in capturas:
        con_shor = descifrar_capturado(politica, publica_receptor, paquete, "Shor")
        con_falla = descifrar_capturado(politica, publica_receptor, paquete, "Falla en ML-KEM")
        paquete_falso = suplantar(politica, publica_receptor, publica_firmante, MENSAJE_FALSO)
        if paquete_falso is None:
            falsificable = "No"
        elif recibir(politica, privada_receptor, publica_firmante, paquete_falso) == MENSAJE_FALSO:
            falsificable = "Sí, el receptor acepta el mensaje falso"
        else:
            falsificable = "No"
        print(f"{nombre:<14} {estado(con_shor):<22} {estado(con_falla):<29} {falsificable}")
        if con_shor is not None:
            print(f"   Texto recuperado: {con_shor.decode()}")
    print()
    print("El oráculo modela a Shor: entrega la clave privada de ECDH, X25519 y ECDSA, nunca la de ML-KEM ni ML-DSA.")
    print("La columna de falla en ML-KEM es hipotética y solo sirve para medir la protección del esquema híbrido.")


main()
