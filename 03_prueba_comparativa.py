import os
import time
import cryptography
from cryptography.hazmat.backends.openssl import backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519, ed25519, mlkem, mldsa, padding

REPETICIONES = 300
REPETICIONES_RSA = 10
MENSAJE = "Contrato de servicios, cláusula de confidencialidad".encode()
CARPETA_RESULTADOS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resultados")


def generar_rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def generar_p256():
    return ec.generate_private_key(ec.SECP256R1())


def generar_hibrido():
    return x25519.X25519PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate()


def microsegundos(inicio):
    return (time.perf_counter() - inicio) * 1000000


def mediana(tiempos):
    ordenados = sorted(tiempos)
    return ordenados[len(ordenados) // 2]


def bytes_publica(privada, tipo):
    if tipo == "RSA":
        return privada.key_size // 8
    elif tipo == "ECDH" or tipo == "ECDSA":
        return len(privada.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    elif tipo == "HIBRIDO":
        clasica, cuantica = privada
        return len(cuantica.public_key().public_bytes_raw()) + len(clasica.public_key().public_bytes_raw())
    else:
        return len(privada.public_key().public_bytes_raw())


def encapsular(privada_receptor, tipo):
    if tipo == "RSA":
        secreto = os.urandom(32)
        oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        enviado = privada_receptor.public_key().encrypt(secreto, oaep)
        return secreto, enviado
    elif tipo == "ECDH":
        efimera = generar_p256()
        secreto = efimera.exchange(ec.ECDH(), privada_receptor.public_key())
        enviado = efimera.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        return secreto, enviado
    elif tipo == "X25519":
        efimera = x25519.X25519PrivateKey.generate()
        secreto = efimera.exchange(privada_receptor.public_key())
        return secreto, efimera.public_key().public_bytes_raw()
    elif tipo == "MLKEM":
        return privada_receptor.public_key().encapsulate()
    else:
        clasica, cuantica = privada_receptor
        efimera = x25519.X25519PrivateKey.generate()
        secreto_clasico = efimera.exchange(clasica.public_key())
        secreto_cuantico, cifrado = cuantica.public_key().encapsulate()
        return secreto_cuantico + secreto_clasico, cifrado + efimera.public_key().public_bytes_raw()


def decapsular(privada, enviado, tipo):
    if tipo == "RSA":
        oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        return privada.decrypt(enviado, oaep)
    elif tipo == "ECDH":
        publica = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), enviado)
        return privada.exchange(ec.ECDH(), publica)
    elif tipo == "X25519":
        return privada.exchange(x25519.X25519PublicKey.from_public_bytes(enviado))
    elif tipo == "MLKEM":
        return privada.decapsulate(enviado)
    else:
        clasica, cuantica = privada
        cifrado = enviado[:-32]
        publica_efimera = x25519.X25519PublicKey.from_public_bytes(enviado[-32:])
        return cuantica.decapsulate(cifrado) + clasica.exchange(publica_efimera)


def firmar(privada, tipo):
    if tipo == "RSA":
        pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)
        return privada.sign(MENSAJE, pss, hashes.SHA256())
    elif tipo == "ECDSA":
        return privada.sign(MENSAJE, ec.ECDSA(hashes.SHA256()))
    else:
        return privada.sign(MENSAJE)


def verificar(publica, firma, tipo):
    try:
        if tipo == "RSA":
            pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)
            publica.verify(firma, MENSAJE, pss, hashes.SHA256())
        elif tipo == "ECDSA":
            publica.verify(firma, MENSAJE, ec.ECDSA(hashes.SHA256()))
        else:
            publica.verify(firma, MENSAJE)
        return True
    except Exception:
        return False


def preparar(algoritmos):
    preparados = []
    for nombre, tipo, generar in algoritmos:
        if tipo == "RSA":
            repeticiones = REPETICIONES_RSA
        else:
            repeticiones = REPETICIONES
        tiempos = []
        for vuelta in range(repeticiones):
            inicio = time.perf_counter()
            privada = generar()
            tiempos.append(microsegundos(inicio))
        preparados.append({"nombre": nombre, "tipo": tipo, "privada": privada, "generar": mediana(tiempos),
                           "operacion_1": [], "operacion_2": [], "tamanos": [], "correctas": 0})
    return preparados


def resumir(preparados):
    filas = []
    for datos in preparados:
        tamano = round(sum(datos["tamanos"]) / len(datos["tamanos"]))
        filas.append((datos["nombre"], bytes_publica(datos["privada"], datos["tipo"]), tamano, datos["generar"],
                      mediana(datos["operacion_1"]), mediana(datos["operacion_2"]), datos["correctas"]))
    return filas


def probar_kems(algoritmos):
    preparados = preparar(algoritmos)
    for vuelta in range(REPETICIONES):
        for datos in preparados:
            inicio = time.perf_counter()
            secreto, enviado = encapsular(datos["privada"], datos["tipo"])
            datos["operacion_1"].append(microsegundos(inicio))
            inicio = time.perf_counter()
            recuperado = decapsular(datos["privada"], enviado, datos["tipo"])
            datos["operacion_2"].append(microsegundos(inicio))
            datos["tamanos"].append(len(enviado))
            if recuperado == secreto:
                datos["correctas"] = datos["correctas"] + 1
    return resumir(preparados)


def probar_firmas(algoritmos):
    preparados = preparar(algoritmos)
    for vuelta in range(REPETICIONES):
        for datos in preparados:
            inicio = time.perf_counter()
            firma = firmar(datos["privada"], datos["tipo"])
            datos["operacion_1"].append(microsegundos(inicio))
            inicio = time.perf_counter()
            valida = verificar(datos["privada"].public_key(), firma, datos["tipo"])
            datos["operacion_2"].append(microsegundos(inicio))
            datos["tamanos"].append(len(firma))
            if valida:
                datos["correctas"] = datos["correctas"] + 1
    return resumir(preparados)


def imprimir_tabla(titulo, columnas, filas):
    print(titulo)
    print(f"{'Algoritmo':<24} {'Pública':>8} {columnas[0]:>8} {'Generar':>9} {columnas[1]:>11} {columnas[2]:>11} {'Correctas':>10}")
    for nombre, publica, enviado, generar, operacion_1, operacion_2, aciertos in filas:
        print(f"{nombre:<24} {publica:>8} {enviado:>8} {generar:>9.1f} {operacion_1:>11.1f} {operacion_2:>11.1f} "
              f"{str(aciertos) + '/' + str(REPETICIONES):>10}")
    print()


def comparar(filas, base, nombres):
    referencia = None
    for fila in filas:
        if fila[0] == base:
            referencia = fila
    for fila in filas:
        if fila[0] in nombres:
            veces_bytes = (fila[1] + fila[2]) / (referencia[1] + referencia[2])
            veces_tiempo = (fila[4] + fila[5]) / (referencia[4] + referencia[5])
            print(f"{fila[0]:<24} frente a {base:<12} bytes x{veces_bytes:.1f}   tiempo x{veces_tiempo:.2f}")


def linea_csv(tipo, fila):
    texto = tipo
    for valor in fila:
        if isinstance(valor, float):
            texto = texto + ";" + format(valor, ".1f")
        else:
            texto = texto + ";" + str(valor)
    return texto + "\n"


def guardar_resultados(kem, firmas):
    os.makedirs(CARPETA_RESULTADOS, exist_ok=True)
    ruta = os.path.join(CARPETA_RESULTADOS, "prueba_comparativa.csv")
    with open(ruta, "w", encoding="utf-8") as archivo:
        archivo.write("tipo;algoritmo;publica;enviado;generar;operacion_1;operacion_2;correctas\n")
        for fila in kem:
            archivo.write(linea_csv("kem", fila))
        for fila in firmas:
            archivo.write(linea_csv("firma", fila))
    return ruta


def main():
    print("Prueba comparativa: criptografía clásica frente a post-cuántica")
    print(f"cryptography {cryptography.__version__} con {backend.openssl_version_text()}")
    print(f"Mediana de {REPETICIONES} vueltas en microsegundos, tamaños en bytes")
    print("En cada vuelta se mide un algoritmo tras otro, para que todos compartan las mismas condiciones")
    print()

    kem = probar_kems((
        ("RSA-2048 (OAEP)", "RSA", generar_rsa),
        ("ECDH P-256", "ECDH", generar_p256),
        ("X25519", "X25519", x25519.X25519PrivateKey.generate),
        ("ML-KEM-768", "MLKEM", mlkem.MLKEM768PrivateKey.generate),
        ("ML-KEM-1024", "MLKEM", mlkem.MLKEM1024PrivateKey.generate),
        ("X25519 + ML-KEM-768", "HIBRIDO", generar_hibrido),
    ))
    imprimir_tabla("=== Establecimiento de claves ===", ("Enviado", "Encapsular", "Decapsular"), kem)

    firmas = probar_firmas((
        ("RSA-2048 (PSS)", "RSA", generar_rsa),
        ("ECDSA P-256", "ECDSA", generar_p256),
        ("Ed25519", "Ed25519", ed25519.Ed25519PrivateKey.generate),
        ("ML-DSA-44", "MLDSA", mldsa.MLDSA44PrivateKey.generate),
        ("ML-DSA-65", "MLDSA", mldsa.MLDSA65PrivateKey.generate),
        ("ML-DSA-87", "MLDSA", mldsa.MLDSA87PrivateKey.generate),
    ))
    imprimir_tabla("=== Firmas digitales ===", ("Firma", "Firmar", "Verificar"), firmas)

    print("=== Costo relativo de migrar ===")
    comparar(kem, "X25519", ("ML-KEM-768", "ML-KEM-1024", "X25519 + ML-KEM-768"))
    comparar(firmas, "ECDSA P-256", ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"))
    print()
    print("Resultados guardados en", guardar_resultados(kem, firmas))


main()
