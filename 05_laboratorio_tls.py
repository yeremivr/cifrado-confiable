import os
import shutil
import subprocess
import time

OPENSSL = os.environ.get("OPENSSL") or shutil.which("openssl") or "openssl"
CARPETA = os.path.dirname(os.path.abspath(__file__))
CARPETA_CERTIFICADOS = os.path.join(CARPETA, "laboratorio_tls")
CARPETA_RESULTADOS = os.path.join(CARPETA, "resultados")
DIRECCION = "127.0.0.1"
PUERTO = 44330

CONFIGURACIONES = (
    ("Clásica", "X25519", "ECDSA P-256"),
    ("Híbrida", "X25519MLKEM768", "ECDSA P-256"),
    ("Híbrida + ML-DSA", "X25519MLKEM768", "ML-DSA-65"),
    ("Solo PQC", "MLKEM1024", "ML-DSA-87"),
)


def ejecutar(comando, entrada=None):
    resultado = subprocess.run(comando, input=entrada, capture_output=True, timeout=30)
    return resultado.stdout


def version_openssl():
    return ejecutar([OPENSSL, "version"]).decode().strip()


def crear_certificado(algoritmo):
    nombre = algoritmo.replace(" ", "_")
    llave = os.path.join(CARPETA_CERTIFICADOS, nombre + ".key")
    certificado = os.path.join(CARPETA_CERTIFICADOS, nombre + ".crt")
    if algoritmo == "ECDSA P-256":
        tipo = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
    else:
        tipo = ["-newkey", algoritmo]
    comando = [OPENSSL, "req", "-x509"] + tipo + ["-keyout", llave, "-out", certificado, "-nodes",
                                                   "-subj", "/CN=localhost", "-days", "30"]
    ejecutar(comando)
    der = ejecutar([OPENSSL, "x509", "-in", certificado, "-outform", "DER"])
    return llave, certificado, len(der)


def leer_valor(salida, inicio):
    for linea in salida.splitlines():
        if linea.startswith(inicio):
            return linea[len(inicio):].strip()
    return "?"


def handshake(grupo, llave, certificado):
    servidor = subprocess.Popen([OPENSSL, "s_server", "-accept", DIRECCION + ":" + str(PUERTO),
                                 "-cert", certificado, "-key", llave, "-tls1_3", "-groups", grupo,
                                 "-naccept", "1", "-quiet"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    salida = ejecutar([OPENSSL, "s_client", "-connect", DIRECCION + ":" + str(PUERTO),
                       "-groups", grupo, "-tls1_3"], b"").decode(errors="replace")
    try:
        servidor.wait(timeout=5)
    except subprocess.TimeoutExpired:
        servidor.terminate()
    grupo_negociado = leer_valor(salida, "Negotiated TLS1.3 group:")
    if grupo_negociado == "?":
        grupo_negociado = leer_valor(salida, "Peer Temp Key:").split(",")[0]
    firma = leer_valor(salida, "Peer signature type:")
    suite = leer_valor(salida, "New, TLSv1.3, Cipher is")
    trafico = leer_valor(salida, "SSL handshake has read")
    partes = trafico.split()
    if len(partes) >= 5:
        recibidos = int(partes[0])
        enviados = int(partes[4])
    else:
        recibidos = 0
        enviados = 0
    return grupo_negociado, firma, suite, recibidos, enviados


def guardar_resultados(filas):
    os.makedirs(CARPETA_RESULTADOS, exist_ok=True)
    ruta = os.path.join(CARPETA_RESULTADOS, "laboratorio_tls.csv")
    with open(ruta, "w", encoding="utf-8") as archivo:
        archivo.write("configuracion;grupo;firma;suite;certificado;recibidos;enviados\n")
        for fila in filas:
            texto = ""
            for valor in fila:
                texto = texto + str(valor) + ";"
            archivo.write(texto[:-1] + "\n")
    return ruta


def main():
    os.makedirs(CARPETA_CERTIFICADOS, exist_ok=True)
    print(f"=== Laboratorio TLS 1.3 local con {version_openssl()} ===")
    print(f"Servidor y cliente en {DIRECCION}:{PUERTO}, sin salida a internet")
    print()
    print(f"{'Configuración':<17} {'Grupo negociado':<16} {'Firma del servidor':<23} {'Cert.':>6} "
          f"{'Recibidos':>10} {'Enviados':>9} {'Total':>7}")
    filas = []
    for nombre, grupo, algoritmo in CONFIGURACIONES:
        llave, certificado, tamano_certificado = crear_certificado(algoritmo)
        grupo_negociado, firma, suite, recibidos, enviados = handshake(grupo, llave, certificado)
        total = recibidos + enviados
        print(f"{nombre:<17} {grupo_negociado:<16} {firma:<23} {tamano_certificado:>6} "
              f"{recibidos:>10} {enviados:>9} {total:>7}")
        filas.append((nombre, grupo_negociado, firma, suite, tamano_certificado, recibidos, enviados))
    print()
    base = filas[0][5] + filas[0][6]
    for fila in filas[1:]:
        extra = fila[5] + fila[6] - base
        print(f"{fila[0]:<17} agrega {extra:>6} bytes al handshake clásico (x{(base + extra) / base:.1f})")
    print()
    print("Suite simétrica negociada en todos los casos:", filas[0][3])
    print("Resultados guardados en", guardar_resultados(filas))


main()
