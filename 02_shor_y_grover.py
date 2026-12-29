import math
import time

EXPONENTE = 17
MENSAJE = 2026
CASOS = ((61, 53), (1009, 1013), (4093, 4099))
BASES = (2, 3, 5, 7, 11, 13)
LLAVES_AES = (128, 192, 256)


def crear_rsa(p, q):
    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(EXPONENTE, -1, phi)
    return n, d


def hallar_periodo(a, n):
    valor = a % n
    pasos = 1
    while valor != 1:
        valor = (valor * a) % n
        pasos = pasos + 1
    return pasos


def factorizar_con_periodo(a, r, n):
    if r % 2 != 0:
        return None
    mitad = pow(a, r // 2, n)
    if mitad == n - 1:
        return None
    p = math.gcd(mitad - 1, n)
    q = math.gcd(mitad + 1, n)
    if p == 1 or q == 1:
        return None
    return p, q


def atacar(n, cifrado):
    total_pasos = 0
    for a in BASES:
        if math.gcd(a, n) != 1:
            continue
        r = hallar_periodo(a, n)
        total_pasos = total_pasos + r
        factores = factorizar_con_periodo(a, r, n)
        if factores is not None:
            p, q = factores
            phi = (p - 1) * (q - 1)
            d = pow(EXPONENTE, -1, phi)
            recuperado = pow(cifrado, d, n)
            return a, r, p, q, d, recuperado, total_pasos
    return None


def parte_shor():
    print("=== Parte 1: Shor a escala, romper RSA hallando un período ===")
    print(f"Mensaje original = {MENSAJE}   exponente público e = {EXPONENTE}")
    print()
    print(f"{'N':>9} {'Bits':>5} {'Base a':>7} {'Período r':>10} {'Factores':>13} {'d hallado':>10} "
          f"{'Mensaje':>8} {'Pasos':>9} {'Tiempo (s)':>11}")
    for p, q in CASOS:
        n, d_real = crear_rsa(p, q)
        cifrado = pow(MENSAJE, EXPONENTE, n)
        inicio = time.perf_counter()
        resultado = atacar(n, cifrado)
        segundos = time.perf_counter() - inicio
        if resultado is None:
            print(f"{n:>9} sin factorizar con las bases probadas")
        else:
            a, r, p_hallado, q_hallado, d, recuperado, pasos = resultado
            factores = f"{p_hallado} x {q_hallado}"
            print(f"{n:>9} {n.bit_length():>5} {a:>7} {r:>10} {factores:>13} {d:>10} "
                  f"{recuperado:>8} {pasos:>9} {segundos:>11.4f}")
            if d != d_real:
                print("   Aviso: la clave privada hallada no coincide con la real")
    print()
    cifras = len(str(2 ** 2048))
    print("En el peor caso r se acerca a N, y N se duplica con cada bit que se le agrega.")
    print(f"Para RSA-2048 serían del orden de 2^2048, un número de {cifras} cifras.")
    print("Un computador cuántico obtiene r con la transformada cuántica de Fourier en tiempo polinómico.")
    print()


def parte_grover():
    print("=== Parte 2: Grover, búsqueda de claves simétricas ===")
    print(f"{'Algoritmo':<10} {'Intentos clásicos (promedio)':>29} {'Iteraciones de Grover':>23}")
    for bits in LLAVES_AES:
        clasico = bits - 1
        grover = bits / 2 + math.log2(math.pi / 4)
        print(f"{'AES-' + str(bits):<10} {'2^' + str(clasico):>29} {'2^' + format(grover, '.1f'):>23}")
    print()
    print("Grover reduce a la mitad el exponente, pero sus iteraciones son secuenciales.")
    print("AES-256 conserva 2^127.7 iteraciones, fuera del alcance de cualquier escenario previsto.")


def main():
    parte_shor()
    parte_grover()


main()
