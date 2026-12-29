ANIO_ACTUAL = 2026
Z_CENTRAL = 10
ESCENARIOS = (("Pesimista", 5), ("Central", 10), ("Optimista", 15))

ALGORITMOS = {
    "RSA-2048": ("Factorización de enteros", "Shor", "Rota"),
    "RSA-3072": ("Factorización de enteros", "Shor", "Rota"),
    "ECDH P-256": ("Logaritmo discreto en curva elíptica", "Shor", "Rota"),
    "ECDSA P-256": ("Logaritmo discreto en curva elíptica", "Shor", "Rota"),
    "ECC X25519": ("Logaritmo discreto en curva elíptica", "Shor", "Rota"),
    "ECC Ed25519": ("Logaritmo discreto en curva elíptica", "Shor", "Rota"),
    "AES-128": ("Búsqueda de la clave", "Grover", "Debilitada"),
    "AES-256": ("Búsqueda de la clave", "Grover", "Resistente"),
    "SHA-256": ("Preimagen y colisión", "Grover", "Resistente"),
}

SISTEMAS = [
    {"id": "S01", "nombre": "Portal web y API de clientes", "protocolo": "TLS 1.3",
     "algoritmos": [("ECDH P-256", "confidencialidad"), ("RSA-2048", "autenticidad"),
                    ("AES-128", "confidencialidad"), ("SHA-256", "integridad")],
     "dato": "Datos personales y financieros", "x": 10, "y": 2, "capturable": True, "impacto": 4},
    {"id": "S02", "nombre": "VPN sede - centro de datos", "protocolo": "IPsec IKEv2",
     "algoritmos": [("ECDH P-256", "confidencialidad"), ("RSA-2048", "autenticidad"),
                    ("AES-256", "confidencialidad"), ("SHA-256", "integridad")],
     "dato": "Réplicas y documentos internos", "x": 15, "y": 4, "capturable": True, "impacto": 5},
    {"id": "S03", "nombre": "Correo electrónico cifrado", "protocolo": "S/MIME",
     "algoritmos": [("RSA-2048", "confidencialidad"), ("RSA-2048", "autenticidad"),
                    ("AES-128", "confidencialidad"), ("SHA-256", "integridad")],
     "dato": "Contratos y asesoría legal", "x": 20, "y": 5, "capturable": True, "impacto": 4},
    {"id": "S04", "nombre": "Respaldos en la nube", "protocolo": "Cifrado de sobre",
     "algoritmos": [("RSA-2048", "confidencialidad"), ("AES-256", "confidencialidad"),
                    ("SHA-256", "integridad")],
     "dato": "Copias de toda la información", "x": 20, "y": 3, "capturable": True, "impacto": 5},
    {"id": "S05", "nombre": "Base de datos principal", "protocolo": "TDE en reposo",
     "algoritmos": [("AES-256", "confidencialidad"), ("SHA-256", "integridad")],
     "dato": "Registros de clientes", "x": 10, "y": 1, "capturable": False, "impacto": 5},
    {"id": "S06", "nombre": "Firma digital de documentos", "protocolo": "PKI interna",
     "algoritmos": [("RSA-3072", "autenticidad"), ("ECDSA P-256", "autenticidad"),
                    ("SHA-256", "integridad")],
     "dato": "Contratos firmados", "x": 20, "y": 5, "capturable": False, "impacto": 4},
    {"id": "S07", "nombre": "Firma de código", "protocolo": "Actualizaciones",
     "algoritmos": [("ECDSA P-256", "autenticidad"), ("SHA-256", "integridad")],
     "dato": "Software distribuido", "x": 10, "y": 4, "capturable": False, "impacto": 5},
    {"id": "S08", "nombre": "Acceso administrativo", "protocolo": "SSH",
     "algoritmos": [("ECC X25519", "confidencialidad"), ("ECC Ed25519", "autenticidad"),
                    ("AES-256", "confidencialidad"), ("SHA-256", "integridad")],
     "dato": "Credenciales de administración", "x": 5, "y": 1, "capturable": True, "impacto": 3},
    {"id": "S09", "nombre": "Tokens de la app móvil", "protocolo": "JWT ES256",
     "algoritmos": [("ECDSA P-256", "autenticidad"), ("SHA-256", "integridad")],
     "dato": "Sesiones de clientes", "x": 1, "y": 2, "capturable": False, "impacto": 3},
    {"id": "S10", "nombre": "Integridad de registros", "protocolo": "Cadena de hashes",
     "algoritmos": [("SHA-256", "integridad")],
     "dato": "Evidencia de auditoría", "x": 10, "y": 1, "capturable": False, "impacto": 4},
]


def nombres_algoritmos(sistema):
    nombres = []
    for nombre, uso in sistema["algoritmos"]:
        if nombre not in nombres:
            nombres.append(nombre)
    return nombres


def algoritmos_con_shor(sistema, rol):
    encontrados = []
    for nombre, uso in sistema["algoritmos"]:
        ataque = ALGORITMOS[nombre][1]
        if ataque == "Shor" and uso == rol:
            if nombre not in encontrados:
                encontrados.append(nombre)
    return encontrados


def tiene_shor(sistema):
    if len(algoritmos_con_shor(sistema, "confidencialidad")) > 0:
        return True
    elif len(algoritmos_con_shor(sistema, "autenticidad")) > 0:
        return True
    else:
        return False


def expuesto_hndl(sistema):
    if sistema["capturable"] and len(algoritmos_con_shor(sistema, "confidencialidad")) > 0:
        return True
    else:
        return False


def margen_mosca(sistema, z):
    return sistema["x"] + sistema["y"] - z


def probabilidad(sistema):
    if not tiene_shor(sistema):
        return 1
    margen = margen_mosca(sistema, Z_CENTRAL)
    if margen > 10:
        return 5
    elif margen > 5:
        return 4
    elif margen > 0:
        return 3
    elif margen > -5:
        return 2
    else:
        return 1


def nivel_riesgo(valor):
    if valor >= 20:
        return "Crítico"
    elif valor >= 12:
        return "Alto"
    elif valor >= 6:
        return "Medio"
    else:
        return "Bajo"


def ola_migracion(sistema, nivel):
    if not tiene_shor(sistema):
        return "Mantener"
    elif expuesto_hndl(sistema) and (nivel == "Crítico" or nivel == "Alto" or sistema["y"] <= 2):
        return "Ola 1"
    elif nivel == "Crítico" or nivel == "Alto":
        return "Ola 2"
    else:
        return "Ola 3"


def evaluar(sistema):
    prob = probabilidad(sistema)
    riesgo = prob * sistema["impacto"]
    nivel = nivel_riesgo(riesgo)
    resultado = {
        "id": sistema["id"],
        "nombre": sistema["nombre"],
        "probabilidad": prob,
        "impacto": sistema["impacto"],
        "riesgo": riesgo,
        "nivel": nivel,
        "margen": margen_mosca(sistema, Z_CENTRAL),
        "hndl": expuesto_hndl(sistema),
        "ola": ola_migracion(sistema, nivel),
    }
    return resultado


def clave_prioridad(resultado):
    if resultado["hndl"]:
        desempate = 1
    else:
        desempate = 0
    return (resultado["riesgo"], desempate, resultado["margen"])


def clave_vida_util(sistema):
    return sistema["x"]


def actividad_1():
    print("=== Actividad 1: Inventario criptográfico ===")
    print(f"{'ID':<4} {'Sistema':<29} {'Protocolo':<17} Algoritmos en uso")
    for sistema in SISTEMAS:
        algoritmos = ", ".join(nombres_algoritmos(sistema))
        print(f"{sistema['id']:<4} {sistema['nombre']:<29} {sistema['protocolo']:<17} {algoritmos}")
    print()


def actividad_2():
    print("=== Actividad 2: Algoritmos afectados por la computación cuántica ===")
    print(f"{'Algoritmo':<12} {'Problema matemático':<37} {'Ataque':<7} {'Efecto':<11} Sistemas")
    for nombre in ALGORITMOS:
        problema, ataque, efecto = ALGORITMOS[nombre]
        usuarios = []
        for sistema in SISTEMAS:
            if nombre in nombres_algoritmos(sistema):
                usuarios.append(sistema["id"])
        print(f"{nombre:<12} {problema:<37} {ataque:<7} {efecto:<11} {' '.join(usuarios)}")
    print()


def actividad_3():
    print("=== Actividad 3: Información con vida útil prolongada (10 años o más) ===")
    ordenados = sorted(SISTEMAS, key=clave_vida_util, reverse=True)
    for sistema in ordenados:
        if sistema["x"] >= 10:
            hasta = ANIO_ACTUAL + sistema["x"]
            print(f"{sistema['id']:<4} {sistema['dato']:<31} {sistema['x']:>2} años   protegida hasta {hasta}")
    print()


def actividad_4():
    print("=== Actividad 4: Riesgo Harvest Now, Decrypt Later (x + y > z) ===")
    encabezado = f"{'ID':<4} {'x':>3} {'y':>3} {'x+y':>4}"
    for nombre, z in ESCENARIOS:
        encabezado = encabezado + f"   {nombre + ' z=' + str(z):<16}"
    print(encabezado)
    for sistema in SISTEMAS:
        suma = sistema["x"] + sistema["y"]
        linea = f"{sistema['id']:<4} {sistema['x']:>3} {sistema['y']:>3} {suma:>4}"
        for nombre, z in ESCENARIOS:
            if not tiene_shor(sistema):
                estado = "No aplica"
            elif suma > z:
                estado = "En riesgo"
            else:
                estado = "A tiempo"
            linea = linea + f"   {estado:<16}"
        print(linea)
    print()
    print(f"Datos que se pueden capturar hoy y descifrar con un CRQC en {ANIO_ACTUAL + Z_CENTRAL}:")
    for sistema in SISTEMAS:
        if expuesto_hndl(sistema):
            vulnerables = ", ".join(algoritmos_con_shor(sistema, "confidencialidad"))
            desde = max(0, sistema["x"] - Z_CENTRAL)
            hasta = max(0, sistema["x"] + sistema["y"] - Z_CENTRAL)
            if hasta == 0:
                ventana = "sin exposición en el escenario central"
            else:
                ventana = f"ventana de exposición de {desde} a {hasta} años"
            print(f"{sistema['id']:<4} {vulnerables:<11} secreto hasta {ANIO_ACTUAL + sistema['x']}   {ventana}")
    print()


def actividad_5():
    print(f"=== Actividad 5: Matriz de riesgo y prioridad (escenario central z={Z_CENTRAL}) ===")
    resultados = []
    for sistema in SISTEMAS:
        resultados.append(evaluar(sistema))
    ordenados = sorted(resultados, key=clave_prioridad, reverse=True)
    print(f"{'N.':<3} {'ID':<4} {'Sistema':<29} {'Prob':>4} {'Imp':>4} {'Riesgo':>6}  {'Nivel':<8} Ola")
    posicion = 1
    for resultado in ordenados:
        print(f"{posicion:<3} {resultado['id']:<4} {resultado['nombre']:<29} {resultado['probabilidad']:>4} "
              f"{resultado['impacto']:>4} {resultado['riesgo']:>6}  {resultado['nivel']:<8} {resultado['ola']}")
        posicion = posicion + 1
    print()
    print("Probabilidad")
    for fila in range(5, 0, -1):
        linea = f"     {fila}  |"
        for columna in range(1, 6):
            celda = ""
            for resultado in resultados:
                if resultado["probabilidad"] == fila and resultado["impacto"] == columna:
                    celda = celda + resultado["id"] + " "
            linea = linea + f" {celda:<9}|"
        print(linea)
    print("           " + "     1    " + "     2    " + "     3    " + "     4    " + "     5     Impacto")


def main():
    print(f"Evaluación de riesgo cuántico - {len(SISTEMAS)} sistemas - año base {ANIO_ACTUAL}")
    print()
    actividad_1()
    actividad_2()
    actividad_3()
    actividad_4()
    actividad_5()


main()
