# Robar hoy, leer mañana

**Confianza digital** · [Pagos](https://github.com/yeremivr/pagos-confiables) · [Accesos](https://github.com/yeremivr/accesos-confiables) · **Cifrado**

Alguien puede copiar hoy una comunicación cifrada, guardarla sin entender nada y esperar. Si dentro de unos años existe un computador cuántico capaz de romper RSA y las curvas elípticas, abrirá ese archivo como si nunca hubiera tenido candado.

Este proyecto parte de una pregunta práctica: **de todo lo que cifra una organización, ¿qué habría que cambiar primero?**

## Pruébalo antes de seguir leyendo

Inventa un secreto, ciérralo con dos candados y adelanta el reloj hasta 2036. Solo uno de los dos resiste.

**[Abrir la bóveda](https://yeremivr.github.io/boveda-2036/)**

Funciona en el navegador, con cifrado real. El ataque cuántico es simulado.

## Lo que encontramos

Evaluamos diez sistemas de una organización ficticia. El primero de la lista no fue el portal web ni la app móvil, sino los **respaldos en la nube**: guardan copias de todo, deben seguir siendo secretos durante 20 años y su clave viaja protegida con RSA-2048.

| Prioridad | Sistema | Riesgo (sobre 25) |
|:--:|---|:--:|
| 1 | Respaldos en la nube | 25 |
| 2 | Correo electrónico cifrado | 20 |
| 3 | VPN entre la sede y el centro de datos | 20 |

Los tokens de la app móvil quedaron al final. Usan un algoritmo vulnerable, pero lo que protegen caduca mucho antes de que alguien pueda romperlo. **El algoritmo no basta para medir el riesgo: también importa cuánto tiempo debe durar el secreto.**

## La prueba

Simulamos el robo de un mensaje y le dimos al atacante el poder de un computador cuántico.

| Configuración | Ataque cuántico | Si fallara el algoritmo nuevo |
|---|---|---|
| Actual (ECDH P-256) | Mensaje descifrado | Protegido |
| Híbrida (X25519 + ML-KEM-768) | Protegido | Protegido |
| Solo poscuántica (ML-KEM-1024) | Protegido | Mensaje descifrado |

La opción híbrida fue la única que resistió los dos casos, porque obliga a romper dos candados distintos.

Tiene un costo. En nuestro laboratorio, el saludo inicial de TLS 1.3 pasó de unos 1060 bytes a unos 3320, tres veces más. Si además se cambia la firma del servidor, llega a cerca de 11 700.

## Cómo está armado

| Archivo | Qué responde |
|---|---|
| `01_inventario_riesgo.py` | Qué sistemas están expuestos y en qué orden migrarlos |
| `02_shor_y_grover.py` | Por qué RSA cae y AES-256 resiste |
| `03_prueba_comparativa.py` | Cuánto pesan y cuánto tardan los algoritmos nuevos |
| `04_simulacion_migracion.py` | Cómo cambiar de algoritmo sin reescribir la aplicación |
| `05_laboratorio_tls.py` | Qué ocurre en una conexión TLS 1.3 real, dentro del propio equipo |

## Ejecutarlo

```bash
pip install -r requirements.txt
python 01_inventario_riesgo.py
```

Los demás se ejecutan igual. El quinto necesita OpenSSL 3.5 o posterior; si tienes varias versiones, indica cuál usar con la variable de entorno `OPENSSL`.

## Límites

No usamos un computador cuántico. El segundo programa reproduce con números pequeños la idea del algoritmo de Shor, y en la simulación del robo la clave se le entrega directamente al atacante. Los años y niveles de impacto son supuestos nuestros, visibles al inicio del primer archivo para que cualquiera pueda cambiarlos.

## Queda una pregunta abierta

Un secreto bien guardado protege lo que ya pasó. ¿Pero quién garantiza que lo que te cuentan ocurrió de verdad?

Con esa duda empieza **[Pagos confiables](https://github.com/yeremivr/pagos-confiables)**: un comercio recibe la alerta, entrega el producto y nadie había pagado.

## El trabajo completo

El [informe completo](docs/informe.pdf) incluye el inventario, la matriz de riesgo, el plan de migración y a sus autores.

UPC, 2026.
