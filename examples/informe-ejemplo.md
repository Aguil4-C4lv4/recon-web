# Reconocimiento web: http://127.0.0.1:8080/, http://localhost:8081/, staging.example.org

- **Fecha:** 2026-12-24 19:15 UTC
- **Herramienta:** recon-web 0.1.0
- **Fuentes:** --hosts
- **Parámetros:** delay=1.0, timeout=10.0, max-hosts=50

> Reconocimiento pasivo y liviano sobre un objetivo autorizado. Solo se hicieron peticiones GET normales a la página principal de cada host.

## Alcance declarado

```
  + 127.0.0.1
  + localhost
```

## Resumen

| Métrica | Valor |
|---|---|
| Hosts descubiertos | 3 |
| Fuera de alcance (descartados) | 1 |
| Hosts sondeados | 2 |
| Hosts que responden | 2 |
| Cabeceras de seguridad faltantes (total) | 5 |

## Hosts que responden

| Host | URL | Estado | Título | Tecnologías |
|---|---|---|---|---|
| http://127.0.0.1:8080/ | http://127.0.0.1:8080/ | 200 | Intranet de pruebas | Apache/2.4.41 (Ubuntu) (server), PHP/7.4.3 (x-powered-by), PHP, WordPress 6.4.2 (meta generator), WordPress, jQuery |
| http://localhost:8081/ | http://localhost:8081/ | 200 | Portal seguro de pruebas | nginx (server) |

## Hallazgos por host

### http://127.0.0.1:8080/

- **URL:** http://127.0.0.1:8080/ (HTTP 200, 4 ms)
- **Tecnologías:** Apache/2.4.41 (Ubuntu) (server), PHP/7.4.3 (x-powered-by), PHP, WordPress 6.4.2 (meta generator), WordPress, jQuery

| Cabecera faltante | Severidad | Riesgo | Recomendación |
|---|---|---|---|
| `Content-Security-Policy` | Media | Sin CSP, un XSS tiene vía libre para cargar y ejecutar scripts de cualquier origen. | Definir una política restrictiva, por ejemplo default-src 'self'; frame-ancestors 'self'. |
| `X-Frame-Options` | Baja | La página puede embeberse en un iframe ajeno (riesgo de clickjacking). | X-Frame-Options: DENY o SAMEORIGIN (o frame-ancestors en la CSP). |
| `X-Content-Type-Options` | Baja | El navegador puede 'adivinar' el tipo MIME y ejecutar contenido como script. | X-Content-Type-Options: nosniff |
| `Referrer-Policy` | Baja | Las URLs completas (con parámetros) pueden filtrarse a sitios de terceros. | Referrer-Policy: strict-origin-when-cross-origin |
| `Permissions-Policy` | Info | No se restringen APIs del navegador (cámara, micrófono, geolocalización). | Permissions-Policy: camera=(), microphone=(), geolocation=() |

**Otras observaciones:**

- La cabecera server expone versión: 'Apache/2.4.41 (Ubuntu)'
- La cabecera x-powered-by expone versión: 'PHP/7.4.3'
- La etiqueta meta generator expone versión: 'WordPress 6.4.2'
- Cookie `PHPSESSID`: sin HttpOnly, sin SameSite

### http://localhost:8081/

- **URL:** http://localhost:8081/ (HTTP 200, 2 ms)
- **Tecnologías:** nginx (server)

Todas las cabeceras de seguridad revisadas están presentes.

## Descartados por estar fuera de alcance

No se les envió ninguna petición.

- staging.example.org

## Capturas

<!-- Pegá acá tus capturas, por ejemplo: ![Cabeceras](capturas/cabeceras.png) -->

## Notas y próximos pasos

- [ ] Validar manualmente cada hallazgo antes de reportarlo.
- [ ] Revisar si el programa considera las cabeceras faltantes como hallazgo válido (muchos programas de bug bounty las excluyen).
