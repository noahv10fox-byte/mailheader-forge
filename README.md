# mailheader-forge

Analiza un correo `.eml` crudo **sin red** y da un veredicto con motivos escritos.
Sirve para triage rapido de correos sospechosos: solo lee lo que dicen las cabeceras y el cuerpo.

- Sin dependencias de ejecucion: solo la biblioteca estandar.
- Sin DNS, sin HTTP, sin abrir el render del HTML.
- Un veredicto (`limpio`, `sospechoso`, `malicioso`) y una lista de motivos con su peso.
- Salida legible o `--format json` con un objeto estable.

## Instalacion

```bash
pip install -e .
mailheader-forge analyze correo.eml
```

Sin instalar nada tambien funciona:

```bash
PYTHONPATH=src python -m mailheader_forge analyze correo.eml
```

## Uso

```bash
mailheader-forge analyze <correo.eml>              # texto legible
mailheader-forge analyze <correo.eml> --format json # objeto JSON estable
mailheader-forge --version
```

Codigos de salida:

| Codigo | Significado |
| --- | --- |
| 0 | `limpio` o `sospechoso` |
| 1 | `malicioso` |
| 2 | fichero ilegible, vacio, demasiado grande o que no es un `.eml` |

Los errores van a stderr como `mailheader-forge: error: ...`, sin traza de Python.

## Ejemplo: correo limpio

`tests/emails/clean.eml` (cabeceras reales del corpus):

```text
Return-Path: <compras@example.com>
Received: from mail-out.example.com (mail-out.example.com [192.0.2.5])
	by mx.example.net (Postfix) with ESMTPS id 4F2A1B
	for <cliente@example.net>; Mon, 30 Nov 2026 09:12:05 +0000
Received: from portal.example.com (portal.example.com [192.0.2.5])
	by mail-out.example.com (Postfix) with ESMTP id 1188AF
	for <cliente@example.net>; Mon, 30 Nov 2026 09:12:01 +0000
Authentication-Results: mx.example.net;
	spf=pass smtp.mailfrom=example.com;
	dkim=pass header.d=example.com;
	dmarc=pass header.from=example.com
From: Compras Example <compras@example.com>
Reply-To: Compras Example <compras@example.com>
Subject: Confirmacion de tu pedido 4411
Message-ID: <4411.20261130@example.com>
```

Salida en texto:

```text
$ mailheader-forge analyze tests/emails/clean.eml
mailheader-forge 0.1.0
Archivo: tests/emails/clean.eml
Veredicto: limpio (0 puntos; sospechoso desde 20, malicioso desde 70)
Autenticacion: SPF=pass DKIM=pass DMARC=pass
From: Compras Example <compras@example.com>
Return-Path: compras@example.com
Reply-To: compras@example.com
Message-ID: 4411.20261130@example.com
Saltos Received: 2
Adjuntos: ninguno
Enlaces: 1 (www.example.com)
Motivos: ninguno
```

Salida JSON (`--format json`):

```json
{
  "schema_version": 1,
  "tool": "mailheader-forge",
  "version": "0.1.0",
  "file": "tests/emails/clean.eml",
  "verdict": "limpio",
  "score": 0,
  "exit_code": 0,
  "thresholds": {
    "suspicious": 20,
    "malicious": 70
  },
  "authentication": {
    "spf": "pass",
    "dkim": "pass",
    "dmarc": "pass",
    "sources": ["Authentication-Results"]
  },
  "identity": {
    "from_name": "Compras Example",
    "from_address": "compras@example.com",
    "from_domain": "example.com",
    "return_path": "compras@example.com",
    "return_path_domain": "example.com",
    "reply_to": "compras@example.com",
    "reply_to_domain": "example.com",
    "message_id": "4411.20261130@example.com",
    "message_id_domain": "example.com",
    "to": "Cliente <cliente@example.net>",
    "subject": "Confirmacion de tu pedido 4411"
  },
  "received": {
    "hop_count": 2,
    "hops": [
      {
        "index": 1,
        "from_host": "mail-out.example.com",
        "by_host": "mx.example.net",
        "date": "2026-11-30T09:12:05+00:00"
      },
      {
        "index": 2,
        "from_host": "portal.example.com",
        "by_host": "mail-out.example.com",
        "date": "2026-11-30T09:12:01+00:00"
      }
    ]
  },
  "attachments": [],
  "links": [
    {
      "url": "https://www.example.com/pedidos/4411",
      "host": "www.example.com",
      "domain": "example.com"
    }
  ],
  "findings": []
}
```

## Ejemplo: correo malicioso

`tests/emails/malicious-combo.eml` junta SPF `fail`, DMARC `fail`, un `Return-Path` de otro
dominio, un adjunto `factura.pdf.exe` y un enlace a `exampel.com`.

Salida en texto:

```text
$ mailheader-forge analyze tests/emails/malicious-combo.eml
mailheader-forge 0.1.0
Archivo: tests/emails/malicious-combo.eml
Veredicto: malicioso (220 puntos; sospechoso desde 20, malicioso desde 70)
Autenticacion: SPF=fail DKIM=pass DMARC=fail
From: Cobros Example <cobros@example.com>
Return-Path: cobros@mailer-pagos.example.net
Reply-To: cobros@example.com
Message-ID: cobro-urgente@example.com
Saltos Received: 2
Adjuntos: 1: factura.pdf.exe (60 B)
Enlaces: 1 (exampel.com)
Motivos:
  - AUTH_SPF_FAIL (35 puntos, media): SPF: la IP del remitente no esta autorizada por el dominio (fail).
  - AUTH_DMARC_FAIL (45 puntos, alta): DMARC: el mensaje no supera la politica del dominio (fail).
  - HEADER_RETURN_PATH_MISMATCH (20 puntos, media): Return-Path es mailer-pagos.example.net y From es example.com: el rebote y el remitente no cuadran.
  - ATTACHMENT_DANGEROUS (45 puntos, alta): El adjunto factura.pdf.exe tiene extension peligrosa .exe.
  - ATTACHMENT_DOUBLE_EXTENSION (40 puntos, alta): El adjunto factura.pdf.exe usa doble extension para ocultar el tipo real.
  - LINK_TYPOSQUAT (35 puntos, media): El enlace exampel.com se parece mucho a example.com.
    detalle: http://exampel.com/pagar?id=4411
```

Salida JSON (recortada a los campos que cambian):

```json
{
  "schema_version": 1,
  "tool": "mailheader-forge",
  "version": "0.1.0",
  "file": "tests/emails/malicious-combo.eml",
  "verdict": "malicioso",
  "score": 220,
  "exit_code": 1,
  "thresholds": {"suspicious": 20, "malicious": 70},
  "authentication": {"spf": "fail", "dkim": "pass", "dmarc": "fail", "sources": ["Authentication-Results", "Received-SPF"]},
  "identity": {
    "from_address": "cobros@example.com",
    "from_domain": "example.com",
    "return_path_domain": "mailer-pagos.example.net",
    "reply_to_domain": "example.com",
    "message_id_domain": "example.com"
  },
  "received": {"hop_count": 2, "hops": []},
  "attachments": [
    {"filename": "factura.pdf.exe", "content_type": "application/octet-stream", "size": 60, "members": []}
  ],
  "links": [{"url": "http://exampel.com/pagar?id=4411", "host": "exampel.com", "domain": "exampel.com"}],
  "findings": [
    {"code": "AUTH_SPF_FAIL", "weight": 35, "severity": "media", "message": "SPF: la IP del remitente no esta autorizada por el dominio (fail).", "detail": null},
    {"code": "AUTH_DMARC_FAIL", "weight": 45, "severity": "alta", "message": "DMARC: el mensaje no supera la politica del dominio (fail).", "detail": null},
    {"code": "HEADER_RETURN_PATH_MISMATCH", "weight": 20, "severity": "media", "message": "Return-Path es mailer-pagos.example.net y From es example.com: el rebote y el remitente no cuadran.", "detail": null},
    {"code": "ATTACHMENT_DANGEROUS", "weight": 45, "severity": "alta", "message": "El adjunto factura.pdf.exe tiene extension peligrosa .exe.", "detail": null},
    {"code": "ATTACHMENT_DOUBLE_EXTENSION", "weight": 40, "severity": "alta", "message": "El adjunto factura.pdf.exe usa doble extension para ocultar el tipo real.", "detail": null},
    {"code": "LINK_TYPOSQUAT", "weight": 35, "severity": "media", "message": "El enlace exampel.com se parece mucho a example.com.", "detail": "http://exampel.com/pagar?id=4411"}
  ]
}
```

Con `--format json` la salida completa incluye siempre todas las claves: `schema_version`,
`tool`, `version`, `file`, `verdict`, `score`, `exit_code`, `thresholds`, `authentication`,
`identity`, `received`, `attachments`, `links` y `findings`.

## Que comprueba y con que peso

Los pesos se suman. `sospechoso` desde 20 puntos, `malicioso` desde 70.

| Comprobacion | Codigo | Peso |
| --- | --- | --- |
| SPF `fail` | `AUTH_SPF_FAIL` | 35 |
| SPF `softfail` | `AUTH_SPF_SOFTFAIL` | 15 |
| SPF `permerror` | `AUTH_SPF_PERMERROR` | 20 |
| SPF `none`, `neutral`, `temperror` o ausente | `AUTH_SPF_NONE` / `AUTH_SPF_NEUTRAL` / `AUTH_SPF_TEMPERROR` / `AUTH_SPF_MISSING` | 10 |
| DKIM `fail` | `AUTH_DKIM_FAIL` | 25 |
| DKIM `permerror` | `AUTH_DKIM_PERMERROR` | 15 |
| DKIM `none` o ausente | `AUTH_DKIM_NONE` / `AUTH_DKIM_MISSING` | 10 |
| DKIM `neutral` o `temperror` | `AUTH_DKIM_NEUTRAL` / `AUTH_DKIM_TEMPERROR` | 5 |
| DMARC `fail` | `AUTH_DMARC_FAIL` | 45 |
| DMARC `permerror` | `AUTH_DMARC_PERMERROR` | 20 |
| DMARC `none` | `AUTH_DMARC_NONE` | 15 |
| DMARC `neutral` o `temperror` | `AUTH_DMARC_NEUTRAL` / `AUTH_DMARC_TEMPERROR` | 10 |
| DMARC ausente | `AUTH_DMARC_MISSING` | 12 |
| `Return-Path` de otro dominio que `From` | `HEADER_RETURN_PATH_MISMATCH` | 20 |
| `Reply-To` de otro dominio que `From` | `HEADER_REPLY_TO_MISMATCH` | 20 |
| `Message-ID` de otro dominio que `From` | `HEADER_MESSAGE_ID_MISMATCH` | 20 |
| `Message-ID` sin dominio | `HEADER_MESSAGE_ID_MALFORMED` | 15 |
| Falta `Message-ID` | `HEADER_MESSAGE_ID_MISSING` | 10 |
| Dos `From` distintos | `HEADER_DUPLICATE_FROM` | 20 |
| Dos `Message-ID` distintos | `HEADER_DUPLICATE_MESSAGE_ID` | 15 |
| Cabeceras rotas (sin `:`, nombre invalido, continuacion suelta) | `HEADER_MALFORMED` | 10 |
| Sin ninguna cabecera `Received` | `RECEIVED_NONE` | 25 |
| El salto mas antiguo no dice de donde vino | `RECEIVED_MISSING_ORIGIN` | 20 |
| Fechas de `Received` desordenadas (margen de 5 minutos) | `RECEIVED_DATE_ORDER` | 20 |
| Los dominios de los saltos no encadenan | `RECEIVED_CHAIN_MISMATCH` | 15 |
| Adjunto con extension peligrosa (`.exe`, `.scr`, `.js`, `.lnk`, `.iso`, `.vbs`, ...) | `ATTACHMENT_DANGEROUS` | 45 |
| Doble extension de documento y peligrosa (`factura.pdf.exe`) | `ATTACHMENT_DOUBLE_EXTENSION` | 40 |
| ZIP o TAR con un miembro de extension peligrosa | `ATTACHMENT_ARCHIVE_DANGEROUS` | 45 |
| Enlace con un homoglifo del dominio oficial (`examp1e.com`) | `LINK_HOMOGLYPH` | 40 |
| Enlace a un dominio a distancia de edicion 1 o 2 (`exampel.com`) | `LINK_TYPOSQUAT` | 35 |
| Enlace que pone el dominio oficial como subdominio (`example.com.evil.net`) | `LINK_DECEPTIVE_SUBDOMAIN` | 35 |

El dominio oficial es el dominio de `From`. Se comparan dominios registrables: una diferencia de
subdominio no cuenta.

## Limites

- No hace red. No consulta DNS, ni SPF/DKIM/DMARC reales, ni listas de reputacion, ni servicios de URL.
- No valida firmas criptograficas. SPF, DKIM y DMARC son lo que escribio el receptor en
  `Authentication-Results` o `Received-SPF`. Un mensaje puede mentir en esas cabeceras.
- No mira el cuerpo HTML renderizado. No ejecuta JavaScript, no sigue redirecciones y no ve la
  pagina final detras de un acortador. Solo lee las URLs del texto y del HTML en crudo.
- El dominio registrable se aproxima con una lista corta de sufijos (`co.uk`, `com.au`, ...). Con
  otros sufijos de dos niveles puede tomar una parte de mas o de menos.
- La deteccion de homoglifos y typosquatting compara solo con el dominio de `From`. No conoce
  marcas: un enlace a otro dominio real distinto no se marca.
- El veredicto es heuristica con pesos fijos, no una prueba. Un correo legitimo con un envio
  raro puede salir `sospechoso`.
- Los ZIP y TAR se abren en memoria y solo se leen nombres. No se extraen ficheros ni se mira su
  contenido. Hay un tope de 40 MB por fichero `.eml`.
- No se comprueban caducidad, alineacion real de DMARC ni la cadena de confianza del certificado.

## Desarrollo

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy src
pytest --cov
```

El corpus esta en `tests/emails/`: once `.eml` escritos a mano, uno por caso, y los tests comparan
veredicto, motivos y codigo de salida exactos. La cobertura minima es 85 %.

CI: GitHub Actions con Python 3.10, 3.11 y 3.12 en `ubuntu-22.04` y `ubuntu-24.04`.

## Licencia

MIT. Ver [LICENSE](LICENSE).
