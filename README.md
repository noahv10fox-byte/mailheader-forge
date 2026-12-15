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
mailheader-forge analyze <correo.eml>                 # texto legible
mailheader-forge analyze <correo.eml> --format json   # objeto JSON estable
cat correo.eml | mailheader-forge analyze -           # leer de stdin
mailheader-forge analyze <correo.eml> --min-verdict sospechoso
mailheader-forge --version
```

`--min-verdict` decide desde que veredicto el codigo de salida es 1. Por defecto es
`malicioso`, asi que `sospechoso` sale con 0. Con `--min-verdict sospechoso`, tanto
`sospechoso` como `malicioso` salen con 1. El valor elegido aparece en la salida de texto
(`Falla desde: ...`) y en el JSON (`fail_from`).

Codigos de salida:

| Codigo | Significado |
| --- | --- |
| 0 | `limpio`, y tambien `sospechoso` con el `--min-verdict` por defecto |
| 1 | el veredicto llega al minimo pedido (por defecto `malicioso`) |
| 2 | error: fichero ilegible, vacio, con bytes NUL, de mas de 40 MB, directorio o que no es un `.eml` |

Los errores van a stderr como `mailheader-forge: error: ...`, sin traza de Python.
Ejemplos de mensaje: `<ruta>: no existe`, `<ruta>: es un directorio, no un fichero .eml`,
`<ruta>: el fichero esta vacio`, `<ruta>: contiene bytes NUL, no parece un correo de texto`,
`<stdin>: el fichero esta vacio`.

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
mailheader-forge 0.10.0
Archivo: tests/emails/clean.eml
Veredicto: limpio (0 puntos; sospechoso desde 20, malicioso desde 70)
Falla desde: malicioso (exit 1)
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
  "version": "0.10.0",
  "file": "tests/emails/clean.eml",
  "verdict": "limpio",
  "score": 0,
  "exit_code": 0,
  "fail_from": "malicioso",
  "thresholds": {
    "suspicious": 20,
    "malicious": 70
  },
  "authentication": {
    "spf": "pass",
    "dkim": "pass",
    "dmarc": "pass",
    "spf_domain": "example.com",
    "dkim_domain": "example.com",
    "dmarc_domain": "example.com",
    "sources": [
      "Authentication-Results"
    ],
    "conflicts": []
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
        "date": "2026-11-30T09:12:05+00:00",
        "date_error": null
      },
      {
        "index": 2,
        "from_host": "portal.example.com",
        "by_host": "mail-out.example.com",
        "date": "2026-11-30T09:12:01+00:00",
        "date_error": null
      }
    ]
  },
  "attachments": [],
  "links": [
    {
      "url": "https://www.example.com/pedidos/4411",
      "host": "www.example.com",
      "domain": "example.com",
      "userinfo": "",
      "is_ip": false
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
mailheader-forge 0.10.0
Archivo: tests/emails/malicious-combo.eml
Veredicto: malicioso (220 puntos; sospechoso desde 20, malicioso desde 70)
Falla desde: malicioso (exit 1)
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

Salida JSON (recortada a los campos que cambian; el resto es igual que en el ejemplo limpio):

```json
{
  "schema_version": 1,
  "tool": "mailheader-forge",
  "version": "0.10.0",
  "file": "tests/emails/malicious-combo.eml",
  "verdict": "malicioso",
  "score": 220,
  "exit_code": 1,
  "fail_from": "malicioso",
  "thresholds": {"suspicious": 20, "malicious": 70},
  "authentication": {"spf": "fail", "dkim": "pass", "dmarc": "fail", "sources": ["Authentication-Results", "Received-SPF"], "conflicts": []},
  "identity": {
    "from_address": "cobros@example.com",
    "from_domain": "example.com",
    "return_path_domain": "mailer-pagos.example.net",
    "reply_to_domain": "example.com",
    "message_id_domain": "example.com"
  },
  "received": {"hop_count": 2, "hops": []},
  "attachments": [
    {"filename": "factura.pdf.exe", "content_type": "application/octet-stream", "size": 60, "members": [], "members_known": true}
  ],
  "links": [
    {"url": "http://exampel.com/pagar?id=4411", "host": "exampel.com", "domain": "exampel.com", "userinfo": "", "is_ip": false}
  ],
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
`tool`, `version`, `file`, `verdict`, `score`, `exit_code`, `fail_from`, `thresholds`,
`authentication`, `identity`, `received`, `attachments`, `links` y `findings`.

## Ejemplo: resultados de autenticacion contradictorios

`tests/emails/auth-conflicting-results.eml` trae `spf=pass` en `Authentication-Results` y
`Received-SPF: Fail` para el mismo mensaje:

```text
$ mailheader-forge analyze tests/emails/auth-conflicting-results.eml
mailheader-forge 0.10.0
Archivo: tests/emails/auth-conflicting-results.eml
Veredicto: sospechoso (20 puntos; sospechoso desde 20, malicioso desde 70)
Falla desde: malicioso (exit 1)
Autenticacion: SPF=pass DKIM=pass DMARC=pass
From: Compras Example <compras@example.com>
Return-Path: compras@example.com
Reply-To: compras@example.com
Message-ID: 4412.20261130@example.com
Saltos Received: 1
Adjuntos: ninguno
Enlaces: ninguno
Motivos:
  - AUTH_CONFLICTING_RESULTS (20 puntos, media): Las cabeceras declaran resultados distintos para el mismo metodo: SPF: pass, fail.
    detalle: SPF: pass, fail
```

En el JSON, `authentication` mantiene el primer resultado (`"spf": "pass"`) y anade
`"conflicts": ["SPF: pass, fail"]`. El motivo `AUTH_CONFLICTING_RESULTS` aparece en `findings`.

## Motivos, peso y significado

Los pesos se suman. `sospechoso` desde 20 puntos, `malicioso` desde 70. Cada fila es un motivo.

| Codigo | Peso | Que significa |
| --- | --- | --- |
| `AUTH_SPF_FAIL` | 35 | `Authentication-Results` o `Received-SPF` dice SPF `fail`: la IP no esta autorizada. |
| `AUTH_SPF_PERMERROR` | 20 | El dominio de SPF esta mal publicado o roto. |
| `AUTH_SPF_SOFTFAIL` | 15 | SPF `softfail`: la IP probablemente no esta autorizada. |
| `AUTH_SPF_NEUTRAL` | 10 | SPF `neutral`: el dominio no toma partido sobre esa IP. |
| `AUTH_SPF_NONE` | 10 | SPF `none`: el dominio no publica SPF. |
| `AUTH_SPF_MISSING` | 10 | Ninguna cabecera trae resultado de SPF. |
| `AUTH_SPF_TEMPERROR` | 10 | SPF dio error temporal de DNS. |
| `AUTH_SPF_DOMAIN_MISMATCH` | 15 | SPF pasa para un dominio distinto del Return-Path. |
| `AUTH_DKIM_DOMAIN_MISMATCH` | 15 | DKIM pasa para un dominio (header.d) distinto del dominio de From. |
| `AUTH_DMARC_DOMAIN_MISMATCH` | 15 | DMARC declara un `header.from` distinto del dominio de From. |
| `AUTH_DMARC_ALIGNMENT_FAIL` | 20 | DMARC pasa pero ni SPF ni DKIM se alinean con el dominio de From. |
| `AUTH_CONFLICTING_RESULTS` | 20 | Dos cabeceras declaran resultados distintos para el mismo metodo (`spf=pass` frente a `Received-SPF: Fail`). |
| `AUTH_DKIM_FAIL` | 25 | `dkim=fail`: la firma del mensaje no verifica. |
| `AUTH_DKIM_PERMERROR` | 15 | La firma no se puede comprobar por un error de configuracion. |
| `AUTH_DKIM_NONE` | 10 | El mensaje no va firmado con DKIM. |
| `AUTH_DKIM_MISSING` | 10 | Ninguna cabecera trae resultado de DKIM. |
| `AUTH_DKIM_NEUTRAL` | 5 | DKIM `neutral`: poco o ningun valor. |
| `AUTH_DKIM_TEMPERROR` | 5 | DKIM dio error temporal de DNS. |
| `AUTH_DMARC_FAIL` | 45 | `dmarc=fail`: el mensaje no supera la politica del dominio. |
| `AUTH_DMARC_PERMERROR` | 20 | La politica DMARC no se puede aplicar. |
| `AUTH_DMARC_NONE` | 15 | El dominio no publica DMARC. |
| `AUTH_DMARC_MISSING` | 12 | Ninguna cabecera trae resultado de DMARC. |
| `AUTH_DMARC_NEUTRAL` | 10 | DMARC `neutral`: el receptor no aplica la politica. |
| `AUTH_DMARC_TEMPERROR` | 10 | DMARC dio error temporal de DNS. |
| `HEADER_RETURN_PATH_MISMATCH` | 20 | El `Return-Path` (rebotes) usa otro dominio registrable que `From`. |
| `HEADER_REPLY_TO_MISMATCH` | 20 | `Reply-To` apunta a otro dominio: las respuestas van fuera. |
| `HEADER_MESSAGE_ID_MISMATCH` | 20 | El dominio de `Message-ID` no es el de `From`. |
| `HEADER_MESSAGE_ID_MALFORMED` | 15 | `Message-ID` existe pero no lleva dominio. |
| `HEADER_MESSAGE_ID_MISSING` | 10 | No hay `Message-ID`. |
| `HEADER_DUPLICATE_FROM` | 20 | Dos cabeceras `From` con direcciones distintas. |
| `HEADER_DUPLICATE_SUBJECT` | 20 | Dos cabeceras `Subject` en el mismo mensaje. |
| `HEADER_FROM_SENDER_MISMATCH` | 20 | `From` y `Sender` declaran direcciones distintas. |
| `HEADER_DISPLAY_NAME_IMPERSONATION` | 30 | El nombre visible (display name) de `From` incluye una direccion o dominio distinto al remitente real, para hacerse pasar por otra marca. |
| `HEADER_DUPLICATE_MESSAGE_ID` | 15 | Dos `Message-ID` distintos en el mismo mensaje. |
| `HEADER_MALFORMED` | 10 | Lineas sin `:`, nombres invalidos, continuacion suelta, cabecera sin valor, linea plegada que parece cabecera o `From` vacio. |
| `RECEIVED_NONE` | 25 | No hay ninguna cabecera `Received`: no se puede seguir el origen. |
| `RECEIVED_MISSING_ORIGIN` | 20 | El salto mas antiguo no dice de que host vino el mensaje. |
| `RECEIVED_MISSING_BY` | 15 | Un salto `Received` no dice que host lo recibio. |
| `RECEIVED_DATE_ORDER` | 20 | Las fechas de `Received` van al reves (margen de 5 minutos). |
| `RECEIVED_BAD_DATE` | 20 | Una fecha de `Received` no se puede leer (dia imposible, zona rara). |
| `RECEIVED_CHAIN_MISMATCH` | 15 | El `by` de un salto no es el `from` del salto siguiente. |
| `ATTACHMENT_DANGEROUS` | 45 | Adjunto con extension peligrosa (`.exe`, `.scr`, `.js`, `.lnk`, `.iso`, `.vbs`, ...). |
| `ATTACHMENT_ARCHIVE_DANGEROUS` | 45 | Un ZIP o TAR contiene un fichero con extension peligrosa. |
| `ATTACHMENT_DOUBLE_EXTENSION` | 40 | Extension de documento y despues peligrosa: `factura.pdf.exe`. |
| `ATTACHMENT_MIME_MISMATCH` | 20 | El tipo MIME declarado no coincide con la extension real del adjunto. |
| `ATTACHMENT_UNREADABLE_ARCHIVE` | 15 | El adjunto es un comprimido que no se puede abrir (`.rar`, `.7z`, `.gz`, ...): es un aviso, solo no cambia el veredicto. |
| `LINK_HOMOGLYPH` | 40 | Un enlace imita el dominio de `From` con digitos o letras parecidas (`examp1e.com`). |
| `LINK_TYPOSQUAT` | 35 | Un enlace esta a distancia de edicion 1 o 2 del dominio de `From` (`exampel.com`). |
| `LINK_DECEPTIVE_SUBDOMAIN` | 35 | Un enlace pone el dominio oficial como subdominio de otro (`example.com.evil.net`). |
| `LINK_USERINFO_DECEPTION` | 35 | Un enlace lleva un dominio delante de la arroba (`http://example.com@malo.tld/`): el host real es el de despues. |
| `LINK_IP_ADDRESS` | 20 | Un enlace usa una IP en vez de un dominio, asi que no se compara con `From`. |
| `LINK_SHORTENER` | 20 | Un enlace usa un acortador conocido (bit.ly, tinyurl, t.co, ...) que oculta el destino real. |
| `LINK_MAILTO_SUSPICIOUS` | 20 | Un enlace `mailto:` lleva un asunto sospechoso. |

El dominio oficial es el dominio de `From`. Se comparan dominios registrables: una diferencia de
subdominio no cuenta. En los enlaces, `host` es el host real (lo de despues de la arroba) y
`domain` su dominio registrable; en una IP, `domain` queda vacio y `is_ip` es `true`.

## Como anadir una comprobacion nueva

Ejemplo: avisar de un `Subject` vacio. Los mismos pasos valen para cualquier motivo.

1. **Elige codigo y peso.** El codigo se escribe en mayusculas (`HEADER_EMPTY_SUBJECT`). El peso
   es un numero entero que se suma a los demas. Justifica el numero: 45 es casi una prueba,
   20 es una senal clara, 5 es un detalle. No cambies el peso de un motivo que ya esta publicado.
2. **Declara el peso y el tipo de dato.** En `src/mailheader_forge/model.py` anade la entrada a
   `WEIGHTS`. Si el motivo necesita un dato nuevo, anadelo al `dataclass` que corresponda
   (`Identity`, `Hop`, `Attachment`, `Link`, `Report`) y a su `to_dict()`. Sube
   `SCHEMA_VERSION` solo si renombras o borras una clave del JSON.
3. **Escribe el detector.** Cada modulo tiene una funcion `findings(...)` que devuelve
   `list[Finding]`. El motivo se crea asi:

   ```python
   def findings(identity: Identity) -> list[Finding]:
       result: list[Finding] = []
       # ... otras comprobaciones ...
       if not identity.subject:
           result.append(
               Finding(
                   code="HEADER_EMPTY_SUBJECT",
                   message="El mensaje no trae asunto.",
                   detail=None,
               )
           )
       return result
   ```

   El peso no se escribe en el `Finding`: sale de `WEIGHTS` por el codigo.
4. **Enchufalo en el analisis.** En `src/mailheader_forge/analyze.py`, dentro de la lista
   `findings`, llama a la funcion en el orden que toca: autenticacion, identidad, `Received`,
   adjuntos, enlaces, cabeceras. Ese orden es el que ve el usuario.
5. **Anade el caso al corpus.** Escribe un `.eml` a mano en `tests/emails/` con el minimo de
   cabeceras para que todo lo demas de `limpio`. Anade una fila a `CASES` en
   `tests/test_corpus.py` con el veredicto, la lista exacta `[(codigo, peso), ...]` y el exit
   code. Si la suma cruza 20 o 70, el veredicto cambia: ajusta la fila.
6. **Documenta y comprueba.** Anade una fila a la tabla de motivos de este README y el modulo a
   `AGENTS.md` si es nuevo. Despues:

   ```bash
   ruff check .
   ruff format --check .
   mypy src
   pytest --cov --cov-fail-under=85
   ```

Si la rama del `if` no se ejecuta en ningun test, la cobertura baja: pon un caso que la dispare.

## Limites

- No hace red. No consulta DNS, ni SPF/DKIM/DMARC reales, ni listas de reputacion, ni servicios de URL.
- No valida firmas criptograficas. SPF, DKIM y DMARC son lo que escribio el receptor en
  `Authentication-Results` o `Received-SPF`. Un mensaje puede mentir en esas cabeceras.
- No mira el cuerpo HTML renderizado. No ejecuta JavaScript, no sigue redirecciones y no ve la
  pagina final detras de un acortador. Solo lee las URLs del texto y del HTML en crudo, despues
  de decodificar base64 o quoted-printable.
- Solo se leen los nombres dentro de ZIP y TAR. `.rar`, `.7z`, `.cab`, `.gz` y similar no se
  abren: se avisa con `ATTACHMENT_UNREADABLE_ARCHIVE` y no se inventa nada sobre su contenido.
- El dominio registrable se aproxima con una lista corta de sufijos (`co.uk`, `com.au`, ...). Con
  otros sufijos de dos niveles puede tomar una parte de mas o de menos.
- Si dos cabeceras dan resultados distintos para un mismo metodo (por ejemplo `Authentication-Results`
  y `Received-SPF`), se avisa con `AUTH_CONFLICTING_RESULTS`; el primer resultado sigue siendo el
  que se muestra como autoritativo.
- La deteccion de homoglifos y typosquatting compara solo con el dominio de `From`. No conoce
  marcas: un enlace a otro dominio real distinto no se marca.
- El veredicto es heuristica con pesos fijos, no una prueba. Un correo legitimo con un envio
  raro puede salir `sospechoso`.
- Un fichero con bytes NUL se rechaza como binario (exit 2). El tope por `.eml` es de 40 MB.
- No se comprueban caducidad ni la cadena de confianza del certificado.

## Publicar una version

1. Actualiza la version en `pyproject.toml`, `src/mailheader_forge/__init__.py`, `README.md` y
   `CHANGELOG.md`.
2. Haz commit y push a `main`.
3. Crea y empuja un tag `vX.Y.Z`. El workflow `Release` comprueba la version, construye el wheel y
   el sdist y los adjunta a la release de GitHub.

## Desarrollo

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy src
pytest --cov --cov-fail-under=85
```

El corpus esta en `tests/emails/`: veinte `.eml` escritos a mano, uno por caso, y los tests
comparan veredicto, motivos y codigo de salida exactos. La cobertura minima es 85 %.

CI: GitHub Actions con Python 3.10, 3.11 y 3.12 en `ubuntu-22.04` y `ubuntu-24.04`.

## Licencia

MIT. Ver [LICENSE](LICENSE).
