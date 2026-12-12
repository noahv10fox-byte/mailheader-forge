# AGENTS.md

CLI en Python que analiza un correo `.eml` crudo sin red.

## Reglas

- Solo biblioteca estandar en tiempo de ejecucion. Nada de `requests`, `dnspython` ni similares.
- No hay red: nada de DNS, HTTP ni resolucion de nombres. Solo se lee lo que dicen las cabeceras.
- No se validan firmas criptograficas. SPF, DKIM y DMARC se toman tal como los escribe quien recibio.
- El objeto JSON es estable: no renombres ni borres claves sin subir `SCHEMA_VERSION` en `model.py`.
- Los pesos viven solo en `WEIGHTS` (`src/mailheader_forge/model.py`). Un motivo es un codigo, no un numero suelto.
- Codigos de salida: 0 limpio o sospechoso, 1 malicioso, 2 fichero ilegible o que no es un `.eml`.
- Los errores van a stderr con un mensaje claro. Nunca mostrar una traza de Python al usuario.
- Los tests comparan veredicto, motivos y codigo de salida exactos. Si cambias un peso, actualiza el test.
- Un motivo nuevo necesita: fila en `WEIGHTS`, `Finding` en el modulo que toque, llamada en `analyze.py`, caso en `tests/emails/` + `CASES`, y fila en la tabla del README. Los pasos estan en el README, seccion "Como anadir una comprobacion nueva".
- `--min-verdict` decide el exit 1. Por defecto `malicioso`; el valor va en `Report.fail_from` y en el JSON.

## Comandos

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy src
pytest --cov
```

## Mapa

- `parse.py`: leer bytes, detectar `.eml`, cabeceras rotas.
- `auth.py`: SPF, DKIM y DMARC declarados.
- `received.py`: saltos, fechas y origen.
- `identity.py`: From, Return-Path, Reply-To, Message-ID.
- `attachments.py`: extensiones peligrosas, doble extension y nombres dentro de ZIP/TAR.
- `links.py`: typosquatting, homoglifos y subdominios enganosos.
- `headers.py`: cabeceras repetidas o mal formadas.
- `model.py`: tipos, pesos y veredicto.
- `cli.py`: argparse, salida de texto y de JSON.
