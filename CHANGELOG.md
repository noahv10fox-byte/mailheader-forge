# Changelog

## [0.10.0] - 2026-12-15

### Added
- `AUTH_CONFLICTING_RESULTS`: dos cabeceras declaran resultados distintos para el mismo metodo
  (por ejemplo `spf=pass` en `Authentication-Results` y `Received-SPF: Fail`). El estado de
  autenticacion incluye ahora `conflicts`.

## [0.9.0] - 2026-12-15

### Added
- `AUTH_DMARC_ALIGNMENT_FAIL`: DMARC pasa pero ni SPF ni DKIM se alinean con el dominio de From.

## [0.8.0] - 2026-12-15

### Added
- `RECEIVED_MISSING_BY`: un salto `Received` sin host que lo recibio (`by`).

## [0.7.0] - 2026-12-14

### Added
- `AUTH_DMARC_DOMAIN_MISMATCH`: DMARC declara un `header.from` distinto del dominio de `From`.
- `dmarc_domain` en el estado de autenticacion.

## [0.6.0] - 2026-12-14

### Added
- `AUTH_DKIM_DOMAIN_MISMATCH`: avisa cuando DKIM pasa para un dominio
  (`header.d`) distinto del dominio de `From`.
- `AuthStatus` incluye ahora `dkim_domain`.


## [0.5.0] - 2026-12-14

### Added
- `AUTH_SPF_DOMAIN_MISMATCH`: SPF pasa para un dominio distinto del Return-Path.

## [0.4.0] - 2026-12-13

### Changed
- `malformed_headers` tambien detecta cabeceras sin valor y lineas plegadas que parecen cabeceras.

### Added

- Nuevo motivo `HEADER_DISPLAY_NAME_IMPERSONATION` (peso 30): el nombre visible de
  `From` incluye una direccion o dominio distinto al remitente real, tecnica comun
  de phishing para hacerse pasar por otra marca.

## [0.2.0] - 2026-12-13


### Added

- Deceptive header reasons: duplicate Subject, From/Sender mismatch.
- Attachment MIME mismatch reason and attachment totals in the report.
- Link shortener and suspicious mailto reasons.
- Release workflow.

## [0.1.0] - 2026-12-13

- Initial release.
