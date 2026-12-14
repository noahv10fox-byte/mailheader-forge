# Changelog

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
