# Security and responsible use

[Home](README.md) · [Español](README.es.md)

## Reporting vulnerabilities

If private vulnerability reporting is enabled, use the repository's [Security tab](https://github.com/soyunomas/go-arpscan/security). Otherwise request a private contact channel from the maintainer without disclosing exploit details in public issues. Include affected release/commit, OS/architecture, relevant configuration, minimal isolated reproduction, impact and sanitized logs. Coordinate disclosure. This policy makes no response-time or backport promise.

## Operation

- Only scan networks you own or are expressly authorized to assess. Check the interface, target scope and exclusions.
- Root privileges and raw Ethernet access increase the consequences of defects. Advanced active modes can disrupt connectivity; restrict them to isolated authorized labs.
- ARP cannot authenticate hosts. Counts and anomaly alerts are observations, not proof of identity or malicious activity.
- Protect inventories, PCAPs, state files, webhook URLs/headers and credentials. Use trusted HTTPS endpoints and avoid putting secrets in logs or public reports.
- Check command exit status and release checksums. Webhooks are best-effort; a gateway baseline is not an authoritative authentication source.

The documented validated release is [v1.4.1](https://github.com/soyunomas/go-arpscan/releases/tag/v1.4.1), Linux amd64. Other platforms are not comprehensively tested. TX_RING is disabled.

## Español

Utiliza go-arpscan dentro del alcance autorizado. Las pruebas activas pueden interrumpir la red: limítalas a laboratorios aislados. Protege inventarios, capturas y credenciales. Comunica vulnerabilidades en privado cuando GitHub lo permita o solicita un canal privado al mantenedor, sin divulgar detalles sensibles. Las alertas ARP y el contador de MAC no autentican dispositivos. No se garantiza plazo de respuesta ni soporte de versiones anteriores.
