# Modelado de amenaza: Kali365

Phishing como servicio contra Microsoft 365, modelado con Attack Flow, MITRE ATT&CK, ATLAS y D3FEND. Ejercicio académico defensivo (AI Cyber Defense Academy, Campuslands). Solo fuentes abiertas. TLP:CLEAR.

| Entregable | Archivo |
|---|---|
| Documento del modelado | [Modelado_Kali365.md](Modelado_Kali365.md) |
| Data Flow (Attack Flow, STIX 2.1) con mitigación, detección y contramedida | [Kali365_AttackFlow_v4.json](Kali365_AttackFlow_v4.json) |

El flujo parte del material de clase (v3) y añade las tres capas de defensa. Las pruebas están diseñadas, no validadas en producción.

## Flujo del ataque

```mermaid
flowchart TD
  n27ccd87315e4["T1683.001<br/>[F0] Alquila el kit y prepara señuelos con IA"]
  na5d59881f713["T1566.002<br/>[F1] Envía correo que suplanta servicios de documentos"]
  na1fd7460ca79["T1204.004<br/>[F1] Muestra un código y pide pegarlo en la página real"]
  n8a306ec43b9a["T1528<br/>[F2] Obtiene autorización y captura los tokens"]
  neb7abc05e855["T1550.001<br/>[F2] Usa los tokens para entrar sin contraseña ni MFA"]
  n95c34b488c58["T1539<br/>[F2] Variante: intercepta la sesión y roba cookies"]
  n30b0218e300f["T1564.008<br/>[F3] Crea reglas que borran alertas de seguridad"]
  n9ed17250b87c["T1087.003<br/>[F4] Lee y enumera buzones"]
  nbe7c90f0ff2b["T1552.001<br/>[F4] Busca credenciales y llaves de API"]
  nc1f9d3a3a67d["T1683.001<br/>[F4] La IA del kit redacta respuestas para fraude BEC"]
  nc5316e02b1a1["AML.T0012<br/>[F4] [HIPÓTESIS] Usa llaves de servicios de IA robadas"]
  n61a8ab46c6be["AML.T0085<br/>[F4] [HIPÓTESIS] Abusa del asistente de IA conectado"]
  n53a6a7ea3e23["T1657<br/>[F5] Ejecuta el fraude financiero"]
  n683dbb2fc5a3["AML.T0034<br/>[F5] [HIPÓTESIS] Abusa del servicio de IA y genera costos"]
  nc04dc4ce7147{"¿La víctima ingresa el código en la página real y completa su MFA? [HECHO: así ocurre el ataque, según el FBI]"}
  nc77f40e19410{"¿RESISTIRÍAMOS? [F2] ¿Existe una política de acceso condicional que bloquea el inicio de sesión por código de dispositivo, con excepciones auditadas? Prevenir: bloqueo del flujo, auditoría previa de uso legítimo y exclusión de cuentas de emergencia (FBI). Rompe: T1528. Evidencia de resistencia: política en modo aplicar, inventario de excepciones aprobado y registros de intentos bloqueados."}
  n9f53fae89bed{"CADENA ROTA: el código no autoriza el dispositivo del atacante y no se emiten tokens. Ojo: no detiene la variante T1539 (robo de cookies)."}
  n9511e926941d{"¿RESISTIRÍAMOS? [F3] ¿Detectamos en minutos reglas de buzón que borran alertas e inicios de sesión anómalos, y revocamos sesiones y tokens? Detectar/Contener: alerta de reglas nuevas + revocación inmediata (propuesto). Rompe: T1564.008 y el uso de T1550.001 / T1539. Evidencia de resistencia: alerta probada en cuenta de prueba con tiempo de detección y revocación medido."}
  na71972667b95{"CADENA ROTA: la sesión del atacante se revoca antes de explotar el buzón, sea por tokens o por cookies."}
  n30101459a3ce{"¿RESISTIRÍAMOS? [F4] ¿Toda solicitud por correo de pago, cambio de cuenta bancaria o envío de datos sensibles se confirma por un canal distinto antes de ejecutarse? Contener: verificación humana fuera de banda (propuesto). Rompe: T1657 aunque T1683.001 produzca un correo convincente. Evidencia de resistencia: procedimiento vigente, registros de verificación y simulacros de fraude superados."}
  n00adfd4b3662{"CADENA ROTA: el fraude se detiene aunque el correo esté redactado por IA de forma convincente."}
  n3a6c933442be{"IMPACTO [F5]: fraude de correo empresarial desde una cuenta legítima: pagos desviados o datos entregados al atacante."}
  n925d784515b6{"IMPACTO [F5] [HIPÓTESIS]: compromiso de sistemas de IA de la organización: costos no autorizados, exposición de datos de prompts, RAG o archivos, y acciones del agente con permisos delegados."}
  n92379bab4ca2((OR))
  n11efb1d8dbf0((OR))
  n27ccd87315e4 --> na5d59881f713
  na5d59881f713 --> na1fd7460ca79
  na5d59881f713 --> n95c34b488c58
  na1fd7460ca79 --> nc04dc4ce7147
  n8a306ec43b9a --> neb7abc05e855
  neb7abc05e855 --> n92379bab4ca2
  n95c34b488c58 --> n92379bab4ca2
  n30b0218e300f --> n9511e926941d
  n9ed17250b87c --> nbe7c90f0ff2b
  n9ed17250b87c --> nc1f9d3a3a67d
  n9ed17250b87c --> n61a8ab46c6be
  nbe7c90f0ff2b --> nc5316e02b1a1
  nc1f9d3a3a67d --> n30101459a3ce
  nc5316e02b1a1 --> n11efb1d8dbf0
  n61a8ab46c6be --> n11efb1d8dbf0
  n53a6a7ea3e23 --> n3a6c933442be
  n683dbb2fc5a3 --> n925d784515b6
  nc04dc4ce7147 -->|sí| nc77f40e19410
  nc77f40e19410 -->|sí| n9f53fae89bed
  nc77f40e19410 -->|no| n8a306ec43b9a
  n9511e926941d -->|sí| na71972667b95
  n9511e926941d -->|no| n9ed17250b87c
  n30101459a3ce -->|sí| n00adfd4b3662
  n30101459a3ce -->|no| n53a6a7ea3e23
  n92379bab4ca2 --> n30b0218e300f
  n11efb1d8dbf0 --> n683dbb2fc5a3
```
