# AD Range Studio

Simulador para practicar pentesting de Active Directory sin tocar ninguna red real. Tiene una terminal estilo Kali, un modelo de directorio con estado, un grafo de rutas de ataque, diagramas de flujo y espacios de trabajo que se guardan para retomar una investigación donde la dejaste.

El simulador interpreta los comandos y los evalúa solo contra el laboratorio que genera, con direcciones `10.20.x.0/24`. No pasa ninguna entrada al sistema operativo del equipo y rechaza cualquier objetivo fuera del laboratorio.

## Qué incluye

- Escenarios de AD persistentes y sin límite, con semilla, guardado automático, puntos de control, duplicado, exportación y repetición.
- Constructor de escenarios: de 1 a 3 dominios, de 1 a 6 controladores de dominio, de 0 a 16 servidores miembro, de 0 a 24 estaciones de trabajo y de 8 a 200 usuarios.
- Cinco niveles de dificultad: principiante, intermedio, avanzado, certificación y a ciegas.
- Enfoques de práctica: evaluación mixta, enumeración, AS-REP, Kerberoasting, reutilización de credenciales, BloodHound y rutas de ataque, rutas por ACL, gMSA, delegación de Kerberos, movimiento lateral, camino a Domain Admin y relaciones de confianza.
- Un emulador de terminal Kali cuyo estado cambia como en un entorno real.
- Un grafo interactivo del directorio, un mapa de activos y servidores y un diagrama clásico.
- Una vista del directorio con los dominios, usuarios, grupos, equipos, SPN, ACL, gMSA y sesiones que vas descubriendo.
- Una pestaña de flujos con diagramas ampliables de pentest, Kerberos, rutas de ataque y enumeración.
- Notas, evidencias, credenciales, tickets, hashes, un registro de lo conocido y lo desconocido, línea temporal, repetición y análisis posterior.
- Exportación del informe en Markdown.
- Una guía corta en PDF, `AD_Range_Workflow_Guide.pdf`, en inglés.

## Comandos simulados

```text
ip addr
ip route
ping
nmap
nxc / netexec smb|ldap|winrm
ldapsearch
impacket-GetNPUsers
impacket-GetUserSPNs
impacket-getTGT
klist
bloodhound-ce-python
lab-crack
evil-winrm
ad-trusts
```

`lab-crack` es solo una primitiva de entrenamiento dentro del simulador. No llama a Hashcat ni a John y nunca descifra nada que no sea del escenario generado.

## Conceptos que modela

- Bosques, dominios, dominios hijo y relaciones de confianza.
- Controladores de dominio y los servicios propios de AD.
- Usuarios, grupos, equipos y unidades organizativas.
- Enumeración por LDAP.
- TGT y tickets de servicio de Kerberos.
- SPN y cuentas de servicio asociadas a usuarios.
- Preautenticación de Kerberos y AS-REP roasting.
- Kerberoasting.
- Credenciales y cachés de tickets.
- Sesiones y relaciones de administrador local.
- Relaciones por ACL.
- Objetos gMSA y quién puede leerlos.
- Metadatos de delegación.
- Recogida de datos al estilo BloodHound y razonamiento sobre rutas de ataque.
- Validación de acceso por WinRM y movimiento lateral dentro del laboratorio.

## Arrancar en Windows

1. Descomprime o clona el proyecto.
2. Haz doble clic en `run.bat`, o ejecuta en PowerShell:

```powershell
.\run.ps1
```

3. Abre `http://127.0.0.1:8000`.

## Arrancar a mano

Necesita Python 3 con las dependencias de `requirements.txt` (FastAPI, Uvicorn y Pydantic).

```bash
python -m pip install -r requirements.txt
python run.py
```

## Con Docker

```bash
docker compose up --build
```

## Primera sesión

Crea un laboratorio de Kerberos con un controlador de dominio, dos servidores miembro y unos 20 usuarios. Empieza con:

```text
ip addr
ip route
nmap -p 53,88,389,445 <dc>
ad-help
```

La aplicación no enseña la solución sola. Cuando quieras ayuda, usa las pestañas Documentation y Workflows.

## Desarrollo

```bash
PYTHONPATH=. pytest -q
```

El motor de escenarios es la fuente de verdad: el navegador solo recibe lo que ya has descubierto, y la definición completa del dominio se queda en el backend.

## Alcance

El modelo sigue los conceptos actuales de AD DS y Kerberos y las convenciones de las herramientas de Kali. Es un simulador de comportamiento, no una implementación byte a byte de LDAP, Kerberos, SMB ni WinRM. La interfaz mezcla español e inglés.
