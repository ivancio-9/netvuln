# NetVuln

Inventario de dispositivos de red (switches, APs, routers, firewalls, cámaras…) que cruza la versión de firmware
instalada con las CVEs publicadas en el **NVD** y marca las que están **explotadas activamente (catálogo KEV de CISA)**.
Te dice qué equipo está afectado, con un botón para entrar a gestionarlo y otro para apuntar la versión nueva cuando lo actualices.

## Qué hace

- **Clientes y dispositivos**: nombre, tipo, fabricante, modelo, versión, IP/URL de gestión, ubicación, nº de serie.
- **Alta manual o por CSV** (vale el CSV de Excel con «;»). Para los fabricantes habituales deduce solo el producto CPE.
- **Base completa de CVEs en local**: la primera vez descarga toda la base del NVD (~300.000 CVE, en torno a 1 GB;
  unos 20–30 min sin clave, ~5 min con clave; si se corta, se reanuda sola). Después sólo baja lo nuevo o modificado.
  Alternativa en Ajustes: descargar sólo las CVEs de los productos de tu inventario.
- **Comprobación inmediata**: al añadir o editar un equipo se cruza al momento y te dice contra cuántas CVEs de ese
  producto se ha comprobado y cuántas afectan a tu versión. Si el producto CPE no tiene ninguna CVE, te avisa por si está mal escrito.
  El botón «Comprobar CVEs ahora» de cada equipo busca además publicaciones de las últimas horas en el NVD.
- **CVE que el NVD aún no ha analizado**: el NVD tarda días o semanas en indicar productos y versiones afectadas.
  Mientras tanto, NetVuln usa los datos que publica el propio fabricante en CVE.org (Cisco, Fortinet, Palo Alto…):
  si la versión del equipo figura como afectada, la CVE aparece como abierta con la marca «Según el fabricante»; si
  no hay datos de versiones, aparece en la pestaña **«Sin analizar»** del equipo (no se da por seguro). Cuando el NVD
  la analiza, pasa sola a «Confirmada» o desaparece.
- **Diagnóstico** (CVEs → Diagnóstico, o «¿Por qué?» en cada CVE de un equipo): explica paso a paso si una CVE
  está en la base local, qué datos tiene, cómo se ha comparado la versión y el resultado (afectado, no afectado,
  pendiente de análisis), con la traza en JSON. Permite descargar una CVE concreta del NVD al momento.
- **Cruce de versiones**: compara tu versión con los rangos afectados
  (`7.2.0 ≤ v < 7.2.7`, versiones exactas, formatos tipo `15.2(4)M3` o `21.2R3-S2`…).
- **KEV**: resalta las CVEs que CISA sabe que se están explotando.
- **Al actualizar** un equipo, escribe la versión nueva: las CVEs que ya no aplican pasan a «resueltas» al momento.
- **Aceptar riesgo** con un motivo (p. ej. «SSL-VPN desactivada») para que deje de contar como pendiente.
- **Avisos por email** cuando una sincronización encuentra CVEs nuevas que afectan a tus equipos (a partir de la gravedad que elijas; las KEV siempre).
  En *Clientes* eliges quién recibe los avisos de cada cliente (sólo los suyos); en *Ajustes*, «Recibir todos los avisos» recibe los de todos.
  Cada persona recibe un único email con todo lo que le toca.
  Sólo se envía email cuando hay CVE nuevas pendientes de aplicar (los días sin novedades no llega nada). Por defecto
  se agrupan: como máximo **un email al día** (a las 8:00, configurable en Ajustes) con todas las novedades de
  todos los equipos y servidores: un resumen por equipo («qué hacer») y el detalle de las CVE, las más graves primero.
  También se puede elegir el envío inmediato.
- **Informe Excel** desde *Dispositivos* (respeta los filtros, p. ej. un cliente) o desde *Clientes*: resumen,
  dispositivos con su versión y estado, CVE pendientes y riesgos aceptados. También exportación CSV.
- **Usuarios con roles**: *Administrador* (todo), *Técnico* (gestiona los equipos de los clientes asignados)
  y *Solo lectura* (ve y exporta sus clientes; pensado para dar acceso al propio cliente).

## Instalación en Portainer

1. Sube este proyecto a un repositorio de GitHub. La acción de `.github/workflows/docker.yml` publica la imagen en
   `ghcr.io/<tu-usuario>/netvuln:latest` en cada push. Si el paquete queda privado, hazlo público en
   GitHub → Packages → netvuln → Package settings, o añade el registro ghcr.io en Portainer con un token.
2. En Portainer: **Stacks → Add stack**, pega el contenido de `docker-compose.yml` y pulsa *Deploy the stack*.
   (Alternativa sin GitHub Actions: *Repository*, apuntando al repo, y en el compose cambia `image:` por `build: .`).
3. Abre `http://IP-DEL-SERVIDOR:8090` y crea el usuario administrador.
4. En **Ajustes**:
   - Pega una **clave de la API del NVD** (gratis: https://nvd.nist.gov/developers/request-an-api-key). Sin ella funciona, pero mucho más lento.
   - Configura el **SMTP** y los destinatarios, y pulsa «Enviar email de prueba».
   - Pon la **URL pública** de NetVuln para que los emails lleven enlaces.

Los datos (base SQLite) se guardan en el volumen `netvuln-data`. Para copias de seguridad basta con copiar `/data/netvuln.db`.

## Servidores Linux y Windows

En **Servidores → + Servidor** creas la ficha y NetVuln te da un comando de una línea para instalar el agente:

- **Linux** (Ubuntu, Debian, CentOS, RHEL, Rocky, Alma), como root:
  `curl -fsSL https://TU-NETVULN/agente/instalar.sh | sudo bash -s -- --url https://TU-NETVULN --token nv_…`
- **Windows Server** (PowerShell como Administrador):
  `& ([scriptblock]::Create((irm https://TU-NETVULN/agente/instalar.ps1))) -Url 'https://TU-NETVULN' -Token 'nv_…'`

El agente es un único script (bash o PowerShell, sin dependencias) que se ejecuta cada noche con systemd/cron o el
Programador de tareas. Sólo **envía** a NetVuln las actualizaciones pendientes: no abre puertos ni acepta órdenes, y
NetVuln no guarda credenciales de tus servidores. Cada servidor tiene su propio token (se puede regenerar).

Cómo se sabe qué CVE corrige cada actualización:

| Sistema | Fuente |
|---|---|
| Ubuntu / Debian | Changelog de cada paquete pendiente, desde la versión instalada |
| RHEL / Rocky / Alma | Avisos de seguridad de la distribución (`dnf updateinfo --with-cve`) |
| CentOS Stream | Changelog de las actualizaciones (`dnf changelog --upgrades`); CentOS no publica avisos |
| Windows Server | Compilación instalada frente a los boletines mensuales de Microsoft (MSRC, campo *FixedBuild*) |

También avisa de **sistemas sin soporte** (datos de endoflife.date: p. ej. CentOS 7 o Debian 11), de **reinicios
pendientes** y de servidores que llevan **más de 3 días sin informar**. Los servidores aparecen en el panel, en el
Excel de cada cliente y en los avisos por email. La primera evaluación de un servidor no genera emails; sólo lo que
aparezca después.

Para quitar el agente: el mismo comando con `--uninstall` (Linux) o `-Uninstall` (Windows).

## Seguridad

- Contraseñas con *scrypt*, mínimo 10 caracteres; al cambiarla se cierran las demás sesiones.
- **Límite de intentos**: 5 fallos del mismo usuario desde la misma IP (o 20 desde cualquier IP, o 30 de una IP
  contra cualquier usuario) bloquean 15 minutos. Se aplica también al código 2FA.
- **Verificación en dos pasos (TOTP)** opcional para cada usuario desde *Mi cuenta*, con 10 códigos de recuperación.
  El administrador puede **exigirla** a quien quiera (*Usuarios → Editar → Exigir 2FA*) y restablecerla si alguien pierde el móvil.
- Sesión: caduca tras 8 horas sin actividad (configurable) y siempre a las 24 horas. Cookie `HttpOnly`, `SameSite=Lax`
  y `Secure` cuando se entra por HTTPS.
- Cabeceras de seguridad y política CSP estricta (sólo se ejecuta el JavaScript propio de la app), protección CSRF
  en todos los formularios y permisos por cliente en todas las vistas y exportaciones.

## Publicar en internet con Cloudflare Tunnel

Usa `docker-compose.cloudflare.yml` en lugar de `docker-compose.yml`. No hace falta abrir puertos en el router.

1. En Cloudflare Zero Trust: **Networks → Tunnels → Create a tunnel → Cloudflared**, ponle un nombre y copia el *token*.
2. En Portainer, crea el stack con `docker-compose.cloudflare.yml` y añade la variable de entorno `TUNNEL_TOKEN` con el token.
3. En el túnel, añade una ruta pública (*Public hostname*): `netvuln.tudominio.com` → tipo **HTTP** → URL **`netvuln:8080`**.
4. En NetVuln, **Ajustes → Seguridad y acceso → «A través de Cloudflare Tunnel»** y pon la URL pública en «URL pública de NetVuln».
5. Recomendado: activa el 2FA en tu cuenta de administrador y exígelo a los usuarios de clientes.

Con esa opción NetVuln usa la IP real del visitante (cabecera `CF-Connecting-IP`) para el límite de intentos y marca la
cookie como segura. No hace falta Cloudflare Access: el inicio de sesión lo gestiona NetVuln.
**No publiques además el puerto 8090 en el router**: ese acceso directo es sólo para tu red local.

## El campo «Producto CPE»

Es la clave del cruce: el nombre con el que el NVD identifica el sistema operativo/firmware, en formato `fabricante:producto`.
Ejemplos: `fortinet:fortios`, `mikrotik:routeros`, `cisco:ios_xe`, `juniper:junos`, `paloaltonetworks:pan-os`.
Para cámaras y equipos pequeños suele ser por familia de modelo (`hikvision:ds-2cd2x43g0_firmware`, `tp-link:archer_ax21_firmware`):
usa el botón **Buscar** del formulario: primero muestra los productos que tienen CVEs en tu base local (etiqueta «con CVEs»)
y después los del diccionario oficial del NVD.

**CPE de hardware (opcional):** algunas CVEs dicen «el firmware X *cuando corre en* el modelo Y». Si rellenas el CPE de hardware,
esas CVEs se confirman o descartan; si no, aparecen con la etiqueta **Revisar**.

## Formato CSV

Primera fila con estas columnas (sólo `nombre` es obligatoria; separador `;` o `,`):

```
cliente;nombre;tipo;fabricante;modelo;version;ip;url_gestion;ubicacion;numero_serie;cpe;cpe_hardware;notas
```

`tipo`: switch, ap, router, firewall, camara, nvr, servidor u otro. Descarga una plantilla desde *Importar CSV*.
Si marcas «actualizar existentes», volver a importar el mismo CSV con versiones nuevas actualiza los equipos.

## Limitaciones a tener en cuenta

- Depende de que el NVD haya **analizado** la CVE (asignado CPEs). Las CVEs recién publicadas pueden tardar días en tener
  esa información y hasta entonces no aparecen. Para equipos críticos, sigue también los avisos (PSIRT) del fabricante.
- El cruce es tan bueno como el CPE y la versión que pongas. Si el fabricante usa formatos raros de versión, revisa el rango en la ficha de la CVE.

## Desarrollo

```
pip install -r requirements.txt
python wsgi.py                 # http://localhost:8080
python -m tests.test_core      # pruebas con datos del NVD simulados
```
