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
- **Cruce de versiones**: compara tu versión con los rangos afectados
  (`7.2.0 ≤ v < 7.2.7`, versiones exactas, formatos tipo `15.2(4)M3` o `21.2R3-S2`…).
- **KEV**: resalta las CVEs que CISA sabe que se están explotando.
- **Al actualizar** un equipo, escribe la versión nueva: las CVEs que ya no aplican pasan a «resueltas» al momento.
- **Aceptar riesgo** con un motivo (p. ej. «SSL-VPN desactivada») para que deje de contar como pendiente.
- **Avisos por email** cuando una sincronización encuentra CVEs nuevas que afectan a tus equipos (a partir de la gravedad que elijas; las KEV siempre).
  En *Clientes* eliges quién recibe los avisos de cada cliente (sólo los suyos); en *Ajustes*, «Recibir todos los avisos» recibe los de todos.
  Cada persona recibe un único email con todo lo que le toca.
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

> Si la publicas fuera de tu red, ponla detrás de un proxy inverso con HTTPS (Nginx Proxy Manager, Traefik…) o accede por VPN.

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
