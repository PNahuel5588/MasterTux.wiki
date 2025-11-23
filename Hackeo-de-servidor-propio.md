# Documentación completa del incidente de seguridad — Proxmox CT100 (Noviembre 2025)

---

## Índice
1. [Resumen del incidente](#resumen-del-incidente)  
2. [Cómo detectamos el acceso no autorizado](#cómo-detectamos-el-acceso-no-autorizado)  
   - 2.1 Evidencias iniciales  
   - 2.2 Cómo nos dimos cuenta: línea de tiempo y señales clave  
3. [Análisis del malware encontrado](#análisis-del-malware-encontrado)  
   - 3.1 Archivo malicioso `/usr/sshd`  
   - 3.2 Persistencia mediante cron  
   - 3.3 Comportamiento observado  
4. [Aislamiento y mitigación inicial](#aislamiento-y-mitigación-inicial)  
5. [Recuperación y extracción de datos de los discos](#recuperación-y-extracción-de-datos-de-los-discos)  
   - 5.1 Identificación del disco  
   - 5.2 Exploración de la estructura  
   - 5.3 Identificación de discos RAW de Proxmox  
   - 5.4 Montaje y extracción de datos  
6. [Limpieza, reinstalación y recomendaciones finales](#limpieza-reinstalación-y-recomendaciones-finales)  
7. [Apéndice A — Comandos ejecutados](#apéndice-a--comandos-ejecutados)  
8. [Apéndice B — Checklist de seguridad para futuros servidores](#apéndice-b--checklist-de-seguridad-para-futuros-servidores)

---

# 1. Resumen del incidente

El día **22 de noviembre de 2025**, se detectó actividad sospechosa en el contenedor **CT100** del servidor Proxmox.  
Tras una serie de verificaciones, se descubrió un binario malicioso ubicado en:

```
/usr/sshd
```

Este ejecutable estaba programado para iniciarse automáticamente mediante una entrada persistente en `cron`, incluso después de eliminarla, ya que se regeneraba.

La conclusión final fue:

> **El contenedor y el host Proxmox estaban comprometidos.**

Se procedió a **apagar el servidor**, **extraer los discos de datos**, y **analizar los discos desde un sistema limpio** para rescatar la información indispensable (películas, series, configuraciones) y preparar una reinstalación limpia.

---

# 2. Cómo detectamos el acceso no autorizado

## 2.1 Evidencias iniciales

Durante la investigación se encontraron las siguientes evidencias:

- Persistencia maliciosa mediante crontab:
  ```
  @reboot /usr/sshd > /dev/null 2>&1 & disown
  ```
  Esta línea se regeneraba automáticamente incluso luego de eliminarla.

- Archivo ejecutable sospechoso en `/usr/sshd`.

- Registros de intentos de acceso (`Failed password`) y accesos exitosos (`Accepted password`) desde IPs públicas no reconocidas.

- Uso anómalo de CPU en el host y procesos sshd con alto consumo.

- La crontab del root se reescribía sola, y `chattr +i` retornó errores o no se pudo aplicar.

---

## 2.2 Cómo nos dimos cuenta: línea de tiempo y señales clave

A continuación se documenta la secuencia de hallazgos y los indicadores que permitieron concluir que el servidor fue comprometido. Incluye ejemplos reales de logs y salidas de comandos obtenidos durante la investigación.

### Señales iniciales (comportamiento observable)

1. **Uso de CPU elevado en el host**  
   Durante las comprobaciones se observó carga muy alta en Proxmox que no se correspondía con procesos normales dentro de las CT/VM. Por ejemplo, `top -H` mostraba hilos `sshd` consumiendo gran porcentaje de CPU (dos hilos al ~92.9% cada uno), mientras que dentro de la CT los procesos mostraban valores bajos.

2. **Intentos de fuerza bruta contra SSH**  
   En la CT se encontraron muchos `Failed password` desde IPs externas, por ejemplo:
   ```
   2025-11-21T01:56:36.143037+00:00 CT100 sshd[1971892]: Failed password for invalid user xdp from 104.248.203.93 port 54462 ssh2
   2025-11-21T01:56:37.577343+00:00 CT100 sshd[1971894]: Failed password for invalid user amtf from 104.248.203.93 port 54476 ssh2
   ...
   ```

3. **Logins exitosos (Accepted password) en la CT y en el host**  
   Tras los intentos fallidos, se registraron accesos exitosos desde IPs no reconocidas:
   ```
   Accepted password for usuario from 104.248.203.93 port 49098 ssh2   (en la CT)
   ```
   En el host Proxmox también hubo entradas `Accepted password` para `root` desde múltiples IPs públicas, ejemplo (fragmento real):
   ```
   Sep 25 prox sshd-session[758310]: Accepted password for root from 186.122.0.13 port 20934 ssh2
   ...
   ```

4. **Presencia de archivos y cronjobs maliciosos**  
   Se halló el binario `/usr/sshd`:
   ```
   -rwxr-xr-x 1 root root 7224080 Nov 16 13:12 /usr/sshd
   ```
   `file /usr/sshd` devolvió:
   ```
   ELF 64-bit LSB executable ... Go BuildID=...
   ```
   Además, la crontab del root contenía:
   ```
   @reboot /usr/sshd > /dev/null 2>&1 & disown
   ```
   Y la línea se regeneraba tras su eliminación.

5. **Comportamiento de persistencia activo**  
   Cada vez que se borraba la línea del crontab, el atacante la reinsertaba. Intentos de fijarla como inmutable con `chattr +i` devolvían errores, lo que indicaba un mecanismo activo de restauración.

6. **Estructura del storage y discos de VM**  
   Al extraer el disco de datos y montarlo en un sistema limpio, se encontró la estructura típica de Proxmox (`images/`, `private/`, `dump/`) y los discos RAW de la VM con los datos multimedia (`images/100/vm-100-disk-0.raw`, etc.).

### Resumen de la cadena causal

- Los `Failed password` masivos indicaron intentos automáticos.
- Los `Accepted password` desde IPs externas y sesiones largas confirmaron accesos exitosos.
- Procesos `sshd` con alto uso de CPU en el host, sin correlato en las CT, apuntaron a actividad maliciosa que afectaba al hipervisor.
- El hallazgo de `/usr/sshd` y la entrada persistente en crontab fue la evidencia técnica definitiva de una backdoor instalada por el atacante.

---

# 3. Análisis del malware encontrado

## 3.1 Archivo malicioso `/usr/sshd`

Características:

- Binario ELF 64-bit, compilado con Go (BuildID presente).  
- Tamaño: ~7.2 MB (inusual para OpenSSH).  
- Propietario: root.  
- Fecha de creación/modificación coherente con los accesos en los logs.

Implicaciones:

- No pertenece al paquete OpenSSH.  
- Probablemente implementa funcionalidad de servidor SSH alternativo o backdoor.  
- Diseñado para persistir y ejecutarse en el arranque.

## 3.2 Persistencia mediante cron

Archivo detectado:

```
/var/spool/cron/crontabs/root
```

Contenido malicioso:

```
@reboot /usr/sshd > /dev/null 2>&1 & disown
```

Comportamiento:

- La entrada se reinsertaba automáticamente.
- Los intentos de proteger el archivo con `chattr` fallaban u obtenían errores.
- Esto indica que existe un proceso o script que monitoriza y restablece la persistencia.

## 3.3 Comportamiento observado

- El binario no siempre aparece como proceso con el nombre `sshd` visible en `ps`.  
- Es probable que el binario se ejecute con nombres variables o que utilice técnicas para ocultarse (modificación de cmdline/proc, rootkits, etc.).  
- No se detectaron puertos inusuales a simple vista; puede tratarse de reverse shell o conexiones que se activan bajo demanda.

---

# 4. Aislamiento y mitigación inicial

Medidas tomadas inmediatamente:

1. **Apagado del servidor Proxmox** (contención).  
2. **Extracción física de discos de datos** (para evitar que el malware siga actuando).  
3. **Conexión de los discos extraídos a un equipo limpio** para análisis y copia segura.  
4. **Montaje en modo lectura/escritura controlado** solo para extracción de datos no ejecutables.  

Razonamiento:

- Un sistema con root comprometido ya no es de confianza: reinstalar es la forma más segura.  
- Extraer y rescatar datos desde un sistema limpio evita arrastrar malware a la nueva instalación.

---

# 5. Recuperación y extracción de datos de los discos

## 5.1 Identificación del disco

Salida del sistema al conectar el disco a un PC limpio:

```
sdc
└─sdc1 ext4 1.4T /media/nahu/726758a4-...
```

## 5.2 Exploración de la estructura

Estructura encontrada:

- `dump/`  
- `images/`  
- `lost+found/`  
- `private/`  
- `snippets/`  
- `template/`

`images/100/` contenía los discos RAW de la VM.

## 5.3 Identificación de discos RAW de Proxmox

Listado:

```
-rw-r----- 1 root root 400G vm-100-disk-0.raw
-rw-r----- 1 root root 140G vm-100-disk-1.raw
```

Nota: Los `.raw` pueden ser archivos *sparse* (tamaño lógico > espacio real ocupado). `du` mostró 287 GB totales en `images/100`, lo que coincidía con el uso real en disco.

## 5.4 Montaje y extracción de datos

### Opción A — Montar con loop (si el raw contiene particiones estándar)

1. Crear loop device con particiones:
   ```bash
   sudo losetup -fP /ruta/vm-100-disk-0.raw
   losetup -a
   sudo fdisk -l /dev/loopX
   ```
2. Montar la partición detectada:
   ```bash
   sudo mkdir /mnt/disk0
   sudo mount /dev/loopXpY /mnt/disk0
   ```
3. Buscar y copiar los archivos:
   ```bash
   ls -la /mnt/disk0
   sudo rsync -av --progress /mnt/disk0/ruta/de/pelis /ruta/de/destino
   ```

### Opción B — Usar qemu-nbd (si fdisk no muestra particiones o es qcow2)
```bash
sudo apt install qemu-utils
sudo modprobe nbd max_part=8
sudo qemu-nbd -c /dev/nbd0 vm-100-disk-0.raw
sudo partprobe /dev/nbd0
sudo mount /dev/nbd0p1 /mnt/disk0
```

**Precauciones:**

- Montar en modo lectura si no se quiere alterar nada: `mount -o ro ...`  
- No ejecutar binarios desde la imagen montada.  
- Copiar solo los datos no ejecutables (películas, documentos, configuraciones en texto).

---

# 6. Limpieza, reinstalación y recomendaciones finales

## Recomendación principal

**Reinstalar Proxmox por completo en el host** y restaurar solo los datos confirmados limpios. No confiar en una limpieza parcial cuando el atacante obtuvo acceso root al hipervisor.

## Pasos sugeridos

1. Respaldar desde las imágenes montadas los datos que se necesitan (copiar a disco limpio).  
2. Reinstalar Proxmox desde una imagen oficial.  
3. Antes de volver a poner en producción: configurar firewall, fail2ban, claves SSH, y un método seguro de acceso (VPN/Tailscale/Cloudflare Tunnel).  
4. Restaurar VMs/CTs desde backups que se hayan verificado (no copiar binarios del sistema del host).  
5. Cambiar todas las contraseñas y regenerar claves SSH.  
6. Auditar logs de forma periódica y establecer monitoreo.

---

# 7. Apéndice A — Comandos ejecutados (resumen)

### Detección
```bash
ls -l /usr/sshd
file /usr/sshd
sha256sum /usr/sshd
grep -R "sshd" /etc/cron* /var/spool/cron
crontab -e
ps aux | grep -i sshd
ss -tulnp
journalctl -u ssh -u sshd | grep Accepted
```

### Extracción de discos
```bash
lsblk -f
du -h --max-depth=2 /media/...
losetup -fP /ruta/vm-100-disk-0.raw
fdisk -l /dev/loopX
mount /dev/loopXpY /mnt/recovery
rsync -av --progress /mnt/recovery/ruta /destino/seguro
```

---

# 8. Apéndice B — Checklist de seguridad para futuros servidores

## Acceso
- [ ] Prohibir login root por SSH (`PermitRootLogin no`)  
- [ ] Autenticación por clave pública (no password)  
- [ ] Fail2ban configurado y activo  
- [ ] Firewall con whitelist (UFW/iptables/pve-firewall)  
- [ ] Usar VPN/Tailscale/Cloudflare Tunnel para administrar Proxmox

## Proxmox y VMs
- [ ] Mantener Proxmox actualizado (patch management)  
- [ ] Backups periódicos y externos (no en el mismo host)  
- [ ] Restaurar VMs desde backups verificados  
- [ ] Monitoreo de procesos y puertos (ss/ps)  

## Monitoreo e integridad
- [ ] Habilitar alertas por actividad inusual del CPU  
- [ ] Integridad de archivos (AIDE/Tripwire)  
- [ ] Logs centralizados y retenidos fuera del host comprometido

---

# Anexos (evidencias reales usadas en la investigación)

### Crontab malicioso (real)
```
@reboot /usr/sshd > /dev/null 2>&1 & disown
```

### Fragmentos de logs (ejemplos reales)
```
2025-11-21T01:56:36.143037+00:00 CT100 sshd[1971892]: Failed password for invalid user xdp from 104.248.203.93 port 54462 ssh2
2025-11-16T13:05:38.883188+00:00 CT100 sshd[247453]: Accepted password for usuario from 151.241.154.243 port 58779 ssh2
Sep 25 prox sshd-session[758310]: Accepted password for root from 186.122.0.13 port 20934 ssh2
```

---

## Notas finales

- El documento está pensado para ser usado como registro de incidente, guía de recuperación y checklist operativo para la reinstalación y endurecimiento posterior.  
- Si querés, genero ahora el archivo `.md` listo para descargar con este contenido exacto.
