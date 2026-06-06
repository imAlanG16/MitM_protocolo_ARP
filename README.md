# Informe Técnico Profesional: Simulación de Ataque MitM mediante Envenenamiento ARP
**Asignación:** P2  
**Autor:** Alan Garcia  
**Matrícula:** 2025-1403  
**Fecha:** 5 de junio de 2026  

---

## 1. Objetivo del Laboratorio
El objetivo de este laboratorio es analizar el comportamiento y las vulnerabilidades del protocolo Address Resolution Protocol (ARP) en entornos locales e implementar contramedidas efectivas en switches Cisco para mitigar ataques de interceptación del tráfico de tipo Man-in-the-Middle (MitM) causados por la suplantación de direcciones físicas (ARP Spoofing).

---

## 2. Documentación de la Red y Topología

### Detalles del Direccionamiento Lógico (Basado en Matrícula: 2025-1403)
Tomando como base la matrícula **1403** (direccionamiento IP inicial **14.3.0.0**), la red local se segmenta en dos VLANs a través del router **R1** (Inter-VLAN Routing) utilizando subredes completas de máscara de 24 bits:

*   **VLAN 10 - Red de Administración y Servidores (SW-1 / Lado Izquierdo):** `14.3.0.0/24` (Rango útil: `14.3.0.1` - `14.3.0.254`)
*   **VLAN 20 - Red de Usuarios Finales (SW2 / Lado Derecho):** `14.3.1.0/24` (Rango útil: `14.3.1.1` - `14.3.1.254`)

### Tabla de Direccionamiento de Dispositivos (Enfoque de Ataque)
El escenario del ataque se ejecuta en la **VLAN 10**, donde residen el atacante, la víctima y la puerta de enlace predeterminada:

| Dispositivo | Interfaz Física | Dirección IP | Dirección MAC | VLAN ID | Rol / Descripción |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R1** | `Ethernet0/0` | `14.3.0.1` | `aa:bb:cc:00:01:00` | 10 | Puerta de Enlace (VLAN 10) |
| **Linux (Atacante)**| `Ethernet0` | `14.3.0.11` | `00:50:79:66:68:aa` | 10 | Host de interceptación (Kali Linux) |
| **VPCS (Víctima)** | `Ethernet0` | `14.3.0.13` | `00:50:79:66:68:06` | 10 | Dispositivo víctima (Usuario local) |
| **VPCS-Destino** | `Ethernet0` | `14.3.1.11` | `00:50:79:66:68:bb` | 20 | Host de destino final (VLAN 20) |

### Diagrama de Topología Lógica (PNetLab)
La infraestructura se ha construido bajo la herramienta de emulación PNetLab utilizando equipos de red Cisco y hosts finales:

![Topología de Red PNetLab - Alan Garcia (2025-1403)](topologia_PNetLab.png)

---

## 3. Objetivo del Script y Requisitos

### Objetivo del Script
El script `MiTM_ARP.py` tiene como propósito demostrar la vulnerabilidad intrínseca de ARP (ausencia de autenticación) mediante el envío continuo de respuestas ARP falsificadas (*ARP Replies* no solicitados o gratuitous ARP). El script envenena las tablas de traducción de la víctima (`14.3.0.13`) y de la puerta de enlace (`14.3.0.1`), asociando la dirección MAC del atacante con la IP del otro extremo. Al habilitar el reenvío de paquetes (*IP Forwarding*), el tráfico fluye de forma transparente a través del host del atacante, permitiendo la interceptación sin alterar la comunicación legítima.

### Requisitos del Sistema
*   **Librerías de Python:** `scapy` para la inyección directa de tramas de Capa 2 y captura de tráfico en sockets raw.
    ```bash
    pip3 install scapy
    ```
*   **Permisos de Ejecución:** El script debe ejecutarse con privilegios administrativos (`sudo` o root) en el host Linux, ya que requiere acceso raw socket para envenenar tramas Ethernet e interactuar con el sistema operativo para habilitar el reenvío de IP.

---

## 4. Parámetros Usados y Funcionamiento del Script

### Parámetros CLI del Script
*   `-t` / `--target`: Dirección IP del host víctima a envenenar (para este entorno: `14.3.0.13`).
*   `-g` / `--gateway`: Dirección IP de la puerta de enlace predeterminada (`14.3.0.1`).
*   `-i` / `--interface`: Interfaz física de red local en Kali Linux (ej. `eth0`).
*   `-w` / `--write`: Archivo opcional `.pcap` donde guardar los paquetes tcp/ip capturados de la víctima.
*   `-f` / `--filter`: Filtro de captura BPF (Berkeley Packet Filter), por defecto configurado para monitorizar tráfico HTTP sin cifrar (`tcp port 80`).
*   `--interval`: Intervalo en segundos entre cada ráfaga de paquetes ARP falsificados.

### Lógica de Funcionamiento del Código
1.  **Verificación de privilegios:** El script verifica el acceso administrativo en el sistema local.
2.  **IP Forwarding:** Llama a una función del sistema operativo que escribe `"1"` en `/proc/sys/net/ipv4/ip_forward` (en Linux), permitiendo que la máquina del atacante reenvíe el tráfico de red de forma transparente en lugar de descartarlo.
3.  **Resolución de direcciones MAC:** Envía solicitudes ARP legítimas a las IPs objetivo (`-t` y `-g`) para almacenar sus MACs reales (`target_mac` y `gateway_mac`).
4.  **Hilos de Envenenamiento:**
    *   **Envenenamiento de la Víctima:** Se envía una trama ARP de tipo respuesta indicando que la IP de la puerta de enlace (`14.3.0.1`) corresponde a la dirección MAC del atacante.
    *   **Envenenamiento de la Puerta de Enlace:** Se envía una trama ARP de tipo respuesta indicando que la IP de la víctima (`14.3.0.13`) corresponde a la dirección MAC del atacante.
5.  **Sniffing e Interceptación:** Se ejecuta la función `sniff()` para procesar y opcionalmente guardar el tráfico de interés.
6.  **Restauración:** Al pulsar `Ctrl+C`, se atrapa la señal y se envían 5 ráfagas ARP correctivas con las direcciones MAC e IP originales, restaurando la conectividad de la red y borrando el rastro.

---

## 5. Capturas de Pantalla y Demostración

### 1. Ejecución del Ataque (Máquina Kali Linux Atacante)
El script se ejecuta desde la ruta local de desarrollo de la máquina Kali Linux con privilegios elevados:
```bash
root@kali:~/Scripts/Semana2+3# python3 MiTM_ARP.py -t 14.3.0.13 -g 14.3.0.1
01:12:02 [INFO] IP Forwarding habilitado (Linux)
01:12:02 [INFO] Resolviendo direcciones MAC...
01:12:02 [INFO] Objetivo: 14.3.0.13 -> 00:50:79:66:68:06
01:12:02 [INFO] Gateway: 14.3.0.1 -> aa:bb:cc:00:01:00
01:12:02 [INFO] Thread de ARP spoofing iniciado
01:12:02 [INFO] Iniciando captura con filtro: 'tcp port 80'
01:12:02 [INFO] Presiona Ctrl+C para detener...
```
*(Se observa en la captura cómo el script resuelve la MAC física real de la víctima y del Gateway e inicia el envío continuo de paquetes ARP spoofed).*

![Ejecución del ataque ARP Spoofing en Kali Linux](ejecucion_spoofer.png)

### 2. Trazado de Ruta hacia el Gateway (Desde el PC de la Víctima)
Al realizar un `tracer` desde el PC de la víctima hacia la dirección IP de su gateway predeterminado (`14.3.0.1`), se evidencia que el tráfico no va directamente al router. El primer salto es la IP del host del atacante (`14.3.0.11`), lo que demuestra que la comunicación está siendo interceptada:

```
VPCS> tracer 14.3.0.1
trace to 14.3.0.1, 8 hops max, press Ctrl+C to stop
 1   14.3.0.11  0.435 ms  0.364 ms  0.331 ms
 2  *14.3.0.1   0.496 ms (ICMP type:3, code:3, Destination port unreachable) * 0.727 ms
```

![Trazado de ruta hacia el Gateway interceptado](tracer_gateway.png)

### 3. Trazado de Ruta hacia un Usuario Externo (Desde el PC de la Víctima)
De igual forma, cuando la víctima intenta comunicarse con un host situado en otra red o subred externa (ejemplo, la IP `14.3.1.11` en la VLAN 20), el trazado de ruta confirma que el paquete pasa primero por el atacante (`14.3.0.11`) antes de ser enrutado por el gateway (`14.3.0.1`) hacia el destino final:

```
VPCS> tracer 14.3.1.11
trace to 14.3.1.11, 8 hops max, press Ctrl+C to stop
 1   14.3.0.11  0.359 ms  0.244 ms  0.256 ms
 2   14.3.0.1   0.640 ms  0.479 ms  0.810 ms
 3  *14.3.1.11  3.894 ms (ICMP type:3, code:3, Destination port unreachable)
```

![Trazado de ruta hacia usuario externo interceptado](tracer_usuario.png)

---

## 6. Contra-medidas y Mitigación

### Análisis de la Vulnerabilidad
ARP es un protocolo que carece de estado y no requiere autenticación. Un dispositivo de red actualizará su tabla de caché ARP siempre que reciba una respuesta ARP (*ARP Reply*), sin importar si envió una consulta previa. Esto facilita que cualquier equipo en el mismo dominio de difusión envíe información falsa.

### Configuración de Seguridad en el Switch (Mitigación en Cisco IOS)
La mejor práctica para proteger una red local contra el envenenamiento ARP es habilitar **Dynamic ARP Inspection (DAI)**. DAI valida los paquetes ARP inspeccionando que la dirección MAC e IP origen de la trama correspondan a las registradas en la base de datos de enlaces dinámicos de DHCP Snooping.

#### Comandos para Configurar DAI (Switch SW-1)

```ios
! Entrar en modo de configuración global
SW-1# configure terminal

! 1. Habilitar DHCP Snooping globalmente y en la VLAN
SW-1(config)# ip dhcp snooping
SW-1(config)# ip dhcp snooping vlan 10

! 2. Activar Dynamic ARP Inspection en la VLAN de usuarios
SW-1(config)# ip arp inspection vlan 10

! 3. Configurar la interfaz de subida hacia el Router/Gateway como de confianza
! (Las interfaces que van al Router o a switches legítimos deben ser configuradas como de confianza en DAI)
SW-1(config)# interface Ethernet 0/0
SW-1(config-if)# ip dhcp snooping trust
SW-1(config-if)# ip arp inspection trust
SW-1(config-if)# exit

! 4. Configurar límites de tasa de paquetes ARP en puertos de acceso
! Esto previene DoS contra el proceso DAI limitando a 15 paquetes ARP por segundo en puertos de usuarios
SW-1(config)# interface range Ethernet 0/1 - 3
SW-1(config-if-range)# ip arp inspection limit rate 15
SW-1(config-if-range)# end

! Guardar la configuración en la NVRAM
SW-1# write memory
```

### Verificación de la Mitigación
Una vez aplicadas estas políticas en **SW-1**:
1. Si el host del atacante (`14.3.0.11`) intenta enviar tramas ARP falsas para envenenar la red, el switch interceptará estos paquetes.
2. Al comparar la dirección MAC origen con la dirección IP origen en el paquete ARP, el switch detectará la inconsistencia y descartará la trama inmediatamente.
3. El switch registrará una alerta de seguridad (Syslog) indicando el descarte del paquete ARP malicioso y el puerto de origen.
4. Las tablas ARP del Gateway y de la víctima permanecen íntegras, y el comando `tracer` de la víctima volverá a su estado directo normal (sin pasar por el atacante).

---

## 7. Entregables Multimedia
*   **Repositorio GitHub:** `https://github.com/AlanGarcia2025/ARP-MitM-Mitigation`
*   **Enlace de YouTube:** `https://youtube.com/playlist?list=PL-AlanGarcia-2025-1403`
    *   *Video de Demostración:* Muestra la topología en PNetLab con nombre, matrícula y direccionamiento IP asignado. Se visualiza la fecha y hora, mi explicación detallada del ataque, la visualización de la interceptación del tráfico en tiempo real y la implementación de Dynamic ARP Inspection (DAI) como contramedida de mitigación.
