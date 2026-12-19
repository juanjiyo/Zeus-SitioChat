### Welcome to the Zeus IRC Daemon [Visit us!](http://zeusircd.net)

~~~
 ZeusIRCD is an IRC Daemon writed in C++ Lang with
 support to use SQLite3 & MySQL API Engine and Multi-Lingual
 and an advanced asyncronous engine boost based. Try it !!!
~~~

## Zeus-SitioChat

Copia de ZeusIRCd mantenida para la red SitioChat. Sobre el ZeusIRCd original añade, entre otras cosas:

- Servicios en el propio servidor: NiCK, CReG, ChanFix, ClonesServ y MemoServ.
- Comandos `SILENCE`, `WATCH` (con la opción `A` de ausente) e `ISON`, para que `/notify` funcione en mIRC, KVIrc y HexChat.
- Modos de usuario: `+I` (oculta el tiempo de inactividad en el whois), `+W` (avisa de quién te hace whois, solo IRCops) y `+n` (oculta tus canales en el whois). Los IRCops siempre ven el idle y los canales.
- IRCv3: `account-tag` y `cap-notify`, además de las capacidades que ya traía.

## Instalación en un VPS nuevo (Debian o Ubuntu)

1. Descarga el código y entra en la carpeta:

   ```
   git clone https://github.com/juanjiyo/Zeus-SitioChat.git
   cd Zeus-SitioChat
   ```

   (El repositorio es privado: necesitas haber iniciado sesión, por ejemplo con `gh auth login`.)

2. Ejecuta el instalador como usuario normal, no como root:

   ```
   ./instalar-zeus.sh ircd
   ```

   Así el código fuente queda en `Zeus-SitioChat` (solo sirve para compilar) y el servidor se instala en una carpeta aparte, `ircd`, con lo mínimo para funcionar: el binario `Zeus`, `modules/`, `lang/`, `zeus.yaml`, los certificados, `GeoLite2-Country.mmdb`, `motd.txt` y `run-watch.sh`. Un nombre sin barras (`ircd`) se crea junto a la carpeta del source (por ejemplo `~/ircd`); con barras (`./ircd`, `../ircd`, `/srv/ircd`) se usa esa ruta. Si no indicas ninguna carpeta (`./instalar-zeus.sh`), todo queda dentro del source, como antes. El destino no puede ser una carpeta que contenga al source.

   Con `./instalar-zeus.sh ircd --dry-run` solo muestra lo que haría, sin instalar ni escribir nada. Con `--jobs=N` eliges cuántos procesos usa al compilar (por defecto, como máximo 2).

   El script instala con `apt` (pide la contraseña de `sudo`) solo los paquetes que falten, compila Qpid Proton si no lo encuentra (se instala en `~/zeus-deps`, sin `sudo`), ejecuta `./configure` y `make`, y crea lo que no exista: `zeus.yaml` (copia de `example.yaml` con tres `cloak-keys` aleatorias), el certificado TLS autofirmado, `dh.pem` y `run-watch.sh`. No pisa ningún fichero que ya esté. La primera compilación tarda varios minutos. Deja un registro en `instalacion-FECHA.log`.

   Antes de compilar mide la memoria y el disco. Cada proceso de compilación llega a usar casi 1 GB de RAM, así que en un VPS pequeño (por ejemplo 1 GB de RAM y 1 núcleo) compila con un solo proceso y, si no hay margen, crea un fichero de swap de 1 o 2 GB en `/swapfile-zeus` (necesita `sudo`; nunca lo borra y al final te explica cómo quitarlo). Con `--sin-swap` no lo crea. Hacen falta unos 2,5 GB de disco libres. Con 1 GB de RAM y 1 vCore la compilación completa es lenta; tarda bastante más que en un servidor de 2 núcleos.

3. Edita `ircd/zeus.yaml` antes de arrancar (o `zeus.yaml` si no usaste carpeta de destino). Como mínimo cambia:

   - `serverName`, `network` y `hub`.
   - La contraseña del oper de ejemplo (`opers`). Se guarda como hash Argon2id. Genéralo con `./pass-oper.sh` (está en el source y, con carpeta de destino, también en `ircd`): te pide la contraseña sin mostrarla y te da la línea `pass: '...'` lista para pegar. Con `./pass-oper.sh --poner TuNick` la escribe él mismo en el `pass:` de ese oper de `zeus.yaml` (el oper debe existir ya en `opers:`), sin mostrar el hash. A mano, `./Zeus -p tu_clave` también lo calcula, pero hay que lanzarlo desde una carpeta que **no** sea la del servidor, porque al terminar borra `zeus.pid` de donde se lanza. El formato antiguo (SHA-256 sin sal) sigue funcionando, pero es más débil.
   - La contraseña de `cgiirc` y la de cada servidor en `links`.
   - `database`: el ejemplo usa MySQL con usuario `root`; para un solo servidor puedes usar `type: sqlite3` y `cluster: false`.
   - `listen` y `listen6`: las IPs y puertos en los que escuchará.
   - Los nicks de los servicios (`nickserv`, `chanserv`, `hostserv`, `operserv`).
   - No cambies ni compartas las `cloak-keys` del final del fichero: son secretas, Zeus no arranca sin ellas y, si las cambias, cambian los hosts cloakeados de todos los usuarios.

4. Arranca el servidor:

   ```
   cd ~/ircd
   nohup ./run-watch.sh >/dev/null 2>&1 &
   ```

   `run-watch.sh` lo vuelve a lanzar solo si se cae. Para reiniciarlo basta con `pkill -x Zeus`. Para pararlo del todo, primero termina el `run-watch.sh` y luego `Zeus`.

5. Comprueba que escucha y revisa `run.log` si algo falla:

   ```
   ss -ltn | grep -E ':(6667|6697)'
   tail run.log
   ```

   Debe terminar con `Loaded 54 modules.`

El certificado que crea el instalador es autofirmado: cámbialo por uno real si tu red lo necesita.

## Actualizar

```
git pull
make clean
./instalar-zeus.sh ircd
```

El `make clean` es necesario porque el Makefile no vigila los ficheros `.h`: si cambia alguno y no limpias, quedan objetos viejos que no coinciden. El instalador no toca `zeus.yaml`, los certificados, la base de datos ni el `motd.txt` de `ircd`: solo reemplaza el binario, los módulos y las traducciones. Con Zeus en marcha la copia es segura; para usar la versión nueva, reinícialo con `pkill -x Zeus` (`run-watch.sh` lo relanza).

## Otras distribuciones

`instalar-zeus.sh` solo usa `apt`. En otros sistemas instala a mano un compilador con C++20, `cmake`, `pkg-config`, `gettext` y `openssl`, y los paquetes de desarrollo de OpenSSL, SQLite3, maxminddb, MariaDB, yaml-cpp, argon2, uuid y cyrus-sasl. Después compila Qpid Proton (`qpid-proton-0.40.0.tar.gz`, incluido) y ejecuta `./configure` y `make`. Copia `example.yaml` a `zeus.yaml` y añade al final `cloak-keys:` con tres claves distintas, de 80 a 1000 caracteres y con minúsculas, mayúsculas y números (por ejemplo, el resultado de `openssl rand -base64 120 | tr -d '\n=+/' | cut -c1-100`, repetido tres veces). Sin ellas Zeus no arranca.

La guía de instalación del proyecto original: [Click Here](https://github.com/Pryancito/zeusircd/wiki/INSTALLATION-GUIDE)

### Acknowledgment

- [blacknode](https://github.com/blacknode/)
- [Pryancito](https://github.com/Pryancito/)
- [Zoltan](https://github.com/zoltyvigo/)
- [Damon](https://github.com/D4M0N1979/)
- PaCMaN
