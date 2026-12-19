#!/usr/bin/env bash
#
# instalar-zeus.sh: instala y compila Zeus-SitioChat en un VPS nuevo (Debian o Ubuntu).
#
#   ./instalar-zeus.sh              instala lo que falte, compila y prepara la configuracion en esta misma carpeta
#   ./instalar-zeus.sh ircd         igual, pero el servidor se instala en la carpeta ircd y este source queda solo
#                                   para compilar. Un nombre sin barras (ircd) se crea JUNTO a la carpeta del source
#                                   (hermana); con barras (./ircd, ../ircd, /srv/ircd, ~/ircd) se usa la ruta tal cual.
#   ./instalar-zeus.sh --dry-run    solo informa de lo que haria; no instala ni escribe nada
#   ./instalar-zeus.sh --jobs=N     procesos de compilacion en paralelo (por defecto, segun nucleos y memoria)
#   ./instalar-zeus.sh --sin-swap   no crea swap aunque falte memoria (se compila con 1 proceso)
#
# Que hace, en orden:
#   1. Comprueba el sistema (Debian/Ubuntu con apt).
#   2. Instala con apt (sudo) solo los paquetes que falten.
#   3. Busca Qpid Proton (libqpid-proton-cpp). Si no lo encuentra, lo compila desde el
#      qpid-proton-0.40.0.tar.gz que viene en el repo y lo instala en $HOME/zeus-deps (sin sudo).
#   4. Ejecuta ./configure y make (nucleo, modulos y traducciones).
#   5. Con carpeta de destino, copia ahi lo que necesita el servidor para funcionar: el binario Zeus,
#      modules/*.so y lang/*/zeus.mo (se actualizan cada vez), y GeoLite2-Country.mmdb y motd.txt (solo si
#      faltan). Despues, si no existen, crea zeus.yaml (copia de example.yaml con 3 cloak-keys aleatorias),
#      los certificados TLS y run-watch.sh, en el destino. Sin carpeta de destino, todo eso queda en el source.
# Antes de nada mide la memoria: cada proceso de compilacion llega a usar casi 1 GB. Si el equipo no
# tiene margen ni para uno (por ejemplo, un VPS de 1 GB), crea un fichero de swap /swapfile-zeus de
# 1 o 2 GB (no lo borra nunca; al final te dice como quitarlo) y reduce los procesos en paralelo.
# No arranca el servidor, no toca ficheros que ya existan (zeus.yaml, certificados, base de datos)
# (en el destino tampoco: solo se reemplazan el binario, los modulos y las traducciones) y no guarda ni
# muestra contrasenas. Ejecutalo como usuario normal, no como root.

set -u
ORIG_PWD=$(pwd)
cd "$(dirname "$(readlink -f "$0")")" || exit 1
AQUI=$(pwd)
DEST=""

DRY=0
NUCLEOS=$(nproc 2>/dev/null || echo 1)
JOBS=1
JOBS_FIJO=0
NO_SWAP=0
PREFIX="${ZEUS_DEPS:-$HOME/zeus-deps}"

for a in "$@"; do
	case "$a" in
		--dry-run) DRY=1 ;;
		--jobs=*) JOBS="${a#*=}"; JOBS_FIJO=1 ;;
		--sin-swap) NO_SWAP=1 ;;
		-h|--help) awk 'NR>1 && /^#/ {sub(/^# ?/,""); print; next} NR>1 {exit}' "$0"; exit 0 ;;
		-*) echo "Opcion desconocida: $a (usa --help)"; exit 2 ;;
		*) [ -z "$DEST" ] || { echo "Solo puedes indicar una carpeta de destino ($DEST y $a)"; exit 2; }
		   DEST="$a" ;;
	esac
done
if [ "$JOBS_FIJO" -eq 1 ]; then
	case "$JOBS" in ''|*[!0-9]*|0) echo "--jobs debe ser un numero mayor que 0"; exit 2 ;; esac
fi

# Carpeta de destino: sin argumento, todo queda en el source (como siempre).
if [ -z "$DEST" ]; then
	DEST="$AQUI"
else
	case "$DEST" in
		/*) ;;                                  # ruta absoluta
		*/*) DEST="$ORIG_PWD/$DEST" ;;          # relativa con barras: respecto a donde lo ejecutas
		*)  DEST="$(dirname "$AQUI")/$DEST" ;;  # nombre simple: carpeta hermana del source
	esac
	DEST=$(realpath -m "$DEST") || { echo "Ruta de destino no valida."; exit 2; }
	[ "$DEST" != "$AQUI" ] || DEST="$AQUI"
	case "$AQUI/" in "$DEST"/*) [ "$DEST" = "$AQUI" ] || { echo "El destino ($DEST) no puede contener la carpeta del source ($AQUI)."; exit 2; } ;; esac
	if [ "$DEST" != "$AQUI" ] && [ -e "$DEST" ] && [ ! -d "$DEST" ]; then echo "El destino $DEST existe y no es una carpeta."; exit 2; fi
fi

LOG="$AQUI/instalacion-$(date +%Y%m%d-%H%M%S).log"
if [ "$DRY" -eq 0 ]; then
	exec > >(tee -a "$LOG") 2>&1
fi

paso() { echo; echo "==> $*"; }
ok()   { echo "    [ok] $*"; }
info() { echo "    $*"; }
hacer() { # ejecuta, o solo lo muestra con --dry-run
	if [ "$DRY" -eq 1 ]; then echo "    (dry-run) $*"; return 0; fi
	"$@"
}
fallo() { echo; echo "ERROR: $*"; [ "$DRY" -eq 0 ] && echo "Registro: $LOG"; exit 1; }

[ "$DRY" -eq 1 ] && echo "MODO DRY-RUN: no se instala ni se escribe nada."
SUDO=""
[ "$(id -u)" -ne 0 ] && SUDO="sudo"
[ "$(id -u)" -eq 0 ] && echo "AVISO: estas ejecutando como root; es mejor un usuario normal (el servidor no necesita root)."

# ---------------------------------------------------------------- 1. sistema
paso "1/6 Comprobando el sistema"
[ -r /etc/os-release ] || fallo "No encuentro /etc/os-release."
# shellcheck disable=SC1091
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
	*" debian "*|*" ubuntu "*) ok "${PRETTY_NAME:-$ID} (apt)" ;;
	*)
		echo "    Este instalador solo sabe usar apt (Debian/Ubuntu). Sistema: ${PRETTY_NAME:-$ID}."
		echo "    Instala a mano los equivalentes de: compilador C++20, cmake, pkg-config, gettext, openssl,"
		echo "    y los paquetes de desarrollo de: openssl, sqlite3, maxminddb, mariadb, yaml-cpp, argon2, uuid y cyrus-sasl."
		exit 1 ;;
esac
[ -f configure ] && [ -f example.yaml ] && [ -d src ] || fallo "Ejecuta el script desde la carpeta del repositorio de Zeus."

# ---------------------------------------------------------------- recursos
paso "Recursos del equipo (memoria y disco)"
MEMINFO="${ZEUS_MEMINFO:-/proc/meminfo}"   # ZEUS_MEMINFO solo sirve para probar el script con otros valores
meminfo_mb() { awk -v k="$1:" '$1==k {print int($2/1024)}' "$MEMINFO"; }
MEM_TOTAL=$(meminfo_mb MemTotal); MEM_DISP=$(meminfo_mb MemAvailable)
SWAP_TOTAL=$(meminfo_mb SwapTotal); SWAP_LIBRE=$(meminfo_mb SwapFree)
MEM_TOTAL=${MEM_TOTAL:-0}; MEM_DISP=${MEM_DISP:-0}; SWAP_TOTAL=${SWAP_TOTAL:-0}; SWAP_LIBRE=${SWAP_LIBRE:-0}
RESERVA=150        # MB que se dejan al sistema
POR_PROCESO=1100   # MB por proceso de compilacion (medido: hasta ~1000 MB con los modulos mas pesados)
PRESUPUESTO=$(( MEM_DISP + SWAP_LIBRE - RESERVA ))
info "RAM: $MEM_TOTAL MB ($MEM_DISP MB libres) | swap: $SWAP_TOTAL MB ($SWAP_LIBRE MB libres) | nucleos: $NUCLEOS"
SWAP_ARCHIVO=/swapfile-zeus
SWAP_CREADA=0
if [ "$PRESUPUESTO" -lt "$POR_PROCESO" ]; then
	FALTA=$(( 2000 - PRESUPUESTO ))
	SWAP_MB=1024; [ "$FALTA" -gt 1024 ] && SWAP_MB=2048
	if [ "$NO_SWAP" -eq 1 ]; then
		echo "    AVISO: hay poca memoria para compilar y has elegido --sin-swap: el equipo puede quedarse sin memoria y colgarse."
	else
		info "no hay memoria para compilar con seguridad: se necesita swap (se crean $SWAP_MB MB en $SWAP_ARCHIVO)"
		LIBRE_RAIZ=$(df -Pm / | awk 'NR==2{print $4}')
		[ "${LIBRE_RAIZ:-0}" -ge $(( SWAP_MB + 1500 )) ] || fallo "No hay espacio para el swap: $LIBRE_RAIZ MB libres y hacen falta $(( SWAP_MB + 1500 )) MB. Libera disco o usa --sin-swap."
		if [ "$DRY" -eq 1 ]; then
			info "(dry-run) fallocate -l ${SWAP_MB}M $SWAP_ARCHIVO && mkswap && swapon"
			SWAP_CREADA=1
		else
			if [ "$(id -u)" -ne 0 ] && ! command -v sudo >/dev/null 2>&1; then
				fallo "Hace falta swap y no hay sudo. Como root: fallocate -l ${SWAP_MB}M $SWAP_ARCHIVO && chmod 600 $SWAP_ARCHIVO && mkswap $SWAP_ARCHIVO && swapon $SWAP_ARCHIVO"
			fi
			if [ -e "$SWAP_ARCHIVO" ]; then
				# ya existe de una ejecucion anterior: se reutiliza, nunca se sobrescribe
				$SUDO swapon "$SWAP_ARCHIVO" 2>/dev/null || swapon --show=NAME --noheadings | grep -q "^$SWAP_ARCHIVO$" || fallo "$SWAP_ARCHIVO ya existe y no se puede activar. Revisalo a mano (no lo toco)."
				SWAP_MB=$(( $(stat -c %s "$SWAP_ARCHIVO") / 1048576 ))
			else
				{ $SUDO fallocate -l "${SWAP_MB}M" "$SWAP_ARCHIVO" || $SUDO dd if=/dev/zero of="$SWAP_ARCHIVO" bs=1M count="$SWAP_MB" status=none; } || fallo "No se pudo crear $SWAP_ARCHIVO."
				$SUDO chmod 600 "$SWAP_ARCHIVO" && $SUDO mkswap "$SWAP_ARCHIVO" >/dev/null && $SUDO swapon "$SWAP_ARCHIVO" || fallo "No se pudo activar el swap en $SWAP_ARCHIVO."
			fi
			SWAP_CREADA=1
		fi
		PRESUPUESTO=$(( PRESUPUESTO + SWAP_MB ))
		ok "swap de $SWAP_MB MB preparado"
	fi
else
	ok "memoria suficiente para compilar"
fi
# Los procesos en paralelo se calculan solo con la RAM: el swap es una red de seguridad, no memoria para trabajar
RAM_UTIL=$(( MEM_DISP - RESERVA ))
if [ "$JOBS_FIJO" -eq 0 ]; then
	JOBS=$(( RAM_UTIL / POR_PROCESO ))
	[ "$JOBS" -gt "$NUCLEOS" ] && JOBS=$NUCLEOS
	[ "$JOBS" -gt 4 ] && JOBS=4
	[ "$JOBS" -lt 1 ] && JOBS=1
elif [ $(( JOBS * POR_PROCESO )) -gt "$RAM_UTIL" ]; then
	echo "    AVISO: --jobs=$JOBS necesita unos $(( JOBS * POR_PROCESO )) MB de RAM y hay $RAM_UTIL MB utiles: irá lento (swap) o puede quedarse sin memoria."
fi
DISCO=$(df -Pm "$AQUI" | awk 'NR==2{print $4}')
[ "${DISCO:-0}" -ge 2500 ] || fallo "Poco espacio en disco: $DISCO MB libres y hacen falta unos 2500 MB para compilar."
ok "disco: $DISCO MB libres | procesos de compilacion en paralelo: $JOBS"
info "source: $AQUI | servidor en: $DEST | dependencias locales: $PREFIX"

# ---------------------------------------------------------------- 2. paquetes
paso "2/6 Paquetes del sistema"
LIBDIR=""
PROTON_LOCAL=0
buscar_proton() {
	for d in "$PREFIX/lib" "$PREFIX/lib64" /usr/lib /usr/lib64 /usr/local/lib /usr/lib/x86_64-linux-gnu /usr/lib/aarch64-linux-gnu; do
		if ls "$d"/libqpid-proton-cpp.so* >/dev/null 2>&1; then LIBDIR="$d"; return 0; fi
	done
	return 1
}
PAQUETES="build-essential pkg-config git gettext openssl libssl-dev
libsqlite3-dev libmaxminddb-dev libmariadb-dev libmariadb-dev-compat libyaml-cpp-dev libargon2-dev"
# cmake, uuid y sasl solo hacen falta para compilar Proton
if buscar_proton; then COMPILAR_PROTON=0; else COMPILAR_PROTON=1; PAQUETES="$PAQUETES cmake uuid-dev libsasl2-dev"; fi
FALTAN=""
for p in $PAQUETES; do
	if dpkg -s "$p" >/dev/null 2>&1; then :; else FALTAN="$FALTAN $p"; fi
done
if [ -z "$FALTAN" ]; then
	ok "todos los paquetes estan instalados"
else
	info "faltan:$FALTAN"
	SUDO=""
	if [ "$(id -u)" -ne 0 ]; then
		command -v sudo >/dev/null 2>&1 || fallo "Faltan paquetes y no hay sudo. Como root: apt-get install -y$FALTAN"
		SUDO="sudo"
	fi
	if [ "$DRY" -eq 1 ]; then
		info "(dry-run) $SUDO apt-get update && $SUDO apt-get install -y$FALTAN"
	else
		$SUDO apt-get update || fallo "apt-get update fallo."
		# shellcheck disable=SC2086
		$SUDO apt-get install -y $FALTAN || fallo "No se pudieron instalar los paquetes."
		ok "paquetes instalados"
	fi
fi
COMANDOS="g++ make msgfmt openssl"
[ "$COMPILAR_PROTON" -eq 1 ] && COMANDOS="$COMANDOS cmake"
for c in $COMANDOS; do
	if command -v "$c" >/dev/null 2>&1; then :; else
		[ "$DRY" -eq 1 ] && info "(dry-run) todavia no esta '$c' (se instalaria en este paso)" || fallo "Falta el comando '$c' tras instalar los paquetes."
	fi
done

# ---------------------------------------------------------------- 3. Proton
paso "3/6 Qpid Proton (libqpid-proton-cpp)"
if buscar_proton; then
	ok "encontrado en $LIBDIR"
else
	TAR="$AQUI/qpid-proton-0.40.0.tar.gz"
	[ -f "$TAR" ] || fallo "No encuentro libqpid-proton-cpp ni $TAR para compilarlo."
	info "no esta instalado: se compila el qpid-proton-0.40.0.tar.gz del repo en $PREFIX (puede tardar varios minutos)"
	if [ "$DRY" -eq 0 ]; then
		TMP=$(mktemp -d) || fallo "No pude crear una carpeta temporal."
		tar -xzf "$TAR" -C "$TMP" || fallo "No se pudo descomprimir $TAR."
		cmake -S "$TMP/qpid-proton-0.40.0" -B "$TMP/build" \
			-DCMAKE_INSTALL_PREFIX="$PREFIX" -DCMAKE_BUILD_TYPE=RelWithDebInfo \
			-DBUILD_BINDINGS=cpp -DBUILD_EXAMPLES=OFF -DBUILD_TOOLS=OFF -DBUILD_TESTING=OFF \
			-DENABLE_WARNING_ERROR=OFF -DCMAKE_POLICY_VERSION_MINIMUM=3.5 || fallo "cmake de Proton fallo."
		cmake --build "$TMP/build" -j "$JOBS" || fallo "La compilacion de Proton fallo."
		cmake --install "$TMP/build" || fallo "La instalacion de Proton fallo."
		rm -rf "$TMP"
		buscar_proton || fallo "Proton se instalo pero no encuentro libqpid-proton-cpp.so en $PREFIX."
		ok "instalado en $LIBDIR"
	else
		info "(dry-run) se compilaria e instalaria en $PREFIX"
	fi
fi
case "$LIBDIR" in "$PREFIX"/*) PROTON_LOCAL=1 ;; esac
if [ "$PROTON_LOCAL" -eq 1 ] || { [ "$DRY" -eq 1 ] && [ -z "$LIBDIR" ]; }; then
	PROTON_LOCAL=1
	LIBDIR="${LIBDIR:-$PREFIX/lib}"
	export CPATH="$PREFIX/include${CPATH:+:$CPATH}"
	export LIBRARY_PATH="$LIBDIR${LIBRARY_PATH:+:$LIBRARY_PATH}"
	export LD_LIBRARY_PATH="$LIBDIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi

# ---------------------------------------------------------------- 4. compilar
paso "4/6 Compilando Zeus (nucleo, modulos y traducciones; tarda varios minutos)"
if [ "$DRY" -eq 1 ]; then
	info "(dry-run) ./configure && make MAKEARGS=-j$JOBS"
else
	./configure || fallo "./configure fallo."
	make MAKEARGS="-j$JOBS" || fallo "make fallo."
	[ -x ./Zeus ] || fallo "La compilacion termino pero no existe el binario ./Zeus."
	FUENTES=$(ls modules/*.cpp | wc -l)
	MODULOS=$(ls modules/*.so 2>/dev/null | wc -l)
	[ "$MODULOS" -eq "$FUENTES" ] || fallo "Se compilaron $MODULOS de $FUENTES modulos."
	for l in lang/*/; do [ -f "${l}zeus.mo" ] || fallo "Falta la traduccion ${l}zeus.mo."; done
	ok "Zeus y $MODULOS modulos compilados"
fi

# ---------------------------------------------------------------- 5. configuracion y certificados
paso "5/6 Instalacion en el destino, configuracion y certificados"
# Copia atomica (a un temporal y mv): reemplazar un binario o una libreria en uso es seguro.
poner() { # poner ORIGEN DESTINO MODO
	local tmp="$2.nuevo.$$"
	cp -p "$1" "$tmp" && chmod "$3" "$tmp" && mv -f "$tmp" "$2" || { rm -f "$tmp"; fallo "No pude copiar $1 a $2."; }
}
if [ "$DEST" != "$AQUI" ]; then
	if [ "$DRY" -eq 1 ]; then
		info "(dry-run) se instalaria en $DEST: Zeus, modules/*.so ($(ls modules/*.cpp | wc -l) modulos), lang/*/zeus.mo, y GeoLite2-Country.mmdb y motd.txt si faltan"
	else
		[ -e "$DEST/Zeus" ] && YA_HABIA=1 || YA_HABIA=0
		mkdir -p "$DEST/modules" || fallo "No pude crear $DEST."
		poner Zeus "$DEST/Zeus" 755
		for f in modules/*.so; do poner "$f" "$DEST/modules/$(basename "$f")" 755; done
		for l in lang/*/; do n=$(basename "$l"); mkdir -p "$DEST/lang/$n"; poner "${l}zeus.mo" "$DEST/lang/$n/zeus.mo" 644; done
		poner pass-oper.sh "$DEST/pass-oper.sh" 755
		for f in GeoLite2-Country.mmdb motd.txt; do [ -e "$DEST/$f" ] || cp -p "$f" "$DEST/$f" || fallo "No pude copiar $f."; done
		ok "servidor instalado en $DEST (binario, $(ls "$DEST"/modules/*.so | wc -l) modulos y traducciones)"
		[ "$YA_HABIA" -eq 1 ] && info "Era una actualizacion: tu configuracion no se ha tocado. Reinicia Zeus para usar la version nueva."
	fi
fi
# Zeus no arranca sin 3 claves secretas distintas para el cloak (80-1000 caracteres, con minusculas,
# mayusculas y numeros). Se generan al azar y se escriben solo en zeus.yaml: nunca se muestran ni se registran.
generar_clave() {
	local k
	while :; do
		k=$(openssl rand -base64 120 | tr -d '\n=+/' | cut -c1-100)
		if [[ "$k" =~ [a-z] && "$k" =~ [A-Z] && "$k" =~ [0-9] && ${#k} -ge 80 ]]; then printf '%s' "$k"; return; fi
	done
}
if [ -f "$DEST/zeus.yaml" ]; then
	ok "zeus.yaml ya existe (no se toca)"
	grep -q '^cloak-keys:' "$DEST/zeus.yaml" || echo "    AVISO: tu zeus.yaml no tiene 'cloak-keys' (3 claves secretas). Zeus no arrancara sin ellas."
elif [ "$DRY" -eq 1 ]; then
	info "(dry-run) se crearia zeus.yaml a partir de example.yaml, con 3 cloak-keys aleatorias"
else
	cp example.yaml "$DEST/zeus.yaml" && chmod 600 "$DEST/zeus.yaml" || fallo "No pude crear zeus.yaml en $DEST."
	{
		echo
		echo "# Claves secretas del cloak, generadas por instalar-zeus.sh. No las compartas ni las subas a git."
		echo "# Si las cambias, cambian los hosts cloakeados de todos los usuarios."
		echo "cloak-keys:"
		for _ in 1 2 3; do echo "  - $(generar_clave)"; done
	} >> "$DEST/zeus.yaml"
	ok "zeus.yaml creado a partir de example.yaml, con 3 cloak-keys aleatorias"
fi
if [ -f "$DEST/server.key" ] && [ -f "$DEST/server.pem" ]; then
	ok "certificado TLS ya existe (no se toca)"
else
	NOMBRE=$(hostname -f 2>/dev/null || hostname)
	if [ "$DRY" -eq 1 ]; then info "(dry-run) openssl req -x509 ... -keyout $DEST/server.key -out $DEST/server.pem"; else
		openssl req -x509 -newkey rsa:4096 -keyout "$DEST/server.key" -out "$DEST/server.pem" -days 365 -nodes -subj "/CN=$NOMBRE" 2>/dev/null
		chmod 600 "$DEST/server.key"
	fi
	[ "$DRY" -eq 0 ] && ok "certificado TLS autofirmado creado (365 dias, CN=$NOMBRE)"
fi
if [ -f "$DEST/dh.pem" ]; then
	ok "dh.pem ya existe (no se toca)"
else
	info "generando dh.pem (2048 bits, puede tardar un minuto)"
	if [ "$DRY" -eq 1 ]; then info "(dry-run) openssl dhparam -out $DEST/dh.pem 2048"; else openssl dhparam -out "$DEST/dh.pem" 2048 2>/dev/null; fi
	[ "$DRY" -eq 0 ] && ok "dh.pem creado"
fi

# ---------------------------------------------------------------- 6. arranque
paso "6/6 Script de arranque"
if [ -f "$DEST/run-watch.sh" ]; then
	ok "run-watch.sh ya existe (no se toca)"
else
	if [ "$DRY" -eq 1 ]; then
		info "(dry-run) se crearia $DEST/run-watch.sh"
	else
		{
			echo '#!/bin/bash'
			echo '# Arranca Zeus y lo relanza si se cae. Generado por instalar-zeus.sh'
			echo "cd \"$DEST\""
			[ "$PROTON_LOCAL" -eq 1 ] && echo "export LD_LIBRARY_PATH=\"$LIBDIR\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}\""
			echo 'while true; do'
			echo '  echo "=== START $(date +%H:%M:%S) ===" >> run.log'
			echo '  ./Zeus -f >> run.log 2>&1'
			echo '  echo "=== EXIT rc=$? $(date +%H:%M:%S) ===" >> run.log'
			echo '  sleep 3'
			echo 'done'
		} > "$DEST/run-watch.sh"
		chmod +x "$DEST/run-watch.sh"
		ok "run-watch.sh creado"
	fi
fi

echo
if [ "$DRY" -eq 1 ]; then
	echo "Fin del dry-run: no se ha cambiado nada."
	exit 0
fi
cat <<EOF
Instalacion terminada. Zeus NO esta arrancado.

Antes de arrancarlo, edita $DEST/zeus.yaml: serverName, network, hub, opers, links, listen,
las contrasenas (cgiirc y el resto) y los nicks de servicios. Las cloak-keys ya estan
generadas; no las compartas. Despues, para arrancarlo:

    cd $DEST
    nohup ./run-watch.sh >/dev/null 2>&1 &

Comprueba que escucha con: ss -ltn | grep -E ':(6667|6697|7900)'
y mira run.log si algo falla. El certificado TLS es autofirmado: cambialo por uno real si lo necesitas.
Registro de esta instalacion: $LOG
EOF
if [ "$SWAP_CREADA" -eq 1 ]; then
	cat <<EOF

Se ha usado el swap $SWAP_ARCHIVO ($SWAP_MB MB). Dejalo activo mientras compilas o arrancas Zeus en un equipo con poca RAM.
Se pierde al reiniciar; para dejarlo fijo anade a /etc/fstab la linea:  $SWAP_ARCHIVO none swap sw 0 0
Para quitarlo cuando ya no lo necesites (lo tienes que hacer tu):  sudo swapoff $SWAP_ARCHIVO && sudo rm $SWAP_ARCHIVO
EOF
fi
