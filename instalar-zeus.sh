#!/usr/bin/env bash
#
# instalar-zeus.sh: instala y compila Zeus-SitioChat en un VPS nuevo (Debian o Ubuntu).
#
#   ./instalar-zeus.sh              instala lo que falte, compila y prepara la configuracion
#   ./instalar-zeus.sh --dry-run    solo informa de lo que haria; no instala ni escribe nada
#   ./instalar-zeus.sh --jobs=N     procesos de compilacion en paralelo (por defecto min(nucleos, 2))
#
# Que hace, en orden:
#   1. Comprueba el sistema (Debian/Ubuntu con apt).
#   2. Instala con apt (sudo) solo los paquetes que falten.
#   3. Busca Qpid Proton (libqpid-proton-cpp). Si no lo encuentra, lo compila desde el
#      qpid-proton-0.40.0.tar.gz que viene en el repo y lo instala en $HOME/zeus-deps (sin sudo).
#   4. Ejecuta ./configure y make (nucleo, modulos y traducciones).
#   5. Si no existen, crea zeus.yaml (copia de example.yaml con 3 cloak-keys aleatorias), los
#      certificados TLS y run-watch.sh.
# No arranca el servidor, no toca ficheros que ya existan (zeus.yaml, certificados, base de datos)
# y no guarda ni muestra contrasenas. Ejecutalo como usuario normal, no como root.

set -u
cd "$(dirname "$(readlink -f "$0")")" || exit 1
AQUI=$(pwd)

DRY=0
JOBS=$(nproc 2>/dev/null || echo 1)
[ "$JOBS" -gt 2 ] && JOBS=2
PREFIX="${ZEUS_DEPS:-$HOME/zeus-deps}"

for a in "$@"; do
	case "$a" in
		--dry-run) DRY=1 ;;
		--jobs=*) JOBS="${a#*=}" ;;
		-h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
		*) echo "Opcion desconocida: $a (usa --help)"; exit 2 ;;
	esac
done
case "$JOBS" in ''|*[!0-9]*|0) echo "--jobs debe ser un numero mayor que 0"; exit 2 ;; esac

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
info "carpeta: $AQUI | compilacion en paralelo: $JOBS | dependencias locales: $PREFIX"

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
paso "5/6 Configuracion y certificados"
# Zeus no arranca sin 3 claves secretas distintas para el cloak (80-1000 caracteres, con minusculas,
# mayusculas y numeros). Se generan al azar y se escriben solo en zeus.yaml: nunca se muestran ni se registran.
generar_clave() {
	local k
	while :; do
		k=$(openssl rand -base64 120 | tr -d '\n=+/' | cut -c1-100)
		if [[ "$k" =~ [a-z] && "$k" =~ [A-Z] && "$k" =~ [0-9] && ${#k} -ge 80 ]]; then printf '%s' "$k"; return; fi
	done
}
if [ -f zeus.yaml ]; then
	ok "zeus.yaml ya existe (no se toca)"
	grep -q '^cloak-keys:' zeus.yaml || echo "    AVISO: tu zeus.yaml no tiene 'cloak-keys' (3 claves secretas). Zeus no arrancara sin ellas."
elif [ "$DRY" -eq 1 ]; then
	info "(dry-run) se crearia zeus.yaml a partir de example.yaml, con 3 cloak-keys aleatorias"
else
	cp example.yaml zeus.yaml && chmod 600 zeus.yaml || fallo "No pude crear zeus.yaml."
	{
		echo
		echo "# Claves secretas del cloak, generadas por instalar-zeus.sh. No las compartas ni las subas a git."
		echo "# Si las cambias, cambian los hosts cloakeados de todos los usuarios."
		echo "cloak-keys:"
		for _ in 1 2 3; do echo "  - $(generar_clave)"; done
	} >> zeus.yaml
	ok "zeus.yaml creado a partir de example.yaml, con 3 cloak-keys aleatorias"
fi
if [ -f server.key ] && [ -f server.pem ]; then
	ok "certificado TLS ya existe (no se toca)"
else
	NOMBRE=$(hostname -f 2>/dev/null || hostname)
	hacer openssl req -x509 -newkey rsa:4096 -keyout server.key -out server.pem -days 365 -nodes -subj "/CN=$NOMBRE" 2>/dev/null
	hacer chmod 600 server.key
	[ "$DRY" -eq 0 ] && ok "certificado TLS autofirmado creado (365 dias, CN=$NOMBRE)"
fi
if [ -f dh.pem ]; then
	ok "dh.pem ya existe (no se toca)"
else
	info "generando dh.pem (2048 bits, puede tardar un minuto)"
	hacer openssl dhparam -out dh.pem 2048 2>/dev/null
	[ "$DRY" -eq 0 ] && ok "dh.pem creado"
fi

# ---------------------------------------------------------------- 6. arranque
paso "6/6 Script de arranque"
if [ -f run-watch.sh ]; then
	ok "run-watch.sh ya existe (no se toca)"
else
	if [ "$DRY" -eq 1 ]; then
		info "(dry-run) se crearia run-watch.sh"
	else
		{
			echo '#!/bin/bash'
			echo '# Arranca Zeus y lo relanza si se cae. Generado por instalar-zeus.sh'
			echo "cd \"$AQUI\""
			[ "$PROTON_LOCAL" -eq 1 ] && echo "export LD_LIBRARY_PATH=\"$LIBDIR\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}\""
			echo 'while true; do'
			echo '  echo "=== START $(date +%H:%M:%S) ===" >> run.log'
			echo '  ./Zeus -f >> run.log 2>&1'
			echo '  echo "=== EXIT rc=$? $(date +%H:%M:%S) ===" >> run.log'
			echo '  sleep 3'
			echo 'done'
		} > run-watch.sh
		chmod +x run-watch.sh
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

Antes de arrancarlo, edita zeus.yaml: serverName, network, hub, opers, links, listen,
las contrasenas (cgiirc y el resto) y los nicks de servicios. Las cloak-keys ya estan
generadas; no las compartas. Despues, para arrancarlo:

    cd $AQUI
    nohup ./run-watch.sh >/dev/null 2>&1 &

Comprueba que escucha con: ss -ltn | grep -E ':(6667|6697|7900)'
y mira run.log si algo falla. El certificado TLS es autofirmado: cambialo por uno real si lo necesitas.
Registro de esta instalacion: $LOG
EOF
