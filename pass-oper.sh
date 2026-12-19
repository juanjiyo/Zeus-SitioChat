#!/bin/bash
# Genera el hash (Argon2id) de la contrasena de un oper para ponerlo en zeus.yaml.
# No guarda nada ni deja la contrasena en el historial. Se ejecuta desde una carpeta temporal
# porque Zeus, al terminar con -p, borra zeus.pid de la carpeta donde se lanza.
#
#   ./pass-oper.sh              busca el binario Zeus solo
#   ZEUS=/ruta/a/Zeus ./pass-oper.sh
#
# Si Qpid Proton esta en $HOME/zeus-deps (o en $ZEUS_DEPS) se usa automaticamente.

AQUI=$(dirname "$(readlink -f "$0")")
if [ -z "${ZEUS:-}" ]; then
	for c in "$AQUI/Zeus" "$AQUI/../ircd/Zeus" "$HOME/ircd/Zeus" "$HOME/zeusircd/Zeus"; do
		[ -x "$c" ] && { ZEUS=$(readlink -f "$c"); break; }
	done
fi
[ -n "${ZEUS:-}" ] && [ -x "$ZEUS" ] || { echo "No encuentro el binario Zeus. Indicalo asi: ZEUS=/ruta/a/Zeus $0"; exit 1; }

DEPS="${ZEUS_DEPS:-$HOME/zeus-deps}"
[ -d "$DEPS/lib" ] && export LD_LIBRARY_PATH="$DEPS/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

read -rsp "Contrasena del oper: " P; echo
read -rsp "Repitela: " P2; echo
[ -n "$P" ] || { echo "La contrasena esta vacia."; exit 1; }
[ "$P" = "$P2" ] || { echo "No coinciden."; exit 1; }

D=$(mktemp -d) || exit 1
cd "$D" || exit 1
H=$("$ZEUS" -p "$P" 2>/dev/null | sed -n 's/^.* crypted: //p')
cd / && rm -rf "$D"
unset P P2

case "$H" in
	'$argon2id$'*) ;;
	*) echo "No se pudo generar el hash (usado: $ZEUS)."; exit 1 ;;
esac

echo
echo "Pega esto en zeus.yaml, en opers:, y reinicia Zeus (pkill -x Zeus):"
echo
echo "    pass: '$H'"
echo
