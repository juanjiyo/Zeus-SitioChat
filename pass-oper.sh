#!/bin/bash
# Genera el hash (Argon2id) de la contrasena de un oper para ponerlo en zeus.yaml.
# No guarda nada ni deja la contrasena en el historial. Se ejecuta desde una carpeta temporal
# porque Zeus, al terminar con -p, borra zeus.pid de la carpeta donde se lanza.
#
#   ./pass-oper.sh                    busca el binario Zeus solo y te da la linea pass: para pegar
#   ./pass-oper.sh --poner TuNick     escribe el hash directamente en el pass: de ese oper en zeus.yaml
#                                     (no lo muestra; no hace falta copiar nada). El oper ya debe existir en opers:
#   ZEUS=/ruta/a/Zeus ./pass-oper.sh  indica el binario a mano
#   YAML=/ruta/zeus.yaml ./pass-oper.sh --poner TuNick   indica el zeus.yaml a mano
#
# Si Qpid Proton esta en $HOME/zeus-deps (o en $ZEUS_DEPS) se usa automaticamente.

AQUI=$(dirname "$(readlink -f "$0")")
NICK=""
case "${1:-}" in
	--poner) NICK="${2:-}"; [ -n "$NICK" ] || { echo "Uso: $0 --poner TuNick"; exit 2; } ;;
	"") ;;
	*) echo "Opcion desconocida: $1 (usa: $0 [--poner TuNick])"; exit 2 ;;
esac

if [ -z "${ZEUS:-}" ]; then
	for c in "$AQUI/Zeus" "$AQUI/../ircd/Zeus" "$HOME/ircd/Zeus" "$HOME/zeusircd/Zeus"; do
		[ -x "$c" ] && { ZEUS=$(readlink -f "$c"); break; }
	done
fi
[ -n "${ZEUS:-}" ] && [ -x "$ZEUS" ] || { echo "No encuentro el binario Zeus. Indicalo asi: ZEUS=/ruta/a/Zeus $0"; exit 1; }

DEPS="${ZEUS_DEPS:-$HOME/zeus-deps}"
[ -d "$DEPS/lib" ] && export LD_LIBRARY_PATH="$DEPS/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# Con --poner se localiza zeus.yaml antes de pedir la contrasena, para no pedirla en balde.
if [ -n "$NICK" ] && [ -z "${YAML:-}" ]; then
	for c in "$(dirname "$ZEUS")/zeus.yaml" "$AQUI/zeus.yaml" "$HOME/ircd/zeus.yaml" "$HOME/zeusircd/zeus.yaml"; do
		[ -f "$c" ] && { YAML="$c"; break; }
	done
fi
if [ -n "$NICK" ]; then
	[ -n "${YAML:-}" ] && [ -w "$YAML" ] || { echo "No encuentro un zeus.yaml escribible. Indicalo asi: YAML=/ruta/zeus.yaml $0 --poner $NICK"; exit 1; }
	command -v python3 >/dev/null 2>&1 || { echo "Hace falta python3 para --poner."; exit 1; }
fi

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

if [ -z "$NICK" ]; then
	echo
	echo "Pega esto en zeus.yaml, en opers:, y reinicia Zeus (pkill -x Zeus):"
	echo
	echo "    pass: '$H'"
	echo
	exit 0
fi

# --poner: edita zeus.yaml en el sitio (fichero temporal + mv; no deja copias). El hash no se muestra.
HASH="$H" NICK="$NICK" YAML="$YAML" python3 -c '
import os, re, sys, tempfile
path, nick, h = os.environ["YAML"], os.environ["NICK"], os.environ["HASH"]
lines = open(path, encoding="utf-8").read().split("\n")
start = next((i for i, l in enumerate(lines) if re.match(r"^opers:\s*(#.*)?$", l)), None)
if start is None:
    sys.exit("zeus.yaml no tiene la seccion opers:")
end = next((i for i in range(start + 1, len(lines)) if lines[i] and lines[i][0] not in " \t#-"), len(lines))
pat = re.compile(r"^(\s*)-\s*nick:\s*[\x27\"]?" + re.escape(nick) + r"[\x27\"]?\s*(#.*)?$")
idx = next((i for i in range(start + 1, end) if pat.match(lines[i])), None)
if idx is None:
    sys.exit("No hay ningun oper con nick %r en opers:. Anadelo primero (nick:) y repite." % nick)
indent = len(pat.match(lines[idx]).group(1))
fin = end
for j in range(idx + 1, end):
    if re.match(r"^\s{%d}-\s" % indent, lines[j]):
        fin = j
        break
nueva = " " * (indent + 2) + "pass: \x27" + h + "\x27"
for j in range(idx + 1, fin):
    if re.match(r"^\s+pass:", lines[j]):
        lines[j] = nueva
        break
else:
    lines.insert(idx + 1, nueva)
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".zeus.yaml.")
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))
os.chmod(tmp, os.stat(path).st_mode & 0o7777)
os.replace(tmp, path)
' || exit 1
unset H HASH
echo "Hecho: la contrasena del oper '$NICK' esta en $YAML."
echo "Reinicia Zeus para que la use:  pkill -x Zeus"
