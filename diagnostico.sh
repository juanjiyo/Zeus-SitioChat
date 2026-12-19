#!/usr/bin/env bash
#
# diagnostico.sh: averigua por que Zeus se cae al arrancar. No modifica nada ni muestra contrasenas.
#
#   ./diagnostico.sh [carpeta]     carpeta del servidor (por defecto ~/ircd)
#
D="${1:-$HOME/ircd}"
cd "$D" 2>/dev/null || { echo "No existe la carpeta $D"; exit 1; }
echo "== Carpeta: $(pwd)"

echo; echo "== Ficheros necesarios"
for f in Zeus zeus.yaml server.pem server.key dh.pem GeoLite2-Country.mmdb motd.txt run-watch.sh; do
	[ -e "$f" ] && echo "  ok      $f" || echo "  FALTA   $f"
done
echo "  modulos .so: $(ls modules/*.so 2>/dev/null | wc -l)"
echo "  traducciones: $(ls lang/*/zeus.mo 2>/dev/null | wc -l)"

echo; echo "== Librerias que faltan (ldd)"
ldd ./Zeus 2>&1 | grep -i "not found" || echo "  ninguna"

echo; echo "== Ultimas lineas de run.log (sin lineas con pass/hash/key)"
grep -viE "pass|hash|key|secret" run.log 2>/dev/null | tail -n 12 || echo "  sin run.log"

echo; echo "== Sintaxis de zeus.yaml"
if command -v python3 >/dev/null && python3 -c "import yaml" 2>/dev/null; then
	python3 -c "import yaml,sys; yaml.safe_load(open('zeus.yaml')); print('  YAML correcto')" 2>&1 | tail -n 3
else
	echo "  (no hay python3-yaml; omitido)"
fi

echo; echo "== Puertos de escucha ocupados (6667, 6697, 7000, 8000)"
ss -ltnp 2>/dev/null | grep -E ':(6667|6697|7000|8000)\b' || echo "  ninguno"

echo; echo "== Zeus ya en marcha"
pgrep -a Zeus || echo "  no"

echo; echo "== Ultimo core / mensaje del sistema"
dmesg 2>/dev/null | grep -i zeus | tail -n 3
echo; echo "Fin."
