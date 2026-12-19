#pragma once

#include <string>

// Cloak de hosts con HMAC-SHA256 y tres claves secretas (cloak-keys en zeus.yaml), al estilo de UnrealIRCd.
//   IPv4:  ALPHA.BETA.GAMMA.IP   (ALPHA = a.b.c.d, BETA = a.b.c.*, GAMMA = a.b.*.*)
//   IPv6:  ALPHA:BETA:GAMMA:IP   (ALPHA = completa, BETA = /112, GAMMA = /64)
//   Host:  RED-HASH.resto.del.dominio
namespace Cloak {
	// Carga y valida las claves. Devuelve "" si todo va bien o el texto del error.
	std::string Init();
	std::string Make(const std::string &host);
}
