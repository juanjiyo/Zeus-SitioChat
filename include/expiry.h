#pragma once

#include <string>

// Caducidad de nicks y canales registrados que llevan tiempo sin usarse.
// Configuracion en zeus.yaml:
//   expiry: { enabled: true, nick_days: 90, channel_days: 60, dryrun: false }
// Un canal cuenta como usado mientras su fundador o alguien de su lista de acceso este dentro.
// Un nick cuenta como usado cuando se identifica o se desconecta (NICKS.LASTUSED).
// No caducan: nicks conectados, staff, bots, suspendidos, ni nicks que sean fundadores de un canal vigente.
namespace Expiry {
	// NOEXPIRE: un nick o un canal (nombre con #) marcado para que nunca caduque
	bool IsNoExpire(const std::string &name);
	bool SetNoExpire(const std::string &name, bool on, const std::string &who);	// la marca se replica a la red
	void Tick();	// se llama cada 30 s desde el bucle principal; trabaja como mucho una vez por hora
}
