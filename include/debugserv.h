#ifndef DEBUGSERV_H
#define DEBUGSERV_H
// DeBuG (DebugServ): escribe en #debug lo que ocurre en la red, con el formato y los colores de Ares.
// Interruptores en zeus.yaml:  debug: { enabled: true, disabled: [MODE, AWAY, ...] }
#include "ZeusiRCd.h"
#include "Utils.h"
#include <string>
#include <strings.h>

namespace DebugServ {

static const std::string C = "\003";        // cierra el color
static const std::string BLUE = "\00312";
static const std::string RED = "\0034";
static const std::string GREEN = "\0033";
static const std::string O = "\017";        // limpia el formato

inline bool enabled(const std::string &event) {
	if (!config["debug"]) return true;
	if (config["debug"]["enabled"] && config["debug"]["enabled"].as<bool>() == false) return false;
	if (config["debug"]["disabled"] && config["debug"]["disabled"].IsSequence())
		for (auto n : config["debug"]["disabled"])
			if (strcasecmp(n.as<std::string>().c_str(), event.c_str()) == 0) return false;
	return true;
}

inline void say(const std::string &event, const std::string &text) {
	if (enabled(event)) Utils::log(text);
}

} // namespace DebugServ
#endif
