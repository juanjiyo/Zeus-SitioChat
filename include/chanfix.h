#pragma once

#include <string>
#include <ctime>

// ChanFix: servicio que devuelve el @ a canales sin registrar que se quedan sin operadores.
// Basado en el ChanFix de Atheme, pero sin puntuaciones: se da @ a quien lleva mas tiempo dentro del canal.
// Configuracion en zeus.yaml:
//   chanfixserv: ChanFix
//   chanfix: { enabled: true, delay: 300, min_users: 3 }
// Da @ antes a los usuarios identificados (+r); entre ellos, al que lleva mas tiempo dentro.
class Channel;

namespace ChanFix {
	struct Info {
		std::string nofixBy, nofixReason, markBy, markNote;
		time_t nofixTime = 0, markTime = 0;
		bool nofix = false, mark = false;
	};

	std::string Svc();
	bool Enabled(int &delay);
	int MinUsers();	// usuarios minimos para arreglar un canal solo (chanfix.min_users, 3 por defecto)
	void Tick();	// cada 30 s desde el bucle principal
	// Da @ al usuario que lleva mas tiempo en el canal. manual = ignora la espera y la permanencia minima.
	// Devuelve el nick que ha recibido @ o "" si nadie era elegible.
	std::string Fix(Channel *chan, bool manual);
	time_t OplessSince(const std::string &chan);	// 0 si no esta marcado como sin ops
	Info Get(const std::string &chan);
	bool SetNoFix(const std::string &chan, bool on, const std::string &by, const std::string &reason);
	bool SetMark(const std::string &chan, bool on, const std::string &by, const std::string &note);
	bool IsNoFix(const std::string &chan);
}
