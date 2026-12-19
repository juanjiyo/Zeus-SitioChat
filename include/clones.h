#pragma once

#include <string>
#include <vector>
#include <ctime>

// CLoNeS: ilines (permiso de clones extra). Una iline es de un NICK registrado y se aplica a la IP
// desde la que ese nick se identifica: cuando se identifica desde otra IP, la iline pasa a ella.
// Las filas antiguas sin nick siguen funcionando por IP.
// Se guardan en la tabla EXCEPTIONS con OPTION='clon': VALUE = clones, ADDED = autor, DATE = creacion,
// EXPIRES = caducidad (0 = permanente) y NICK = dueño (vacio en las antiguas por IP).
namespace Clones {
	struct Entry {
		std::string ip, nick, type, author;	// type: "perm" o "temp"
		int clones = 0;
		time_t created = 0, expires = 0;
	};
	std::string Svc();
	bool ValidIP(const std::string &ip);
	// "30d", "6m" (6 x 30 dias), "1y" (365 dias). Devuelve false si no es valido.
	bool ParseDuration(const std::string &text, time_t &seconds);
	// Clones permitidos para esa IP segun una iline vigente; 0 si no hay
	unsigned int Limit(const std::string &ip);
	bool FindNick(const std::string &nick, Entry &e);
	bool FindIP(const std::string &ip, Entry &e);
	// Si target es una IP busca por IP; si no, por nick
	bool Find(const std::string &target, Entry &e);
	std::vector<Entry> List();
	bool Save(const Entry &e);
	bool Delete(const Entry &e);
	// El nick acaba de identificarse desde esa IP: si tiene iline en otra IP, la pasa a esta
	void Follow(const std::string &nick, const std::string &ip);
	// Cada 30 s desde el bucle principal: borra las caducadas y avisa
	void Tick();
}
