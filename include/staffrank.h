#pragma once
// Rangos del staff: 0 sin rango, 1 PREOPER, 2 OPER, 3 ADMIN, 4 ROOT (Services Root).
#include <string>
#include <strings.h>
#include "ZeusiRCd.h"
#include "db.h"
#include "Server.h"

inline int StaffRankOf(User *user) {
	if (user->getMode('r') == true) {
		if (config["roots"].IsDefined() && config["roots"].IsSequence())
			for (unsigned int i = 0; i < config["roots"].size(); i++)
				if (strcasecmp(config["roots"][i].as<std::string>().c_str(), user->mNickName.c_str()) == 0)
					return 4;
		std::string r = DB::SQLiteReturnString("SELECT COALESCE(RANK,'OPER') FROM OPERS WHERE NICK='" + user->mNickName + "';");
		if (r == "ROOT") return 4;
		if (r == "ADMIN") return 3;
		if (r == "OPER") return 2;
		if (r == "PREOPER") return 1;
	}
	return user->getMode('o') == true ? 2 : 0;
}

// Rango de un nick aunque no este conectado (roots de zeus.yaml + tabla OPERS, donde un ROOT lleva RANK='ROOT'). El nick no debe llevar comillas.
inline int StaffRankOfNick(const std::string &nick) {
	if (config["roots"].IsDefined() && config["roots"].IsSequence())
		for (unsigned int i = 0; i < config["roots"].size(); i++)
			if (strcasecmp(config["roots"][i].as<std::string>().c_str(), nick.c_str()) == 0)
				return 4;
	std::string r = DB::SQLiteReturnString("SELECT COALESCE(RANK,'OPER') FROM OPERS WHERE NICK='" + nick + "';");
	return (r == "ROOT") ? 4 : (r == "ADMIN") ? 3 : (r == "OPER") ? 2 : (r == "PREOPER") ? 1 : 0;
}

// Bot oficial (OPeR BOT ADD): se guarda en OPERS con RANK='BOT'. No es staff: StaffRankOf() no lo cuenta.
inline bool StaffIsBot(const std::string &nick) {
	return DB::SQLiteReturnString("SELECT NICK FROM OPERS WHERE NICK='" + nick + "' AND RANK='BOT';") != "";
}

// Pone o quita +B (bot oficial), +k (protecciones) y +q (no expulsable) y lo propaga a la red.
inline void StaffApplyBotModes(User *u, bool add) {
	for (char m : std::string("Bkq")) {
		if (u->getMode(m) == add)
			continue;
		u->setMode(m, add);
		if (u->is_local == true)
			u->deliver(":" + config["serverName"].as<std::string>() + " MODE " + u->mNickName + (add ? " +" : " -") + m);
		Server::Send(std::string("UMODE ") + u->mNickName + (add ? " +" : " -") + m);
	}
}
