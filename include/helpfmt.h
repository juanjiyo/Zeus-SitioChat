#pragma once
#include "Utils.h"
#include <initializer_list>
#include <cstring>
#include <strings.h>
// Ayuda de los servicios con el formato de ChatHispano (titulo, comandos alineados, pie).
#include <string>
#include <vector>
#include <utility>
#include "ZeusiRCd.h"
#include "staffrank.h"

typedef std::vector<std::pair<std::string, std::string> > HelpCmds;
typedef std::vector<std::pair<std::string, HelpCmds> > HelpGroups;

inline void SendHelpBlock(User *user, const std::string &svcmask, const std::string &prefix,
		const std::vector<std::string> &intro, const HelpGroups &groups, const std::vector<std::string> &notes)
{
	const std::string name = svcmask.substr(0, svcmask.find('!'));
	const std::string net = config["network"].as<std::string>();
	const std::string head = ":" + svcmask + " NOTICE " + user->mNickName + " :";
	auto say = [&](const std::string &t) { user->deliver(head + (t.empty() ? std::string(" ") : t)); };

	say("\0033" + name + "\003 - \0037" + net);
	say("");
	for (const auto &l : intro) say(l);
	say("Para usar los comandos, escribe \00312/msg " + name + " comando\003 (o \00312/" + prefix + " comando\003).");
	say("Para más información sobre un comando, escribe \00312/msg " + name + " HELP comando\003.");
	for (const auto &g : groups) {
		// Los grupos "Comandos para <rango>:" solo los ve quien tiene ese rango (o mas)
		if (g.first.compare(0, 14, "Comandos para ") == 0) {
			std::string r = g.first.substr(14);
			int need = 0;
			if (strncasecmp(r.c_str(), "PREOPER", 7) == 0) need = 1;
			else if (strncasecmp(r.c_str(), "OPER", 4) == 0) need = 2;
			else if (strncasecmp(r.c_str(), "ADMIN", 5) == 0) need = 3;
			else if (strncasecmp(r.c_str(), "ROOT", 4) == 0) need = 4;
			else if (strncasecmp(r.c_str(), "IRCops", 6) == 0) need = 1;
			if (need > 0 && StaffRankOf(user) < need)
				continue;
		}
		say("");
		say(g.first);
		for (const auto &c : g.second)
			say("   \00312" + c.first + "\003" + std::string(c.first.size() < 11 ? 11 - c.first.size() : 1, ' ') + c.second);
	}
	if (!notes.empty()) {
		say("");
		for (const auto &l : notes) say(l);
	}
	say("");
	say("FIN de la AYUDA de \0033" + name + "\003");
}

// Ayuda de un comando concreto: descripcion y sintaxis (usage = lo que va tras "/msg SERVICIO ").
// Aviso corto cuando faltan argumentos: "Sintaxis: REGISTER <contraseña>". msgid es el texto en ingles "Syntax: ..." (se traduce
// como el resto de mensajes de Zeus); si lleva %s se rellena con cmd, para los comandos que comparten bloque.
inline void SendSyntax(User *user, const std::string &svcmask, const char *msgid, const char *cmd = nullptr)
{
	const std::string t = cmd ? Utils::make_string(user->mLang, msgid, cmd) : Utils::make_string(user->mLang, msgid);
	user->deliver(":" + svcmask + " NOTICE " + user->mNickName + " :" + t);
}

// Faltan parametros en un comando del servidor: "461 <nick> <COMANDO> :Sintaxis: ..." (formato estandar de IRC, con el nombre
// del comando para que el cliente sepa cual fallo). msgid es el texto en ingles "Syntax: ..." y se traduce como el resto.
inline void SendNeedParams(User *user, const char *command, const char *msgid)
{
	user->SendAsServer("461 " + user->mNickName + " " + command + " :" + Utils::make_string(user->mLang, msgid));
}

inline void SendHelpTopic(User *user, const std::string &svcmask, const std::string &cmd,
		const std::string &desc, const std::string &usage)
{
	const std::string name = svcmask.substr(0, svcmask.find('!'));
	const std::string head = ":" + svcmask + " NOTICE " + user->mNickName + " :";
	auto say = [&](const std::string &t) { user->deliver(head + (t.empty() ? std::string(" ") : t)); };
	say("\0033" + name + "\003 - \0037" + config["network"].as<std::string>());
	say("");
	say("\00312" + cmd + "\003  " + desc);
	say("");
	say("Sintaxis: \00312/msg " + name + " " + usage + "\003");
	say("");
	say("FIN de la AYUDA de \0033" + name + "\003");
}

// Ayuda de comandos de IRCop: si el usuario no tiene el rango necesario, dice que no hay ayuda y devuelve true.
inline bool HelpRankDenied(User *user, const std::string &svcmask, int need)
{
	if (need <= StaffRankOf(user))
		return false;
	const std::string name = svcmask.substr(0, svcmask.find('!'));
	user->deliver(":" + svcmask + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no help for that command."));
	(void) name;
	return true;
}

// Si cmd no esta entre los comandos conocidos del servicio, avisa al usuario y devuelve true.
inline bool UnknownCommand(User *user, const std::string &svcmask, const std::string &cmd, std::initializer_list<const char *> known)
{
	for (const char *k : known)
		if (strcasecmp(k, cmd.c_str()) == 0)
			return false;
	const std::string name = svcmask.substr(0, svcmask.find('!'));
	user->deliver(":" + svcmask + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Unknown command %s. Type /msg %s HELP for the list of commands.", cmd.c_str(), name.c_str()));
	return true;
}
