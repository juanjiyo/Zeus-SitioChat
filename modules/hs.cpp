/* 
 * This file is part of the ZeusiRCd distribution (https://github.com/Pryancito/zeusircd).
 * Copyright (c) 2019 Rodrigo Santidrian AKA Pryan.
 * 
 * This program is free software: you can redistribute it and/or modify  
 * it under the terms of the GNU General Public License as published by  
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but 
 * WITHOUT ANY WARRANTY; without even the implied warranty of 
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU 
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License 
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
*/

#include "ZeusiRCd.h"
#include "helpfmt.h"
#include "debugserv.h"
#include "staffrank.h"
#include <algorithm>
#include <ctime>
#include <strings.h>
#include "module.h"
#include "db.h"
#include "Server.h"
#include "oper.h"
#include "Utils.h"
#include "services.h"
#include "base64.h"
#include "Config.h"
#include "sha256.h"

using namespace std;

// IPVirtual: host virtual valido = letras, numeros, puntos, guiones y guiones bajos; 3-64 caracteres; sin punto, guion ni guion bajo al inicio o final ni ".."
static bool IPVirtualHostValido(const std::string &h) {
	if (h.size() < 3 || h.size() > 64) return false;
	if (h.front() == '.' || h.front() == '-' || h.front() == '_' || h.back() == '.' || h.back() == '-' || h.back() == '_') return false;
	for (size_t i = 0; i < h.size(); i++) {
		unsigned char c = h[i];
		if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) return false;
		if (c == '.' && i + 1 < h.size() && h[i + 1] == '.') return false;
	}
	return true;
}

// IRCop = modo +o o rango ROOT
static bool IPVirtualEsIRCop(User *u) { return u->getMode('o') == true || StaffRankOf(u) >= 4; }

// Host reservado: palabras de staff en cualquier etiqueta, o el dominio base de la red.
static bool IPVirtualReservado(const std::string &h) {
	// Estas palabras quedan bloqueadas en cualquier parte del host (adminpedro.es, mi-root.net...).
	static const char *prohibidas[] = {"root", "admin", "oper", "preoper", "staff"};
	for (const char *p : prohibidas)
		if (h.find(p) != std::string::npos) return true;
	// Estas otras solo cuando son una etiqueta completa.
	static const char *palabras[] = {"ircop", "ircops", "services", "servicios"};
	size_t ini = 0;
	while (ini <= h.size()) {
		size_t fin = h.find('.', ini);
		if (fin == std::string::npos) fin = h.size();
		const std::string et = h.substr(ini, fin - ini);
		for (const char *p : palabras)
			if (et == p) return true;
		ini = fin + 1;
	}
	std::string base = config["serverName"].as<std::string>();
	std::transform(base.begin(), base.end(), base.begin(), ::tolower);
	if (std::count(base.begin(), base.end(), '.') >= 2) base = base.substr(base.find('.') + 1);
	if (h == base) return true;
	return h.size() > base.size() && h.compare(h.size() - base.size() - 1, std::string::npos, "." + base) == 0;
}

// Nick que ya usa ese host virtual (vacio si esta libre).
static std::string IPVirtualDueno(const std::string &host) {
	std::vector<std::string> v = DB::SQLiteReturnVector("SELECT NICKNAME FROM NICKS WHERE LOWER(VHOST)='" + host + "';");
	return v.empty() ? std::string() : v[0];
}

// Replica la sentencia al resto de servidores, como el resto de comandos de servicios.
static void IPVirtualReplica(std::string sql) {
	if (config["database"]["cluster"].as<bool>() == false) {
		sql = "DB " + DB::GenerateID() + " " + sql;
		DB::AlmacenaDB(sql);
		Server::Send(sql);
	}
}

class CMD_HS : public Module
{
	public:
	CMD_HS() : Module("HS", 50, false) {};
	~CMD_HS() {};
	virtual void command(User *user, std::string message) override {
		message=message.substr(message.find_first_of(" \t")+1);
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		
		if (split.size() == 0)
			return;

		std::string cmd = split[0];
		std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper); if (cmd != "HELP") DebugServ::say("HOSTSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa" + DebugServ::BLUE + " IPVirtual " + DebugServ::RED + cmd + DebugServ::C + "");
		if (UnknownCommand(user, config["hostserv"].as<std::string>(), cmd, {"ACTIVATE","ADD","CANCEL","CHECK","DROP","HELP"})) return;
		
		if (cmd == "HELP") {
			if (split.size() == 1) {
				SendHelpBlock(user, config["hostserv"].as<std::string>(), "hs",
					{"IPVirtual administra la IP virtual (host virtual) de los usuarios registrados."},
					{{"Comandos:", {{"ACTIVATE", "Activa o cambia tu IP virtual."}, {"CHECK", "Comprueba si una IP virtual es válida."}, {"CANCEL", "Elimina tu IP virtual."}}}, {"Comandos para iRCops:", {{"ADD", "Asigna una IP virtual a un nick."}, {"DROP", "Quita la IP virtual de un nick."}}}},
					{"Solo puedes cambiar tu IP virtual una vez cada 24 horas."});
				return;
			} else if (split.size() > 1) {
				std::string comando = split[1];
				std::transform(comando.begin(), comando.end(), comando.begin(), ::toupper);
				if ((comando == "ADD" || comando == "DROP") && HelpRankDenied(user, config["hostserv"].as<std::string>(), 1))
					return;
				if (comando == "ACTIVATE") {
					SendHelpTopic(user, config["hostserv"].as<std::string>(), "ACTIVATE", "Permite modificar la IP virtual personalizada de los nicks registrados. Solo puedes hacer un cambio cada 24 horas.", "activate <ipvirtual>");
					return;
				} else if (comando == "CHECK") {
					SendHelpTopic(user, config["hostserv"].as<std::string>(), "CHECK", "Comprueba si una IP virtual personalizada es válida.", "check <ipvirtual>");
					return;
				} else if (comando == "CANCEL") {
					SendHelpTopic(user, config["hostserv"].as<std::string>(), "CANCEL", "Elimina tu IP virtual personalizada.", "cancel");
					return;
				} else if (comando == "ADD") {
					SendHelpTopic(user, config["hostserv"].as<std::string>(), "ADD", "Asigna una IP virtual a un nick registrado (solo iRCops).", "add <nick> <host>");
					return;
				} else if (comando == "DROP") {
					SendHelpTopic(user, config["hostserv"].as<std::string>(), "DROP", "Quita la IP virtual de un nick (solo iRCops).", "drop <nick>");
					return;
				} else {
					user->deliver(":" + config["hostserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no help for that command."));
					return;
				}
			}
		} else if (cmd == "ADD" || cmd == "DROP") {
			const bool agregar = (cmd == "ADD");
			const std::string svc = config["hostserv"].as<std::string>();
			if (!IPVirtualEsIRCop(user)) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You do not have iRCop privileges."));
				return;
			} else if (split.size() < (agregar ? 3u : 2u)) {
				SendSyntax(user, svc, agregar ? "Syntax: ADD <nick> <virtual_ip>" : "Syntax: DROP <nick>");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (DB::EscapeChar(split[1]) == true || NickServ::IsRegistered(split[1]) == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is not registered.", split[1].c_str()));
				return;
			}
			std::string host;
			if (agregar) {
				host = split[2];
				std::transform(host.begin(), host.end(), host.begin(), ::tolower);
				if (IPVirtualHostValido(host) == false) {
					user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The vHost %s is not valid.", split[2].c_str()));
					return;
				}
			} else if (NickServ::GetvHost(split[1]) == "") {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s does not have a vHost set.", split[1].c_str()));
				return;
			}
			std::string sql = "UPDATE NICKS SET VHOST='" + host + "' WHERE NICKNAME='" + split[1] + "';";
			if (DB::SQLiteNoReturn(sql) == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record can not be inserted."));
				return;
			}
			if (config["database"]["cluster"].as<bool>() == false) {
				sql = "DB " + DB::GenerateID() + " " + sql;
				DB::AlmacenaDB(sql);
				Server::Send(sql);
			}
			if (User::FindUser(split[1]) == true) {
				User *target = User::GetUser(split[1]);
				if (target) {
					target->Cycle();
					if (agregar)
						target->deliver(":" + svc + " NOTICE " + target->mNickName + " :" + Utils::make_string(target->mLang, "Your vHost is now: %s", host.c_str()));
				}
				Server::Send("VHOST " + split[1]);
			}
			Oper oper;
			if (agregar) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The vHost of %s is now %s.", split[1].c_str(), host.c_str()));
				oper.GlobOPs(Utils::make_string("", "vHost %s set to nick %s by %s.", host.c_str(), split[1].c_str(), user->mNickName.c_str()));
				DebugServ::say("HOSTSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "asigna el vHost" + DebugServ::BLUE + " " + host + " " + DebugServ::C + "a" + DebugServ::BLUE + " " + split[1]);
			} else {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The vHost of %s has been removed.", split[1].c_str()));
				oper.GlobOPs(Utils::make_string("", "vHost of nick %s removed by %s.", split[1].c_str(), user->mNickName.c_str()));
				DebugServ::say("HOSTSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "quita el vHost de" + DebugServ::BLUE + " " + split[1]);
			}
			return;
		
		} else if (cmd == "ACTIVATE") {
			if (user->getMode('r') == false) return;   // sin identificar el bot ignora el comando
			const std::string svc = config["hostserv"].as<std::string>();
			if (split.size() < 2) {
				SendSyntax(user, svc, "Syntax: ACTIVATE <virtual_ip>");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (DB::EscapeChar(user->mNickName) == true) {
				return;
			}
			std::string host = split[1];
			std::transform(host.begin(), host.end(), host.begin(), ::tolower);
			if (IPVirtualHostValido(host) == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The vHost %s is not valid.", split[1].c_str()));
				return;
			} else if (IPVirtualReservado(host) == true) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The vHost %s is reserved.", split[1].c_str()));
				return;
			}
			const std::string dueno = IPVirtualDueno(host);
			if (!dueno.empty()) {
				if (strcasecmp(dueno.c_str(), user->mNickName.c_str()) == 0)
					user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your vHost is already %s.", host.c_str()));
				else
					user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The vHost %s is already in use.", split[1].c_str()));
				return;
			}
			const int ahora = (int) time(0);
			const int ultimo = DB::SQLiteReturnInt("SELECT LASTCHANGE FROM IPVIRTUAL WHERE NICK='" + user->mNickName + "';");
			if (ultimo > 0 && ahora - ultimo < 86400) {
				const int resta = 86400 - (ahora - ultimo);
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You can change your vHost again in %d h %d min.", resta / 3600, (resta % 3600) / 60));
				return;
			}
			std::string sql = "UPDATE NICKS SET VHOST='" + host + "' WHERE NICKNAME='" + user->mNickName + "';";
			if (DB::SQLiteNoReturn(sql) == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record can not be inserted."));
				return;
			}
			IPVirtualReplica(sql);
			sql = "REPLACE INTO IPVIRTUAL VALUES ('" + user->mNickName + "', " + std::to_string(ahora) + ");";
			if (DB::SQLiteNoReturn(sql) == true)
				IPVirtualReplica(sql);
			user->Cycle();
			Server::Send("VHOST " + user->mNickName);
			user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your vHost is now: %s", host.c_str()));
			DebugServ::say("HOSTSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "activa el vHost" + DebugServ::BLUE + " " + host);
			return;
		} else if (cmd == "CHECK") {
			if (user->getMode('r') == false) return;   // sin identificar el bot ignora el comando
			const std::string svc = config["hostserv"].as<std::string>();
			if (split.size() < 2) {
				SendSyntax(user, svc, "Syntax: CHECK <virtual_ip>");
				return;
			}
			std::string host = split[1];
			std::transform(host.begin(), host.end(), host.begin(), ::tolower);
			if (IPVirtualHostValido(host) == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The vHost %s is not valid.", split[1].c_str()));
			} else if (IPVirtualReservado(host) == true) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The vHost %s is reserved.", split[1].c_str()));
			} else {
				const std::string dueno = IPVirtualDueno(host);
				if (!dueno.empty() && strcasecmp(dueno.c_str(), user->mNickName.c_str()) != 0)
					user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The vHost %s is already in use.", split[1].c_str()));
				else
					user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The vHost %s is valid and available.", split[1].c_str()));
			}
			return;
		} else if (cmd == "CANCEL") {
			if (user->getMode('r') == false) return;   // sin identificar el bot ignora el comando
			const std::string svc = config["hostserv"].as<std::string>();
			if (Server::HUBExiste() == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (DB::EscapeChar(user->mNickName) == true) {
				return;
			} else if (NickServ::GetvHost(user->mNickName) == "") {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your nick does not have a vHost set."));
				return;
			}
			std::string sql = "UPDATE NICKS SET VHOST='' WHERE NICKNAME='" + user->mNickName + "';";
			if (DB::SQLiteNoReturn(sql) == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your deletion of vHost cannot be ended."));
				return;
			}
			IPVirtualReplica(sql);
			user->Cycle();
			Server::Send("VHOST " + user->mNickName);
			user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your vHost has been removed."));
			DebugServ::say("HOSTSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "elimina su vHost");
			return;
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_HS);
}
