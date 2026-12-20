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
#include "debugserv.h"
#include "helpfmt.h"
#include "module.h"
#include "db.h"
#include "Server.h"
#include "oper.h"
#include "Utils.h"
#include "services.h"
#include "base64.h"
#include "Config.h"
#include "sha256.h"
#include "passhash.h"
#include "staffrank.h"

using namespace std;

extern OperSet miRCOps;

// Services Root: nicks de "roots:" en zeus.yaml (permanentes) o con RANK='ROOT' en la tabla OPERS (OPeR ROOT ADD), identificados (+r).
static bool IsServicesRoot(User *user) {
	return StaffRankOf(user) >= 4;
}
#define REQUIRE_ROOT() if (IsServicesRoot(user) == false) { user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "This command is only available to Services Root.")); return; }

#define REQUIRE_RANK(n) if (StaffRankOf(user) < (n)) { user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your staff rank does not allow this command.")); return; }

class CMD_OS : public Module
{
	public:
	CMD_OS() : Module("OS", 50, false) {};
	~CMD_OS() {};
	virtual void command(User *user, std::string message) override {
	
		if (StaffRankOf(user) == 0) {
			user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You do not have access."));
			return;
		}
	
		message=message.substr(message.find_first_of(" \t")+1);
		
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		
		if (split.size() == 0)
			return;

		std::string cmd = split[0];
		std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper); if (cmd != "HELP") DebugServ::say("OPERSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa" + DebugServ::BLUE + " OPeR " + DebugServ::RED + cmd + DebugServ::C + (split.size() > 1 ? " " + split[1] : std::string("")) + (split.size() > 2 && (cmd == "BOT" || cmd == "OPER" || cmd == "KILL" || cmd == "GLINE" || cmd == "TGLINE" || cmd == "PREOPER" || cmd == "ADMIN" || cmd == "ROOT") ? " " + split[2] : std::string("")));
		if (UnknownCommand(user, config["operserv"].as<std::string>(), cmd, {"ADMIN","BOT","EXCEPTIONS","GLINE","HELP","KILL","OPER","PREOPER","ROOT","SETPASS","SHUN","SPAM","TGLINE"})) return;
		
		if (cmd == "HELP") {
			if (split.size() == 1) {
				SendHelpBlock(user, config["operserv"].as<std::string>(), "os",
					{"OPeR agrupa las herramientas de administración de la red.", "Cada comando exige un rango del staff: PREOPER < OPER < ADMIN < ROOT."},
					{{"Comandos para PREOPER:", {{"EXCEPTIONS", "Excepciones de IP y nicks protegidos de DROP: LIST (PREOPER), ADD / DEL (OPER)."}}},
					 {"Comandos para OPER:", {{"KILL", "Desconecta a un usuario."}, {"GLINE", "Gestiona los bloqueos de IP."}, {"SHUN", "Silencia una IP: no puede ejecutar comandos ni hablar (ADD / DEL / LIST)."}, {"TGLINE", "Gestiona los bloqueos de IP temporales."}, {"PREOPER", "Añade, quita o lista PREOPER (ADD / DEL / LIST)."}}},
					 {"Comandos para ADMIN:", {{"OPER", "Añade, quita o lista OPER (ADD / DEL / LIST)."}, {"SPAM", "Gestiona la lista de palabras de spam."}, {"BOT", "Gestiona los bots oficiales (ADD / DEL / LIST)."}}},
					 {"Comandos para ROOT:", {{"ADMIN", "Añade, quita o lista ADMIN (ADD / DEL / LIST)."}, {"ROOT", "Añade, quita o lista ROOT (ADD / DEL / LIST)."}, {"SETPASS", "Cambia la contraseña de un nick."}}}},
					{});
				return;
			} else if (split.size() > 1) {
				std::string comando = split[1];
				std::transform(comando.begin(), comando.end(), comando.begin(), ::toupper);
				if (comando != "HELP" && HelpRankDenied(user, config["operserv"].as<std::string>(), 1))
					return;
				if (comando == "GLINE") {
					SendHelpTopic(user, config["operserv"].as<std::string>(), "GLINE", "Gestiona los bloqueos de IP.", "gline <add|del|list> [ip] [motivo]");
					return;
				} else if (comando == "TGLINE") {
					SendHelpTopic(user, config["operserv"].as<std::string>(), "TGLINE", "Gestiona los bloqueos de IP temporales.", "tgline <add|del|list> [ip] [time] [motivo]");
					return;
				} else if (comando == "KILL") {
					SendHelpTopic(user, config["operserv"].as<std::string>(), "KILL", "Desconecta a un usuario.", "kill <nick>");
					return;
				} else if (comando == "SETPASS") {
					SendHelpTopic(user, config["operserv"].as<std::string>(), "SETPASS", "Cambia la contraseña de un nick (solo Services Root).", "setpass <nick> <contraseña>");
					return;
				} else if (comando == "SPAM") {
					SendHelpTopic(user, config["operserv"].as<std::string>(), "SPAM", "Gestiona la lista de palabras de spam (ADMIN).", "spam <add|del|list> [máscara] [CPNEAT] [motivo]");
					return;
				} else if (comando == "PREOPER" || comando == "OPER" || comando == "ADMIN" || comando == "ROOT") {
					SendHelpTopic(user, config["operserv"].as<std::string>(), comando, "Añade, quita o lista el staff de ese rango. Para gestionar PREOPER hace falta ser OPER; para OPER, ADMIN; para ADMIN y ROOT, ROOT. Los ROOT se guardan en la base de datos (los de zeus.yaml son permanentes y no se pueden quitar por comando).", "<preoper|oper|admin|root> <add|del|list> [nick]");
					return;
				} else if (comando == "BOT") {
					SendHelpTopic(user, config["operserv"].as<std::string>(), "BOT", "Gestiona los bots oficiales de la red (ADMIN o superior).", "bot <add|del|list> [nick]");
					return;
				} else if (comando == "SHUN") { SendHelpTopic(user, config["operserv"].as<std::string>(), "SHUN", "Silencia una IP de forma persistente: sus usuarios solo pueden hacer PING, PONG y QUIT (y PART si allow_part_if_shunned). Los opers y las IPs de except: quedan exentos.", "shun <add|del|list> [ip|nick] [motivo]"); return; } else if (comando == "EXCEPTIONS") {
					SendHelpTopic(user, config["operserv"].as<std::string>(), "EXCEPTIONS", "Gestiona las excepciones de IP (dnsbl, channel, geoip) y los nicks protegidos de NiCK DROP (exceptions add <nick> nodrop). Los límites de clones se gestionan con el servicio CLoNeS.", "exceptions <add|del|list> [ip] [dnsbl|channel|geoip] [amount]");
					return;
				} else {
					user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no help for that command."));
					return;
				}
			}
		} else if (cmd == "GLINE") {
			REQUIRE_RANK(2);
			if (split.size() < 2) {
				SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: GLINE <add|del|list> [ip] [reason]");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else {
				if (strcasecmp(split[1].c_str(), "ADD") == 0) {
					if (split.size() < 4) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: GLINE <add|del|list> [ip] [reason]");
						return;
					} else if (OperServ::IsGlined(split[2]) == true) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The GLINE already exists."));
						return;
					} else if (DB::EscapeChar(split[2]) == true) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The GLINE contains non-valid characters."));
						return;
					}
					int length = 7 + split[1].length() + split[2].length();
					std::string motivo = message.substr(length);
					std::string sql = "INSERT INTO GLINE VALUES ('" + split[2] + "', '" + motivo + "', '" + user->mNickName + "');";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record can not be inserted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					for (auto it = Users.begin(); it != Users.end();) {
						if ((*it).second->mHost == split[2]) {
							if ((*it).second->is_local == true)
								(*it).second->Exit(true);
							else {
								(*it).second->QUIT();
								Server::Send("SKILL " + (*it).second->mNickName);
							}
							it = Users.erase(it);
							continue;
						}
						it++;
					}
					Oper oper;
					oper.GlobOPs("Se ha insertado el GLINE a la IP " + split[2] + " por " + user->mNickName + ". Motivo: " + motivo);
				} else if (strcasecmp(split[1].c_str(), "DEL") == 0) {
					if (split.size() < 3) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: GLINE <add|del|list> [ip] [reason]");
						return;
					}
					if (OperServ::IsGlined(split[2]) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is not GLINE with this IP."));
						return;
					}
					std::string sql = "DELETE FROM GLINE WHERE IP='" + split[2] + "';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record cannot be deleted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The GLINE has been removed."));
				} else if (strcasecmp(split[1].c_str(), "LIST") == 0) {
					vector<vector<string> > result;
					string sql = "SELECT IP, NICK, MOTIVO FROM GLINE ORDER BY IP;";
					result = DB::SQLiteReturnVectorVector(sql);
					if (result.size() == 0) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no GLINES."));
						return;
					}
					for(vector<vector<string> >::iterator it = result.begin(); it != result.end(); ++it)
					{
						vector<string> row = *it;
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "\002%s\002 by %s. Reason: %s", row.at(0).c_str(), row.at(1).c_str(), row.at(2).c_str()));
					}
					return;
				}
				return;
			}
		} else if (cmd == "TGLINE") {
			REQUIRE_RANK(2);
			if (split.size() < 2) {
				SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: TGLINE <add|del|list> [ip] [time] [reason]");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else {
				if (strcasecmp(split[1].c_str(), "ADD") == 0) {
					if (split.size() < 5) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: TGLINE <add|del|list> [ip] [time] [reason]");
						return;
					} else if (OperServ::IsTGlined(split[2]) == true) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The TGLINE already exists."));
						return;
					} else if (DB::EscapeChar(split[2]) == true) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The TGLINE contains non-valid characters."));
						return;
					}
					int length = 10 + split[1].length() + split[2].length() + split[3].length();
					std::string motivo = message.substr(length);
					time_t tiempo = Utils::UnixTime(split[3]);
					if (tiempo < 1) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The time is wrong."));
						return;
					}
					std::string sql = "INSERT INTO TGLINE VALUES ('" + split[2] + "', '" + motivo + "', '" + user->mNickName + "', " + std::to_string(time(0)) + ", " + std::to_string(tiempo) + ");";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record can not be inserted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					auto it = Users.begin();
					for (; it != Users.end(); it++) {
						if ((*it).second->mHost == split[2]) {
							if ((*it).second->is_local == true)
								(*it).second->Exit(true);
							else {
								(*it).second->QUIT();
								Server::Send("SKILL " + (*it).second->mNickName);
							}
						}
					}
					Oper oper;
					oper.GlobOPs("Se ha insertado el TGLINE a la IP " + split[2] + " por " + user->mNickName + ". Motivo: " + motivo);
				} else if (strcasecmp(split[1].c_str(), "DEL") == 0) {
					if (split.size() < 3) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: TGLINE <add|del|list> [ip] [time] [reason]");
						return;
					}
					if (OperServ::IsTGlined(split[2]) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is not TGLINE with this IP."));
						return;
					}
					std::string sql = "DELETE FROM TGLINE WHERE IP='" + split[2] + "';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record cannot be deleted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The TGLINE has been removed."));
				} else if (strcasecmp(split[1].c_str(), "LIST") == 0) {
					vector<vector<string> > result;
					string sql = "SELECT IP, NICK, MOTIVO, TIME, EXPIRE FROM TGLINE ORDER BY IP;";
					result = DB::SQLiteReturnVectorVector(sql);
					if (result.size() == 0) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no TGLINES."));
						return;
					}
					for(vector<vector<string> >::iterator it = result.begin(); it < result.end(); ++it)
					{
						vector<string> row = *it;
						std::string expire;
						time_t tiempo = (time_t ) stoi(row.at(3)) + (time_t ) stoi(row.at(4)) - time(0);
						if (tiempo < 1)
							expire = "now";
						else
							expire = Utils::PartialTime(tiempo);
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "\002%s\002 by %s. Expires on: %s. Reason: %s", row.at(0).c_str(), row.at(1).c_str(), expire.c_str(), row.at(2).c_str()));
					}
					return;
				}
				return;
			}
		} else if (cmd == "KILL") {
			REQUIRE_RANK(2);
			Oper oper;
			if (split.size() < 2) {
				SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: KILL <nick>");
				return;
			}
			if (User::FindUser(split[1]) == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is offline.", split[1].c_str()));
				return;
			}
			else {
				User *u = User::GetUser(split[1]);
				if (u->getMode('k') == true && StaffRankOf(user) < 4) {
					user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick has protections enabled."));
					return;
				}
				if (u->is_local == true)
					u->Exit(true);
				else {
					u->QUIT();
					Server::Send("SKILL " + u->mNickName);
				}
				DebugServ::say("KILL", DebugServ::BLUE + user->mNickName + " " + DebugServ::RED + "KILL" + DebugServ::C + "ea a" + DebugServ::BLUE + " " + u->mNickName);
				oper.GlobOPs(Utils::make_string("", "The nick %s has been KILLed by %s.", u->mNickName.c_str(), user->mNickName.c_str()));
			}
			return;
		} else if (cmd == "SETPASS") {
			REQUIRE_ROOT();
			if (split.size() < 3) {
				SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: SETPASS <nick> <password>");
				return;
			} else if (NickServ::IsRegistered(split[1]) == 0) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is not registered.", split[1].c_str()));
				return;
			} else if (Server::HUBExiste() == 0) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (NickServ::IsRegistered(split[1]) == 1) {
				string sql = "UPDATE NICKS SET PASS='" + PassHash::Hash(split[2]) + "' WHERE NICKNAME='" + split[1] + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":NiCK NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The password for nick %s cannot be changed. Contact with an iRCop.", split[1].c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The password for nick %s has been changed to: %s", split[1].c_str(), split[2].c_str()));
				return;
			}
		} else if (cmd == "SPAM") {
			REQUIRE_RANK(3);
			if (split.size() < 2) {
				SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: SPAM <add|del|list> [mask] [CPNEAT] [reason]");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else {
				if (strcasecmp(split[1].c_str(), "ADD") == 0) {
					Oper oper;
					if (split.size() < 5) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: SPAM <add|del|list> [mask] [CPNEAT] [reason]");
						return;
					} else if (OperServ::IsSpammed(split[2]) == true && (split[3] != "E" && split[3] != "e")) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The SPAM already exists."));
						return;
					} else if (DB::EscapeChar(split[2]) == true) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The SPAM contains non-valid characters."));
						return;
					}
					std::transform(split[3].begin(), split[3].end(), split[3].begin(), ::tolower);
					std::string reason;
					for (unsigned int i = 4; i < split.size(); i++) reason.append(split[i] + " ");
					std::string sql = "INSERT INTO SPAM VALUES ('" + split[2] + "', '" + user->mNickName + "', '" + reason + "', '" + split[3] + "');";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record can not be inserted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					oper.GlobOPs(Utils::make_string("", "SPAM has been added to MASK: %s by nick %s.", split[2].c_str(), user->mNickName.c_str()));
				} else if (strcasecmp(split[1].c_str(), "DEL") == 0) {
					Oper oper;
					if (split.size() < 3) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: SPAM <add|del|list> [mask] [CPNEAT] [reason]");
						return;
					}
					if (OperServ::IsSpammed(split[2]) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is not SPAM with this MASK."));
						return;
					}
					std::string sql = "DELETE FROM SPAM WHERE MASK='" + split[2] + "';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record cannot be deleted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					oper.GlobOPs(Utils::make_string("", "SPAM has been deleted to MASK: %s by nick %s.", split[2].c_str(), user->mNickName.c_str()));
				} else if (strcasecmp(split[1].c_str(), "LIST") == 0) {
					vector<vector<string> > result;
					string sql = "SELECT MASK, WHO, TARGET, MOTIVO FROM SPAM ORDER BY WHO;";
					result = DB::SQLiteReturnVectorVector(sql);
					if (result.size() == 0)
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no SPAM."));
					for(vector<vector<string> >::iterator it = result.begin(); it < result.end(); ++it)
					{
						vector<string> row = *it;
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "\002%s\002 by %s. Flags: %s Reason: %s", row.at(0).c_str(), row.at(1).c_str(), row.at(2).c_str(), row.at(3).c_str()));
					}
					return;
				}
				return;
			}
		} else if (cmd == "PREOPER" || cmd == "OPER" || cmd == "ADMIN" || cmd == "ROOT") {
			// Un comando por rango, cada uno con ADD / DEL / LIST. Para gestionar un rango hace falta el rango superior:
			// PREOPER -> OPER, OPER -> ADMIN, ADMIN -> ROOT y ROOT -> ROOT. Los ROOT de la base de datos llevan RANK='ROOT';
			// los de "roots:" en zeus.yaml son permanentes (siguen funcionando y no se pueden quitar por comando).
			const std::string OS = config["operserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + t); };
			const int need = (cmd == "PREOPER") ? 2 : ((cmd == "OPER") ? 3 : 4);
			const int newrank = (cmd == "PREOPER") ? 1 : ((cmd == "OPER") ? 2 : ((cmd == "ADMIN") ? 3 : 4));
			REQUIRE_RANK(need);
			const std::string rankname = cmd;
			const bool bAdd = (split.size() > 1 && strcasecmp(split[1].c_str(), "ADD") == 0);
			const bool bDel = (split.size() > 1 && strcasecmp(split[1].c_str(), "DEL") == 0);
			const bool bList = (split.size() > 1 && strcasecmp(split[1].c_str(), "LIST") == 0);
			if ((bAdd == false && bDel == false && bList == false) || ((bAdd || bDel) && split.size() < 3)) {
				SendSyntax(user, OS, "Syntax: %s <add|del|list> [nick]", cmd.c_str());
				return;
			} else if (Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				aviso(Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			}
			const std::string nick = (bAdd || bDel) ? split[2] : std::string();
			if ((bAdd || bDel) && (DB::EscapeChar(nick) == true || Utils::checknick(nick) == false)) {
				aviso(Utils::make_string(user->mLang, "The nick contains no-valid characters."));
				return;
			}
			Oper oper;
			if (bAdd) {
				if (NickServ::IsRegistered(nick) == false) {
					aviso(Utils::make_string(user->mLang, "The nick %s is not registered.", nick.c_str()));
					return;
				}
				const std::string actual = DB::SQLiteReturnString("SELECT COALESCE(RANK,'OPER') FROM OPERS WHERE NICK='" + nick + "';");
				if (actual.empty() == false) {
					aviso(actual == rankname ? Utils::make_string(user->mLang, "The iRCop already exists.") : ("El nick " + nick + " ya figura como " + actual + ": quítalo primero con /msg OPeR " + actual + " DEL " + nick + "."));
					return;
				}
				std::string sql = "INSERT INTO OPERS (NICK, OPERBY, TIEMPO, RANK) VALUES ('" + nick + "', '" + user->mNickName + "', " + std::to_string(time(0)) + ", '" + rankname + "');";
				if (DB::SQLiteNoReturn(sql) == false) {
					aviso(Utils::make_string(user->mLang, "The record can not be inserted."));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				if (newrank >= 2 && User::FindUser(nick) == true) {
					User *u = User::GetUser(nick);
					if (u->getMode('o') == false) {
						if (u->is_local == true)
							u->deliver(":" + config["serverName"].as<std::string>() + " MODE " + u->mNickName + " +o");
						u->setMode('o', true);
						Server::Send("UMODE " + u->mNickName + " +o");
						miRCOps.insert(u->mNickName);
					}
				}
				DebugServ::say("OPER", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "añade " + rankname + " a" + DebugServ::BLUE + " " + nick);
				oper.GlobOPs(rankname + " " + nick + " añadido por " + user->mNickName + ".");
				aviso(rankname + " " + nick + " añadido.");
			} else if (bDel) {
				const std::string trk = DB::SQLiteReturnString("SELECT COALESCE(RANK,'OPER') FROM OPERS WHERE NICK='" + nick + "';");
				if (trk.empty() || trk == "BOT") {
					if (newrank == 4 && StaffRankOfNick(nick) >= 4)
						aviso("El nick " + nick + " es ROOT por zeus.yaml: es permanente y no se puede quitar por comando (edita roots: y haz /rehash).");
					else
						aviso(Utils::make_string(user->mLang, "There is not OPER with such nick."));
					return;
				} else if (trk != rankname) {
					aviso("El nick " + nick + " no es " + rankname + " sino " + trk + ": usa /msg OPeR " + trk + " DEL " + nick + ".");
					return;
				} else if (newrank == 4 && strcasecmp(nick.c_str(), user->mNickName.c_str()) == 0) {
					aviso("No puedes quitarte a ti mismo como ROOT.");
					return;
				} else if (newrank == 4) {
					int roots = DB::SQLiteReturnInt("SELECT COUNT(*) FROM OPERS WHERE RANK='ROOT';");
					if (config["roots"].IsDefined() && config["roots"].IsSequence())
						roots += (int) config["roots"].size();
					if (roots <= 1) {
						aviso("No puedo quitar al último ROOT.");
						return;
					}
				}
				std::string sql = "DELETE FROM OPERS WHERE NICK='" + nick + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					aviso(Utils::make_string(user->mLang, "The record cannot be deleted."));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				if (User::FindUser(nick) == true && StaffRankOfNick(nick) < 2) {
					User *u = User::GetUser(nick);
					if (u->getMode('o') == true) {
						if (u->is_local == true)
							u->deliver(":" + config["serverName"].as<std::string>() + " MODE " + u->mNickName + " -o");
						u->setMode('o', false);
						Server::Send("UMODE " + u->mNickName + " -o");
						miRCOps.erase(u->mNickName);
					}
				}
				DebugServ::say("OPER", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "quita " + rankname + " a" + DebugServ::BLUE + " " + nick);
				oper.GlobOPs(rankname + " " + nick + " quitado por " + user->mNickName + ".");
				aviso(rankname + " " + nick + " quitado.");
			} else {
				vector<vector<string> > result = DB::SQLiteReturnVectorVector("SELECT NICK, OPERBY, TIEMPO, COALESCE(RANK,'OPER') FROM OPERS WHERE COALESCE(RANK,'OPER') = '" + rankname + "' ORDER BY NICK;");
				const bool hayYaml = (newrank == 4 && config["roots"].IsDefined() && config["roots"].IsSequence() && config["roots"].size() > 0);
				if (result.size() == 0 && hayYaml == false) {
					aviso(Utils::make_string(user->mLang, "There is no OPERs."));
					return;
				}
				for (vector<vector<string> >::iterator it = result.begin(); it < result.end(); ++it)
				{
					vector<string> row = *it;
					time_t time = stoi(row.at(2));
					std::string cuando = Utils::Time(time);
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "\002%s\002 (%s) added by %s since: %s", row.at(0).c_str(), row.at(3).c_str(), row.at(1).c_str(), cuando.c_str()));
				}
				if (hayYaml)
					for (unsigned int i = 0; i < config["roots"].size(); i++)
						aviso("\002" + config["roots"][i].as<std::string>() + "\002 (ROOT) permanente, definido en zeus.yaml de este servidor");
			}
		} else if (cmd == "BOT") {
			REQUIRE_RANK(3);
			if (split.size() < 2) {
				SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: BOT <add|del|list> [nick]");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else {
				// Los bots se guardan en OPERS con RANK='BOT': StaffRankOf() no les da rango de staff.
				if (strcasecmp(split[1].c_str(), "ADD") == 0) {
					Oper oper;
					if (split.size() < 3) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: BOT <add|del|list> [nick]");
						return;
					} else if (NickServ::IsRegistered(split[2]) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is not registered.", split[2].c_str()));
						return;
					} else if (DB::EscapeChar(split[2]) == true) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick contains no-valid characters."));
						return;
					} else if (DB::SQLiteReturnString("SELECT NICK FROM OPERS WHERE NICK='" + split[2] + "';") != "") {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick is already in the staff or bot list."));
						return;
					}
					std::string sql = "INSERT INTO OPERS (NICK, OPERBY, TIEMPO, RANK) VALUES ('" + split[2] + "', '" + user->mNickName + "', " + std::to_string(time(0)) + ", 'BOT');";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record can not be inserted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					if (User::FindUser(split[2]) == true)
						StaffApplyBotModes(User::GetUser(split[2]), true);
					oper.GlobOPs(Utils::make_string("", "BOT %s inserted by nick: %s.", split[2].c_str(), user->mNickName.c_str()));
				} else if (strcasecmp(split[1].c_str(), "DEL") == 0) {
					Oper oper;
					if (split.size() < 3) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: BOT <add|del|list> [nick]");
						return;
					} else if (DB::EscapeChar(split[2]) == true) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick contains no-valid characters."));
						return;
					} else if (DB::SQLiteReturnString("SELECT NICK FROM OPERS WHERE NICK='" + split[2] + "' AND RANK='BOT';") == "") {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no bot with that nick."));
						return;
					}
					std::string sql = "DELETE FROM OPERS WHERE NICK='" + split[2] + "' AND RANK='BOT';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record cannot be deleted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					if (User::FindUser(split[2]) == true)
						StaffApplyBotModes(User::GetUser(split[2]), false);
					oper.GlobOPs(Utils::make_string("", "BOT %s deleted by nick: %s.", split[2].c_str(), user->mNickName.c_str()));
				} else if (strcasecmp(split[1].c_str(), "LIST") == 0) {
					vector<vector<string> > result = DB::SQLiteReturnVectorVector("SELECT NICK, OPERBY, TIEMPO FROM OPERS WHERE RANK='BOT' ORDER BY NICK;");
					if (result.size() == 0) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There are no official bots."));
						return;
					}
					for (vector<vector<string> >::iterator it = result.begin(); it < result.end(); ++it) {
						vector<string> row = *it;
						std::string cuando = Utils::Time(stoi(row.at(2)));
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "\002%s\002 added by %s since: %s", row.at(0).c_str(), row.at(1).c_str(), cuando.c_str()));
					}
				} else {
					user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Syntax: BOT <add|del|list> [nick]"));
				}
			}
				} else if (cmd == "SHUN") {
			REQUIRE_RANK(2);
			const std::string OS = config["operserv"].as<std::string>();
			if (split.size() < 2) {
				SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: SHUN <add|del|list> [ip|nick] [reason]");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (strcasecmp(split[1].c_str(), "ADD") == 0) {
				if (split.size() < 4) {
					SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: SHUN <add|del|list> [ip|nick] [reason]");
					return;
				}
				std::string ip = split[2];
				if (User::FindUser(ip) == true)
					ip = User::GetUser(ip)->mHost;
				std::string motivo;
				for (unsigned int i = 3; i < split.size(); i++)
					motivo += (i > 3 ? " " : "") + split[i];
				if (DB::EscapeChar(ip) == true || DB::EscapeChar(motivo) == true) {
					user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The GLINE contains non-valid characters."));
					return;
				} else if (OperServ::IsShunned(ip) == true) {
					user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "That IP is already shunned (SHUN)."));
					return;
				}
				std::string sql = "INSERT INTO SHUN VALUES ('" + ip + "', '" + motivo + "', '" + user->mNickName + "');";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record can not be inserted."));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				for (auto &par : Users)
					if (par.second && par.second->is_local == true && par.second->bSentNick == true && par.second->mHost == ip && par.second->getMode('o') == false && Server::IsExceptMask(ip) == false)
						par.second->bShunned = true;
				DebugServ::say("SHUN", DebugServ::BLUE + user->mNickName + " " + DebugServ::RED + "SHUN" + DebugServ::C + " a la IP" + DebugServ::BLUE + " " + ip + DebugServ::C + ": " + motivo);
				Oper oper;
				oper.GlobOPs("Se ha insertado el SHUN a la IP " + ip + " por " + user->mNickName + ". Motivo: " + motivo);
			} else if (strcasecmp(split[1].c_str(), "DEL") == 0) {
				if (split.size() < 3) {
					SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: SHUN <add|del|list> [ip|nick] [reason]");
					return;
				}
				std::string ip = split[2];
				if (User::FindUser(ip) == true)
					ip = User::GetUser(ip)->mHost;
				if (OperServ::IsShunned(ip) == false) {
					user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no SHUN for that IP."));
					return;
				}
				std::string sql = "DELETE FROM SHUN WHERE IP='" + ip + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record cannot be deleted."));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				for (auto &par : Users)
					if (par.second && par.second->is_local == true && par.second->mHost == ip)
						par.second->bShunned = false;
				DebugServ::say("SHUN", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "quita el SHUN de la IP" + DebugServ::BLUE + " " + ip);
				user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "SHUN removed."));
			} else if (strcasecmp(split[1].c_str(), "LIST") == 0) {
				vector<vector<string> > result = DB::SQLiteReturnVectorVector("SELECT IP, NICK, MOTIVO FROM SHUN ORDER BY IP;");
				if (result.size() == 0) {
					user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There are no SHUNs."));
					return;
				}
				for (vector<vector<string> >::iterator it = result.begin(); it != result.end(); ++it) {
					vector<string> row = *it;
					user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "\002%s\002 by %s. Reason: %s", row.at(0).c_str(), row.at(1).c_str(), row.at(2).c_str()));
				}
			} else {
				user->deliver(":" + OS + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Syntax: SHUN <add|del|list> [ip|nick] [reason]"));
			}
		} else if (cmd == "EXCEPTIONS") {
			REQUIRE_RANK((split.size() > 1 && strcasecmp(split[1].c_str(), "LIST") == 0) ? 1 : 2);
			if (split.size() < 2) {
				SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: EXCEPTIONS <add|del|list> [ip] [dnsbl|channel|geoip] [amount]");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else {
				if (strcasecmp(split[1].c_str(), "ADD") == 0) {
					Oper oper;
					const bool nodrop = (split.size() > 3 && strcasecmp(split[3].c_str(), "nodrop") == 0);
					if (nodrop && split.size() == 4)
						split.push_back("1");
					if (split.size() < 5) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: EXCEPTIONS <add|del|list> [ip] [dnsbl|channel|geoip] [amount]");
						return;
					} else if (strcasecmp(split[3].c_str(), "dnsbl") != 0 && strcasecmp(split[3].c_str(), "channel") != 0 && strcasecmp(split[3].c_str(), "geoip") != 0 && nodrop == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :Excepción incorrecta (solo se permite: dnsbl, channel, geoip, nodrop)");
						return;
					} else if (nodrop && (DB::EscapeChar(split[2]) == true || Utils::checknick(split[2]) == false || NickServ::IsRegistered(split[2]) == false)) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :El nick " + split[2] + " no es válido o no está registrado.");
						return;
					} else if (OperServ::IsException(split[2], split[3]) == true) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The exception already exists."));
						return;
					} else if (split[4].empty() || split[4].find_first_not_of("0123456789") != string::npos) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Incorrect EXCEPTION ( the parameter must be a number )"));
						return;
					}
					std::transform(split[3].begin(), split[3].end(), split[3].begin(), ::tolower);
					std::string sql = "INSERT INTO EXCEPTIONS (IP, OPTION, VALUE, ADDED, DATE) VALUES ('" + split[2] + "', '" + split[3] + "', " + split[4] + ", '" + user->mNickName + "', " + std::to_string(time(0)) + ");";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record can not be inserted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					oper.GlobOPs(Utils::make_string("", "EXCEPTION %s inserted by nick: %s.", split[2].c_str(), user->mNickName.c_str()));
				} else if (strcasecmp(split[1].c_str(), "DEL") == 0) {
					Oper oper;
					if (split.size() < 4) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: EXCEPTIONS <add|del|list> [ip] [dnsbl|channel|geoip] [amount]");
						return;
					}
					std::transform(split[3].begin(), split[3].end(), split[3].begin(), ::tolower);
					if (OperServ::IsException(split[2], split[3]) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is not EXCEPTION with such IP."));
						return;
					}
					std::string sql = "DELETE FROM EXCEPTIONS WHERE IP='" + split[2] + "'  AND OPTION='" + split[3] + "';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record cannot be deleted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					oper.GlobOPs(Utils::make_string("", "EXCEPTION %s deleted by nick: %s.", split[2].c_str(), user->mNickName.c_str()));
				} else if (strcasecmp(split[1].c_str(), "LIST") == 0) {
					if (split.size() < 3) {
						SendSyntax(user, config["operserv"].as<std::string>(), "Syntax: EXCEPTIONS <add|del|list> [ip] [dnsbl|channel|geoip] [amount]");
						return;
					}
					vector<vector<string> > result;
					std::replace( split[2].begin(), split[2].end(), '*', '%');
					string sql = "SELECT IP, ADDED, DATE, OPTION, VALUE FROM EXCEPTIONS WHERE IP LIKE '" + split[2] + "'  ORDER BY IP;";
					result = DB::SQLiteReturnVectorVector(sql);
					if (result.size() == 0) {
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no EXCEPTIONS."));
						return;
					}
					for(vector<vector<string> >::iterator it = result.begin(); it < result.end(); ++it)
					{
						vector<string> row = *it;
						time_t time = stoi(row.at(2));
						std::string cuando = Utils::Time(time);
						user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "\002%s\002 added by %s option: %s value: %s since: %s", row.at(0).c_str(), row.at(1).c_str(), row.at(3).c_str(), row.at(4).c_str(), cuando.c_str()));
					}
				}
			}
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_OS);
}
