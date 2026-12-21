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
#include "module.h"
#include "db.h"
#include "Server.h"
#include "oper.h"
#include "Utils.h"
#include "spamserv.h"
#include "services.h"
#include "base64.h"
#include "Config.h"
#include "sha256.h"
#include "staffrank.h"
#include <map>
extern std::map<std::string, unsigned int> bForce;
#include <random>
#include <algorithm>

// Codigo de confirmacion de DROP: lo genera el propio comando, vale 60 s, es de un solo uso y solo sirve para ese IRCop y ese objetivo.
namespace {
struct DropCodigo { std::string objetivo; std::string codigo; time_t caduca; };
std::map<std::string, DropCodigo> dropCodigos;
std::string DropMinus(std::string s) { std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return std::tolower(c); }); return s; }
std::string DropNuevoCodigo() {
	static const char abc[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
	std::random_device rd;
	std::string c;
	for (int i = 0; i < 6; i++)
		c += abc[rd() % (sizeof(abc) - 1)];
	return c;
}
// true: el codigo recibido es el vigente (y se consume). false: hay que pedir uno nuevo.
bool DropCodigoValido(const std::string &quien, const std::string &objetivo, const std::string &recibido) {
	const time_t ahora = time(0);
	for (auto it = dropCodigos.begin(); it != dropCodigos.end();) {
		if (it->second.caduca < ahora) it = dropCodigos.erase(it); else ++it;
	}
	auto it = dropCodigos.find(DropMinus(quien));
	if (it == dropCodigos.end())
		return false;
	const bool ok = (it->second.objetivo == DropMinus(objetivo) && it->second.codigo == recibido);
	dropCodigos.erase(it);
	return ok;
}
}
#include "expiry.h"
#include "chanmodes.h"
#include <regex>
#include <set>

using namespace std;

// Sintaxis (texto en ingles, se traduce) de los comandos que pasan por cchk(); conCmd = lleva %s con el comando
static const char *SintaxisCS(const std::string &c, bool &conCmd) {
	if (c == "AKICK") { conCmd = false; return "Syntax: AKICK <#channel> <add|del|list|enforce> [mask] [reason]"; }
	if (c == "UNBAN") { conCmd = true; return "Syntax: %s <#channel>"; }
	if (c == "INVITE") { conCmd = true; return "Syntax: %s <#channel>"; }
	if (c == "DELACCESS") { conCmd = true; return "Syntax: %s <#channel>"; }
	if (c == "CLEAR") { conCmd = false; return "Syntax: CLEAR <#channel> <MODES|BANS|OPS|HALFOPS|VOICES|USERS|TOPIC>"; }
	if (c == "LEVELS") { conCmd = false; return "Syntax: LEVELS <#channel> <SET <option> <VOP|HOP|AOP|SOP|FOUNDER>|LIST|RESET [option]>"; }
	if (c == "SET") { conCmd = false; return "Syntax: SET <#channel> <option> <value>"; }
	return nullptr;
}

class CMD_CS : public Module
{
	public:
	CMD_CS() : Module("CS", 50, false) {};
	~CMD_CS() {};
	virtual void command(User *user, std::string message) override {
		message=message.substr(message.find_first_of(" \t")+1);
		
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		
		if (split.size() == 0)
			return;

		std::string cmd = split[0];
		std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper); if (cmd != "HELP") DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa" + DebugServ::BLUE + " CHaN " + DebugServ::RED + cmd + DebugServ::C + (split.size() > 1 ? " " + split[1] : std::string("")));
		if (UnknownCommand(user, config["chanserv"].as<std::string>(), cmd, {"AKICK","AOP","CLEAR","DELACCESS","FORBID","INVITE","LEVELS","LISTFORBID","LISTSUSPEND","SUSPEND","UNBAN","UNFORBID","UNSUSPEND","DEHALFOP","DEOP","DEVOICE","DROP","HALFOP","HELP","HOP","INFO","KEY","MODE","OP","REGISTER","SET","SOP","TOPIC","TRANSFER","VOICE","VOP"})) return;
		const std::string csvc = config["chanserv"].as<std::string>();
		auto cavi = [&](const std::string &t) { user->deliver(":" + csvc + " NOTICE " + user->mNickName + " :" + t); };
		auto cexec = [](std::string sql) {
			if (DB::SQLiteNoReturn(sql) == false) return false;
			if (config["database"]["cluster"].as<bool>() == false) {
				sql = "DB " + DB::GenerateID() + " " + sql;
				DB::AlmacenaDB(sql);
				Server::Send(sql);
			}
			return true;
		};
		// Comprobaciones comunes: canal registrado, usuario identificado y acceso minimo (1 VOP, 2 HOP, 3 AOP, 4 SOP, 5 fundador)
		auto cchk = [&](size_t minArgs, int minAcc, bool needHub) -> bool {
			if (split.size() < minArgs) { bool conCmd = false; const char *sx = SintaxisCS(cmd, conCmd); if (sx) SendSyntax(user, config["chanserv"].as<std::string>(), sx, conCmd ? cmd.c_str() : nullptr); else cavi(Utils::make_string(user->mLang, "More data is needed.")); return false; }
			if (Utils::checkchan(split[1]) == false || DB::EscapeChar(split[1]) == true || ChanServ::IsRegistered(split[1]) == false) { cavi(Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str())); return false; }
			if (ChanServ::IsSuspended(split[1]) == true && user->getMode('o') == false) { cavi(Utils::make_string(user->mLang, "The channel %s is suspended.", split[1].c_str())); return false; }
			if (user->getMode('r') == false) { cavi(Utils::make_string(user->mLang, "To make this action, you need identify first.")); return false; }
			if (needHub && Server::HUBExiste() == false) { cavi(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode.")); return false; }
			if (ChanServ::UserAccess(user, split[1]) < minAcc) { cavi(Utils::make_string(user->mLang, "You do not have enough access.")); return false; }
			return true;
		};
		
		if (cmd == "HELP") {
			if (split.size() == 1) {
				SendHelpBlock(user, config["chanserv"].as<std::string>(), "cs",
					{"CHaN te permite administrar los canales registrados.", "Para registrar un canal, usa /msg CReG REGISTER."},
					{{"Comandos para los usuarios:", {{"DROP", "Elimina el registro de tu canal: DROP <#canal> (te da un código; repítelo con él para confirmar)."}, {"UNBAN", "Quita los bans que te afectan en un canal."}, {"INVITE", "Te invita a un canal."}, {"DELACCESS", "Te quita de la lista de acceso de un canal."}, {"CLEAR", "Limpia modos, bans, ops, voces, usuarios o topic."}, {"MODE", "Cambia los modos de un canal."}, {"TOPIC", "Cambia el topic de un canal."}, {"KEY", "Pone o quita la clave de un canal."}, {"TRANSFER", "Cede un canal a otro nick."}, {"VOP", "Gestiona la lista de voices (+v)."}, {"HOP", "Gestiona la lista de halfops (+h)."}, {"AOP", "Gestiona la lista de operadores (+o)."}, {"SOP", "Gestiona la lista de super operadores."}, {"AKICK", "Gestiona la lista de expulsión automática."}, {"OP", "Da @ a un usuario."}, {"DEOP", "Quita @ a un usuario."}, {"HALFOP", "Da % a un usuario."}, {"DEHALFOP", "Quita % a un usuario."}, {"VOICE", "Da + a un usuario."}, {"DEVOICE", "Quita + a un usuario."}}}, {"Comandos informativos:", {{"INFO", "Muestra información de un canal."}}}, {"Opciones del canal:", {{"SET", "Cambia las opciones del canal."}, {"LEVELS", "Cambia el rango mínimo de cada acción."}}}, {"Comandos para IRCops:", {{"DROP", "Elimina cualquier canal registrado (ADMIN y ROOT): DROP <#canal> (te da un código; repítelo con él para confirmar)."}, {"SUSPEND", "Suspende un canal."}, {"UNSUSPEND", "Quita la suspensión."}, {"LISTSUSPEND", "Lista los canales suspendidos."}, {"FORBID", "Prohíbe un canal."}, {"UNFORBID", "Quita la prohibición."}, {"LISTFORBID", "Lista los canales prohibidos."}}}},
					{});
				return;
			} else if (split.size() > 1) {
				std::string comando = split[1];
				std::transform(comando.begin(), comando.end(), comando.begin(), ::toupper);
				if (HelpRankDenied(user, config["chanserv"].as<std::string>(),
					(comando == "LISTSUSPEND" || comando == "LISTFORBID") ? 1 :
					(comando == "SUSPEND" || comando == "UNSUSPEND" || comando == "FORBID" || comando == "UNFORBID") ? 2 : 0))
					return;
				if (comando == "REGISTER") {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "REGISTER is now handled by CReG: /cr REGISTER <#channel> [description]"));
					return;
				} else if (comando == "DROP") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "DROP", "Elimina el registro de un canal con todos sus datos (accesos, AKICK, niveles, memos). Pide confirmación: el primer DROP no borra nada y te da un código válido 60 segundos; vuelve a escribir el comando con ese código para eliminar. El fundador debe estar dentro del canal con @; un ADMIN o ROOT puede eliminar cualquier canal registrado sin estar dentro.", "drop <#canal> [código]");
					return;
				} else if (comando == "LEVELS") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "LEVELS", "Cambia el rango mínimo (VOP, HOP, AOP, SOP o FOUNDER) que hace falta para cada acción: AUTOOP, AUTOHALFOP, AUTOVOICE, OPDEOP, HALFOPDEHALFOP, VOICEDEVOICE, UNBAN, INVITE, AKICK, ACC-CHANGE, SET y CLEAR. LIST las muestra y RESET las devuelve a su valor original. Solo el fundador.", "levels #canal <set opción rango|list|reset [opción]>");
					return;
				} else if (comando == "SUSPEND" || comando == "UNSUSPEND" || comando == "LISTSUSPEND") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), comando, "Suspende un canal: nadie tiene privilegios y no se puede administrar, salvo los IRCops. UNSUSPEND lo libera. Solo IRCops.", "suspend #canal motivo | unsuspend #canal | listsuspend");
					return;
				} else if (comando == "FORBID" || comando == "UNFORBID" || comando == "LISTFORBID") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), comando, "Prohíbe un canal: se borra su registro, se expulsa a los usuarios y nadie salvo los IRCops puede entrar ni registrarlo. Solo IRCops.", "forbid #canal motivo | unforbid #canal | listforbid");
					return;
				} else if (comando == "UNBAN") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "UNBAN", "Quita los bans que te afectan en un canal. Hace falta acceso de AOP o superior. No toca los AKICK.", "unban <#canal>");
					return;
				} else if (comando == "INVITE") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "INVITE", "CHaN te invita a un canal en el que no estás. Hace falta acceso de AOP o superior.", "invite <#canal>");
					return;
				} else if (comando == "DELACCESS") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "DELACCESS", "Te quita a ti mismo de la lista de acceso de un canal. El fundador no puede usarlo: usa TRANSFER.", "delaccess <#canal>");
					return;
				} else if (comando == "CLEAR") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "CLEAR", "Limpia el canal. MODES: reinicia los modos (+nt). BANS: quita todos los bans. OPS, HALFOPS, VOICES: quita @, % o +. USERS: expulsa a todos menos a ti y a los IRCops. TOPIC: restaura el topic guardado. Solo el fundador o un IRCop.", "clear <#canal> <modes|bans|ops|halfops|voices|users|topic>");
					return;
				} else if (comando == "MODE") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "MODE", "Cambia los modos de un canal.", "mode <#canal> <+|->mode");
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :Modes: FLOOD ONLYREG AUTOVOICE MODERATED ONLYSECURE NONICKCHANGE ONLYWEB COUNTRY ONLYACCESS");
					return;
				} else if (comando == "VOP") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "VOP", "Gestiona la lista de voices (+v).", "vop #canal <add|del|list> [nick]");
					return;
				} else if (comando == "HOP") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "HOP", "Gestiona la lista de halfops (+h).", "hop #canal <add|del|list> [nick]");
					return;
				} else if (comando == "AOP") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "AOP", "Gestiona la lista de operadores (+o).", "aop #canal <add|del|list> [nick]");
					return;
				} else if (comando == "SOP") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "SOP", "Gestiona la lista de super operadores.", "sop #canal <add|del|list> [nick]");
					return;
				} else if (comando == "TOPIC") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "TOPIC", "Cambia el topic de un canal.", "topic #canal <topic>");
					return;
				} else if (comando == "KEY") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "KEY", "Pone o quita la clave de un canal.", "key #canal <clave|off>");
					return;
				} else if (comando == "AKICK") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "AKICK", "Gestiona la lista de expulsión automática. ADD y DEL no expulsan a nadie que ya esté dentro; ENFORCE expulsa de golpe a quienes ya están dentro y coinciden con algún AKICK (no afecta a IRCops ni a bots).", "akick #canal <add|del|list|enforce> [máscara] [motivo]");
					return;
				} else if (comando == "OP") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "OP", "Da @ a un usuario.", "op #canal <nick>");
					return;
				} else if (comando == "DEOP") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "DEOP", "Quita @ a un usuario.", "deop #canal <nick>");
					return;
				} else if (comando == "HALFOP") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "HALFOP", "Da % a un usuario.", "halfop #canal <nick>");
					return;
				} else if (comando == "DEHALFOP") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "DEHALFOP", "Quita % a un usuario.", "dehalfop #canal <nick>");
					return;
				} else if (comando == "VOICE") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "VOICE", "Da + a un usuario.", "voice #canal <nick>");
					return;
				} else if (comando == "DEVOICE") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "DEVOICE", "Quita + a un usuario.", "devoice #canal <nick>");
					return;
				} else if (comando == "INFO") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "INFO", "Muestra la información de un canal: estado, fundador, fechas de registro y último uso, caducidad y opciones.", "info #canal");
					return;
				} else if (comando == "SET") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "SET", "Cambia las opciones de un canal registrado. TOPICLOCK: el topic solo se cambia con /msg CHaN TOPIC. KEEPTOPIC: el topic que ponen los usuarios se guarda y se restaura. DEFTOPIC: se restaura siempre el topic de CHaN TOPIC (anula KEEPTOPIC). PRIVATE: oculta el último topic en INFO. SECURE: el acceso solo vale si el usuario está identificado. SECUREOPS, SECUREHALFOPS y SECUREVOICES: quien no esté en la lista de acceso no puede tener @, % o +. DEBUG: CHaN avisa al canal cuando se usan sus comandos. AUTOLIMIT: pone +l automáticamente (usuarios + 3). MLOCK: fija los modos del canal (+modos-modos [parámetros], por ejemplo +nt-i o +ntl-i 20); CHaN no deja cambiarlos, y sin valor se borra. DESC, URL, EMAIL y ENTRYMSG (<nick> se sustituye por el nick; sin valor se borra) y SUCCESSOR (nick que hereda el canal si el fundador borra su nick; solo el fundador). Las demás las pueden cambiar el fundador y los SOP." + std::string(StaffRankOf(user) >= 1 ? " NOEXPIRE solo lo cambia un IRCop." : ""), "set #canal <opción> <on|off|valor>");
					return;
				} else if (comando == "TRANSFER") {
					SendHelpTopic(user, config["chanserv"].as<std::string>(), "TRANSFER", "Cede un canal a otro nick.", "transfer #canal <nick>");
					return;
				} else {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no help for that command."));
					return;
				}
			}
		} else if (cmd == "REGISTER") {
			user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "REGISTER is now handled by CReG: /cr REGISTER <#channel> [description]"));
			return;
		} else if (cmd == "DROP") {
			if (split.size() < 2) {
				SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: DROP <#channel> [code]");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (StaffRankOf(user) >= 3 && (Utils::checkchan(split[1]) == false || DB::EscapeChar(split[1]) == true)) {
				// ADMIN y ROOT eliminan cualquier canal registrado sin estar dentro
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel name is not valid."));
				return;
			} else if (StaffRankOf(user) >= 3 && ChanServ::IsRegistered(split[1]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str()));
				return;
			} else if (StaffRankOf(user) < 3 && ChanServ::CanRegister(user, split[1]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You need to be into the channel and got @ to make %s.", "DROP"));
				return;
			} else if (StaffRankOf(user) < 3 && ChanServ::IsFounder(user->mNickName, split[1]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You are not the founder of the channel."));
				return;
			} else {
				// Confirmacion: el primer DROP no borra nada y da un codigo; el segundo, con ese codigo, borra.
				if (split.size() < 3) {
					const int accesos = DB::SQLiteReturnInt("SELECT COUNT(*) FROM ACCESS WHERE CANAL='" + split[1] + "';");
					const int akicks = DB::SQLiteReturnInt("SELECT COUNT(*) FROM AKICK WHERE CANAL='" + split[1] + "';");
					const std::string codigo = DropNuevoCodigo();
					dropCodigos[DropMinus(user->mNickName)] = DropCodigo{DropMinus(split[1]), codigo, time(0) + 60};
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :Vas a ELIMINAR el canal " + split[1] + " con sus datos (accesos: " + std::to_string(accesos) + ", AKICK: " + std::to_string(akicks) + "). No se puede deshacer.");
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :Para confirmar, en los próximos 60 segundos escribe: DROP " + split[1] + " " + codigo);
					return;
				}
				if (DropCodigoValido(user->mNickName, split[1], split[2]) == false) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :Código incorrecto o caducado. No se ha eliminado nada. Escribe DROP " + split[1] + " para obtener uno nuevo.");
					return;
				}
				if (StaffRankOf(user) >= 3 && ChanServ::IsFounder(user->mNickName, split[1]) == false)
					DebugServ::say("DROP", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "elimina el canal" + DebugServ::BLUE + " " + split[1]);
				string sql = "DELETE FROM CANALES WHERE NOMBRE='" + split[1] + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s cannot be deleted. Please contact with an iRCop.", split[1].c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				sql = "DELETE FROM ACCESS WHERE CANAL='" + split[1] + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s cannot be deleted. Please contact with an iRCop.", split[1].c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				sql = "DELETE FROM AKICK WHERE CANAL='" + split[1] + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s cannot be deleted. Please contact with an iRCop.", split[1].c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				cexec("DELETE FROM CHANINFO WHERE CANAL='" + split[1] + "';");
				cexec("DELETE FROM CHANLEVELS WHERE CANAL='" + split[1] + "';");
				cexec("DELETE FROM CHANFIX WHERE CANAL='" + split[1] + "';");
				MemoServ::DropChannel(split[1]);
				SpamServ::Unregister(split[1]);
				sql = "DELETE FROM CMODES WHERE CANAL='" + split[1] + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s cannot be deleted. Please contact with an iRCop.", split[1].c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s has been deleted.", split[1].c_str()));
				Channel* chan = Channel::GetChannel(split[1]);
				if (chan) {
					if (chan->getMode('r') == true) {
						chan->setMode('r', false);
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " -r");
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " -r");
					}
				}
			}
		} else if (cmd == "VOP" || cmd == "HOP" || cmd == "AOP" || cmd == "SOP") {
			if (split.size() < 3) {
				SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: %s <#channel> <add|del|list> [nick]", cmd.c_str());
				return;
			} else if (ChanServ::IsRegistered(split[1]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str()));
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (ChanServ::Access(user->mNickName, split[1]) < ChanServ::Level(split[1], "ACC-CHANGE", 4)) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else {
				if (strcasecmp(split[2].c_str(), "ADD") == 0) {
					if (split.size() < 4) {
						SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: %s <#channel> <add|del|list> [nick]", cmd.c_str());
						return;
					} else if (NickServ::IsRegistered(split[3]) == false) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is not registered.", split[3].c_str()));
						return;
					} else if (NickServ::GetOption("NOACCESS", split[3]) == true) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The option NOACCESS is enabled for this user."));
						return;
					}
					if (ChanServ::Access(split[3], split[1]) != 0) {
						string acceso;
						switch (ChanServ::Access(split[3], split[1])) {
							case 1: acceso = "VOP"; break;
							case 2: acceso = "HOP"; break;
							case 3: acceso = "AOP"; break;
							case 4: acceso = "SOP"; break;
							case 5: acceso = "FUNDADOR"; break;
							default: acceso = "NINGUNO"; break;
						}
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nickname has already access: %s", acceso.c_str()));
						return;
					} else {
						string sql = "INSERT INTO ACCESS VALUES ('" + split[1] + "', '" + cmd + "', '" + split[3] + "', '" + user->mNickName + "');";
						if (DB::SQLiteNoReturn(sql) == false) {
							user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Cannot insert the record."));
							return;
						}
						if (config["database"]["cluster"].as<bool>() == false) {
							sql = "DB " + DB::GenerateID() + " " + sql;
							DB::AlmacenaDB(sql);
							Server::Send(sql);
						}
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record has been inserted."));
						User *target = User::GetUser(split[3]);
						if (target)
							ChanServ::CheckModes(target, split[1]);
					}
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "%s has been given to %s", cmd.c_str(), split[3].c_str()));
				} else if (strcasecmp(split[2].c_str(), "DEL") == 0) {
					if (split.size() < 4) {
						SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: %s <#channel> <add|del|list> [nick]", cmd.c_str());
						return;
					}
					if (ChanServ::Access(split[3], split[1]) == 0) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The user do not have access."));
						return;
					}
					string sql = "DELETE FROM ACCESS WHERE USUARIO='" + split[3] + "'  AND CANAL='" + split[1] + "'  AND ACCESO='" + cmd + "';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record cannot be deleted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					User *target = User::GetUser(split[3]);
					if (target)
						ChanServ::CheckModes(target, split[1]);
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "%s has been removed to %s", cmd.c_str(), split[3].c_str()));
				} else if (strcasecmp(split[2].c_str(), "LIST") == 0) {
					vector<vector<string> > result;
					string sql = "SELECT USUARIO, ADDED FROM ACCESS WHERE CANAL='" + split[1] + "' AND ACCESO='" + cmd + "' ORDER BY USUARIO;";
					result = DB::SQLiteReturnVectorVector(sql);
					if (result.size() == 0) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no access of %s", cmd.c_str()));
						return;
					}
					for(vector<vector<string> >::iterator it = result.begin(); it < result.end(); ++it)
					{
						vector<string> row = *it;
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "\002%s\002 accessed by %s", row.at(0).c_str(), row.at(1).c_str()));
					}
				}
				return;
			}
		} else if (cmd == "TOPIC") {
			if (split.size() < 3) {
				SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: TOPIC <#channel> <topic>");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (ChanServ::IsRegistered(split[1]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str()));
				return;
			} else if (ChanServ::Access(user->mNickName, split[1]) < 3) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else {
				int pos = 7 + split[1].length();
				string topic = message.substr(pos);
				if (topic.length() > 250) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The topic is too long."));
					return;
				}
				string sql = "UPDATE CANALES SET TOPIC='" + encode_base64((const unsigned char*)topic.c_str(), topic.length()) + "' WHERE NOMBRE='" + split[1] + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The topic can not be changed."));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				Channel* chan = Channel::GetChannel(split[1]);
				if (chan) {
					chan->mTopic = topic;
					chan->broadcast(":" + config["chanserv"].as<std::string>() + " 332 " + user->mNickName + " " + chan->name + " :" + topic);
					chan->broadcast(":" + config["chanserv"].as<std::string>() + " 333 " + user->mNickName + " " + chan->name + " " + config["chanserv"].as<std::string>() + " " + std::to_string(time(0)));
				}
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The topic has changed."));
				return;
			}
		} else if (cmd == "AKICK") {
			if (split.size() < 3) {
				SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: AKICK <#channel> <add|del|list|enforce> [mask] [reason]");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (ChanServ::IsRegistered(split[1]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str()));
				return;
			} else if (ChanServ::Access(user->mNickName, split[1]) < 4) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else {
				if (strcasecmp(split[2].c_str(), "ADD") == 0) {
					if (split.size() < 5) {
						SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: AKICK <#channel> <add|del|list|enforce> [mask] [reason]");
						return;
					}
					if (ChanServ::IsAKICK(split[3], split[1]) != 0) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The mask already got AKICK."));
						return;
					} else {
						int posicion = 4 + cmd.length() + split[1].length() + split[2].length() + split[3].length();
						string motivo = message.substr(posicion);
						if (DB::EscapeChar(motivo) == true || DB::EscapeChar(split[3]) == true) {
							user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The reason or the mask contains no-valid characters."));
							return;
						}
						string sql = "INSERT INTO AKICK VALUES ('" + split[1] + "', '" + split[3] + "', '" + motivo + "', '" + user->mNickName + "');";
						if (DB::SQLiteNoReturn(sql) == false) {
							user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The AKICK can not be inserted."));
							return;
						}
						if (config["database"]["cluster"].as<bool>() == false) {
							sql = "DB " + DB::GenerateID() + " " + sql;
							DB::AlmacenaDB(sql);
							Server::Send(sql);
						}
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record has been inserted."));
					}
				} else if (strcasecmp(split[2].c_str(), "DEL") == 0) {
					if (split.size() < 4) {
						SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: AKICK <#channel> <add|del|list|enforce> [mask] [reason]");
						return;
					}
					if (ChanServ::IsAKICK(split[3], split[1]) == 0) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The user do not have AKICK."));
						return;
					}
					string sql = "DELETE FROM AKICK WHERE MASCARA='" + split[3] + "'  AND CANAL='" + split[1] + "';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The record cannot be deleted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The AKICK for %s has been deleted.", split[3].c_str()));
				} else if (strcasecmp(split[2].c_str(), "ENFORCE") == 0) {
				if (!cchk(2, ChanServ::Level(split[1], "AKICK", 4), false)) return;
				if (Channel::FindChannel(split[1]) == false) { cavi(Utils::make_string(user->mLang, "The channel %s is not open.", split[1].c_str())); return; }
				Channel *chan = Channel::GetChannel(split[1]);
				auto akicks = DB::SQLiteReturnVectorVector("SELECT MASCARA, MOTIVO FROM AKICK WHERE CANAL='" + chan->name + "';");
				std::vector<User *> lista(chan->users.begin(), chan->users.end());
				int echados = 0;
				for (User *u : lista) {
					if (u->getMode('o') || u->getMode('B')) continue;
					std::string m1 = u->mNickName + "!" + u->mIdent + "@" + u->mCloak, m2 = u->mNickName + "!" + u->mIdent + "@" + u->mvHost;
					std::transform(m1.begin(), m1.end(), m1.begin(), ::tolower);
					std::transform(m2.begin(), m2.end(), m2.begin(), ::tolower);
					for (auto &a : akicks) {
						if (a.size() < 2) continue;
						std::string pat = a[0];
						std::transform(pat.begin(), pat.end(), pat.begin(), ::tolower);
						if (Utils::Match(pat.c_str(), m1.c_str()) == 1 || Utils::Match(pat.c_str(), m2.c_str()) == 1) {
							std::string motivo = a[1];
							if (motivo.empty() || motivo.find_first_of("\r\n") != std::string::npos) motivo = "AKICK";
							u->kick(user->mNickName, u->mNickName, "AKICK: " + motivo, chan);
							Server::Send("SKICK " + user->mNickName + " " + chan->name + " " + u->mNickName + " AKICK: " + motivo);
							echados++;
							break;
						}
					}
				}
				cavi(Utils::make_string(user->mLang, "ENFORCE: %d users have been kicked from %s.", echados, chan->name.c_str()));
				} else if (strcasecmp(split[2].c_str(), "LIST") == 0) {
					vector<vector<string> > result;
					string sql = "SELECT MASCARA, ADDED, MOTIVO FROM AKICK WHERE CANAL='" + split[1] + "' ORDER BY MASCARA;";
					result = DB::SQLiteReturnVectorVector(sql);
					if (result.size() == 0) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "AKICK list of channel %s is empty.", split[1].c_str()));
						return;
					}
					for(vector<vector<string> >::iterator it = result.begin(); it < result.end(); ++it)
					{
						vector<string> row = *it;
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "\002%s\002 updated by %s. Reason: %s", row.at(0).c_str(), row.at(1).c_str(), row.at(2).c_str()));
					}
				}
				return;
			}
		} else if (cmd == "OP" || cmd == "DEOP" || cmd == "HALFOP" || cmd == "DEHALFOP" || cmd == "VOICE" || cmd == "DEVOICE") {
			if (split.size() < 3) {
				SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: %s <#channel> <nick>", cmd.c_str());
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (ChanServ::IsRegistered(split[1]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str()));
				return;
			} else if (ChanServ::Access(user->mNickName, split[1]) < ChanServ::Level(split[1], "AKICK", 4)) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else if (!User::FindUser(split[2])) {
				user->deliver(":" + config["serverName"].as<std::string>() + " 401 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick does not exist."));
				return;
			} else {
				char modo;
				bool action;
				if (cmd == "OP") {
					modo = 'o';
					action = 1;
				} else if (cmd == "DEOP") {
					modo = 'o';
					action = 0;
				} else if (cmd == "HALFOP") {
					modo = 'h';
					action = 1;
				} else if (cmd == "DEHALFOP") {
					modo = 'h';
					action = 0;
				} else if (cmd == "VOICE") {
					modo = 'v';
					action = 1;
				} else if (cmd == "DEVOICE") {
					modo = 'v';
					action = 0;
				} else
					return;

				Channel* chan = Channel::GetChannel(split[1]);
				User *target = User::GetUser(split[2]);
				
				if (!chan || !target)
					return;
				if (action == 1 && ChanServ::SecureBlocks(chan, target, modo)) {
					cavi(Utils::make_string(user->mLang, modo == 'o' ? "The nick %s cannot be opped in %s (SECUREOPS)." : modo == 'h' ? "The nick %s cannot be halfopped in %s (SECUREHALFOPS)." : "The nick %s cannot be voiced in %s (SECUREVOICES).", target->mNickName.c_str(), chan->name.c_str()));
					return;
				}
				ChanServ::DebugNotice(chan, user->mNickName + " uses " + cmd + " on " + target->mNickName);
				if (chan->IsVoice(target)) {
					if (modo == 'h' && action == 1) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " -v " + target->mNickName);
						chan->RemoveVoice(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " -v " + target->mNickName);
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " +h " + target->mNickName);
						chan->GiveHalfOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " +h " + target->mNickName);
					} else if (modo == 'o' && action == 1) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " -v " + target->mNickName);
						chan->RemoveVoice(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " -v " + target->mNickName);
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " +o " + target->mNickName);
						chan->GiveOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " +o " + target->mNickName);
					} else if (modo == 'v' && action == 1) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick already got %s.", "VOICE"));
					} else if (modo == 'v' && action == 0) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " -v " + target->mNickName);
						chan->RemoveVoice(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " -v " + target->mNickName);
					}
				} else if (chan->IsHalfOperator(target)) {
					if (modo == 'v' && action == 1) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " -h " + target->mNickName);
						chan->RemoveHalfOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " -h " + target->mNickName);
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " +v " + target->mNickName);
						chan->GiveVoice(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " +v " + target->mNickName);
					} else if (modo == 'o' && action == 1) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " -h " + target->mNickName);
						chan->RemoveHalfOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " -h " + target->mNickName);
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " +o " + target->mNickName);
						chan->GiveOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " +o " + target->mNickName);
					} else if (modo == 'h' && action == 1) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick already got %s.", "HALFOP"));
					} else if (modo == 'h' && action == 0) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " -h " + target->mNickName);
						chan->RemoveHalfOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " -h " + target->mNickName);
					}
				} else if (chan->IsOperator(target)) {
					if (modo == 'v' && action == 1) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " -o " + target->mNickName);
						chan->RemoveOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " -o " + target->mNickName);
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " +v " + target->mNickName);
						chan->GiveVoice(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " +v " + target->mNickName);
					} else if (modo == 'h' && action == 1) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " -o " + target->mNickName);
						chan->RemoveOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " -o " + target->mNickName);
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " +h " + target->mNickName);
						chan->GiveHalfOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " +h " + target->mNickName);
					} else if (modo == 'o' && action == 1) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick already got %s.", "OP"));
					} else if (modo == 'o' && action == 0) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " -o " + target->mNickName);
						chan->RemoveOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " -o " + target->mNickName);
					}
				} else if (chan->HasUser(target)) {
					if (modo == 'v' && action == 1) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " +v " + target->mNickName);
						chan->GiveVoice(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " +v " + target->mNickName);
					} else if (modo == 'h' && action == 1) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " +h " + target->mNickName);
						chan->GiveHalfOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " +h " + target->mNickName);
					} else if (modo == 'o' && action == 1) {
						chan->broadcast(":" + config["chanserv"].as<std::string>() + " MODE " + chan->name + " +o " + target->mNickName);
						chan->GiveOperator(target);
						Server::Send("CMODE " + config["chanserv"].as<std::string>() + " " + chan->name + " +o " + target->mNickName);
					} else if (action == 0){
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick do not have any mode."));
					}
				}
			}
		} else if (cmd == "KEY") {
			if (split.size() < 3) {
				SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: KEY <#channel> <key|OFF>");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (ChanServ::IsRegistered(split[1]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str()));
				return;
			} else if (ChanServ::Access(user->mNickName, split[1]) < 5) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else {
				string key = split[2];
				if (DB::EscapeChar(key) == true) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The key contains no-valid characters."));
					return;
				}
				if (key.length() > 32) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The key is too long."));
					return;
				}
				if (strcasecmp(key.c_str(), "OFF") == 0) {
					string sql = "UPDATE CANALES SET CLAVE='' WHERE NOMBRE='" + split[1] + "';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The key can not be changed."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The key has been removed.", key.c_str()));
				} else {
					string sql = "UPDATE CANALES SET CLAVE='" + key + "' WHERE NOMBRE='" + split[1] + "';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The key can not be changed."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The key has changed to: %s", key.c_str()));
				}
			}
		} else if (cmd == "MODE") {
			if (split.size() < 3) {
				SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: MODE <#channel> <+mode|-mode>");
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (ChanServ::IsRegistered(split[1]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str()));
				return;
			} else if (ChanServ::Access(user->mNickName, split[1]) < ChanServ::Level(split[1], (cmd == "OP" || cmd == "DEOP") ? "OPDEOP" : (cmd == "HALFOP" || cmd == "DEHALFOP") ? "HALFOPDEHALFOP" : "VOICEDEVOICE", 3)) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else {
				string mode = split[2].substr(1);
				std::transform(mode.begin(), mode.end(), mode.begin(), ::toupper);
				if (strcasecmp("LIST", split[2].c_str()) == 0) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The available modes are: flood, onlyreg, autovoice, moderated, onlysecure, nonickchange, onlyweb, country, onlyaccess"));
					return;
				} else if (strcasecmp("FLOOD", mode.c_str()) && strcasecmp("ONLYREG", mode.c_str()) && strcasecmp("AUTOVOICE", mode.c_str()) &&
							strcasecmp("MODERATED", mode.c_str()) && strcasecmp("ONLYSECURE", mode.c_str()) && strcasecmp("NONICKCHANGE", mode.c_str()) &&
							strcasecmp("ONLYWEB", mode.c_str()) && strcasecmp("COUNTRY", mode.c_str()) && strcasecmp("ONLYACCESS", mode.c_str())) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Unknown mode."));
					return;
				} if (split[2][0] == '+') {
					std::string sql;
					if (ChanServ::HasMode(split[1], mode) == true) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s already got the mode %s", split[1].c_str(), mode.c_str()));
						return;
					} if ((mode == "COUNTRY" || mode == "FLOOD") && split.size() != 4) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The flood mode got parameters."));
						return;
					} else if (mode == "FLOOD" && (!Utils::isnum(split[3]) || stoi(split[3]) < 1 || stoi(split[3]) > 999)) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The parameter of flood mode is incorrect."));
						return;
					} else if (mode == "FLOOD")
						sql = "UPDATE CMODES SET " + mode + "=" + split[3] + " WHERE CANAL='" + split[1] + "';";
					else if (mode == "COUNTRY")
						sql = "UPDATE CMODES SET " + mode + "='" + split[3] + "' WHERE CANAL='" + split[1] + "';";
					else
						sql = "UPDATE CMODES SET " + mode + "=1 WHERE CANAL='" + split[1] + "';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The mode can not be setted."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The mode is setted."));
					return;
				} else if (split[2][0] == '-') {
					if (ChanServ::HasMode(split[1], mode) == false) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s doesnt got the mode %s", split[1].c_str(), mode.c_str()));
						return;
					}
					string sql;
					if (mode == "COUNTRY")
						sql = "UPDATE CMODES SET " + mode + "='' WHERE CANAL='" + split[1] + "';";
					else
						sql = "UPDATE CMODES SET " + mode + "=0 WHERE CANAL='" + split[1] + "';";
					if (DB::SQLiteNoReturn(sql) == false) {
						user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The mode cannot be removed."));
						return;
					}
					if (config["database"]["cluster"].as<bool>() == false) {
						sql = "DB " + DB::GenerateID() + " " + sql;
						DB::AlmacenaDB(sql);
						Server::Send(sql);
					}
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The mode has been removed."));
					return;
				}
			}
		} else if (cmd == "INFO") {
			const std::string svc = config["chanserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
			auto fecha = [](long long t) { char b[32]; time_t tt = (time_t) t; struct tm tm; localtime_r(&tt, &tm); strftime(b, sizeof(b), "%Y-%m-%d %H:%M:%S", &tm); return std::string(b); };
			if (split.size() < 2) {
				aviso(Utils::make_string(user->mLang, "Syntax: INFO <#channel>"));
				return;
			} else if (Utils::checkchan(split[1]) == false || DB::EscapeChar(split[1]) == true) {
				aviso(Utils::make_string(user->mLang, "The channel name is not valid."));
				return;
			}
			const std::string canal = split[1];
			aviso(Utils::make_string(user->mLang, "Information on channel %s:", canal.c_str()));
			auto filas = DB::SQLiteReturnVectorVector("SELECT NOMBRE, OWNER, MODOS, TOPIC, REGISTERED, LASTUSED FROM CANALES WHERE NOMBRE='" + canal + "';");
			if (filas.empty() || filas[0].size() < 6) {
				if (ChanServ::IsForbidden(canal)) {
					std::string mo = DB::SQLiteReturnString("SELECT MOTIVO FROM CHANFORBID WHERE CANAL='" + canal + "';");
					aviso("    " + Utils::make_string(user->mLang, "Status: Forbidden"));
					aviso("    " + Utils::make_string(user->mLang, "Reason: %s", mo.empty() ? "" : decode_base64(mo).c_str()));
				} else
				aviso("    " + Utils::make_string(user->mLang, "Status: Not registered"));
			} else {
				auto &f = filas[0];
				const long long reg = atoll(f[4].c_str());
				const long long uso = atoll(f[5].c_str()) > reg ? atoll(f[5].c_str()) : reg;
				if (ChanServ::IsSuspended(canal)) {
					aviso("    " + Utils::make_string(user->mLang, "Status: Suspended"));
					std::string mo = ChanServ::GetInfo(canal, "SUSPEND");
					aviso("    " + Utils::make_string(user->mLang, "Reason: %s", mo.empty() ? "" : decode_base64(mo).c_str()));
					if (StaffRankOf(user) >= 1)
						aviso("    " + Utils::make_string(user->mLang, "Suspended by %s on %s", ChanServ::GetInfo(canal, "SUSPENDBY").c_str(), fecha(atoll(ChanServ::GetInfo(canal, "SUSPENDT").c_str())).c_str()));
				} else
					aviso("    " + Utils::make_string(user->mLang, "Status: Registered"));
				aviso("    " + Utils::make_string(user->mLang, "Founder: %s", f[1].c_str()));
				std::string desc = f[3].empty() ? std::string("") : decode_base64(f[3]);
				{ std::string d2 = ChanServ::GetInfo(canal, "DESC"); if (d2.empty() == false) desc = decode_base64(d2); }
				const std::string sucesor = ChanServ::GetInfo(canal, "SUCCESSOR");
				const std::string urlc = ChanServ::GetInfo(canal, "URL"), emailc = ChanServ::GetInfo(canal, "EMAIL"), entryc = ChanServ::GetInfo(canal, "ENTRYMSG");
				const bool privado = ChanServ::HasMode(f[0], "PRIVATE") != 0;
				if (desc.empty() == false)
					aviso("    " + Utils::make_string(user->mLang, "Description: %s", desc.c_str()));
				if (sucesor.empty() == false)
					aviso("    " + Utils::make_string(user->mLang, "Successor: %s", sucesor.c_str()));
				{ ChanModes::MLock lk = ChanModes::mlock_get(canal); if (!lk.empty()) aviso("    " + Utils::make_string(user->mLang, "Mode lock: %s", ChanModes::mlock_text(lk).c_str())); }
				if (urlc.empty() == false)
					aviso("    " + Utils::make_string(user->mLang, "URL: %s", decode_base64(urlc).c_str()));
				if (emailc.empty() == false)
					aviso("    " + Utils::make_string(user->mLang, "E-mail: %s", decode_base64(emailc).c_str()));
				if (entryc.empty() == false && StaffRankOf(user) >= 1)
					aviso("    " + Utils::make_string(user->mLang, "Entry message: %s", decode_base64(entryc).c_str()));
				aviso("    " + Utils::make_string(user->mLang, "Registered: %s", fecha(reg).c_str()));
				aviso("    " + Utils::make_string(user->mLang, "Last used: %s", fecha(uso).c_str()));
				const bool noexp = Expiry::IsNoExpire(f[0]);
				YAML::Node ex = config["expiry"];
				if (noexp)
					aviso("    " + Utils::make_string(user->mLang, "Expires: never (NOEXPIRE)"));
				else if (ex && ex["enabled"] && ex["enabled"].as<bool>(false) == true) {
					const int dias = ex["channel_days"] ? ex["channel_days"].as<int>(60) : 60;
					aviso("    " + Utils::make_string(user->mLang, "Expires on: %s", fecha(uso + (long long) dias * 86400).c_str()));
				}
				Channel *vivo = Channel::FindChannel(canal) ? Channel::GetChannel(canal) : nullptr;
				if (vivo && vivo->mTopic.empty() == false && (privado == false || StaffRankOf(user) >= 1))
					aviso("    " + Utils::make_string(user->mLang, "Last topic: %s", vivo->mTopic.c_str()));
				aviso("    " + Utils::make_string(user->mLang, "Options:"));
				for (const char *op : {"TOPICLOCK", "KEEPTOPIC", "DEFTOPIC", "PRIVATE", "SECURE", "SECUREOPS", "SECUREHALFOPS", "SECUREVOICES", "DEBUG", "AUTOLIMIT"})
					aviso(std::string("        ") + op + ": " + Utils::make_string(user->mLang, ChanServ::HasMode(f[0], op) ? "Activated" : "Deactivated"));
				aviso("        NOEXPIRE: " + Utils::make_string(user->mLang, noexp ? "Activated" : "Deactivated"));
				auto cm = DB::SQLiteReturnVectorVector("SELECT FLOOD, ONLYREG, AUTOVOICE, MODERATED, ONLYSECURE, NONICKCHANGE, ONLYWEB, COUNTRY, ONLYACCESS FROM CMODES WHERE CANAL='" + canal + "';");
				if (cm.empty() == false && cm[0].size() >= 9) {
					static const char *nombres[] = {"FLOOD", "ONLYREG", "AUTOVOICE", "MODERATED", "ONLYSECURE", "NONICKCHANGE", "ONLYWEB", "COUNTRY", "ONLYACCESS"};
					for (int i = 0; i < 9; i++) {
						const bool on = (i == 7) ? !cm[0][i].empty() : atoi(cm[0][i].c_str()) != 0;
						if (on)
							aviso(std::string("        ") + nombres[i] + ": " + (i == 7 ? cm[0][i] : Utils::make_string(user->mLang, "Activated")));
					}
				}
				if (f[2].empty() == false)
					aviso("    " + Utils::make_string(user->mLang, "Locked modes: %s", f[2].c_str()));
			}
			aviso(Utils::make_string(user->mLang, "End of the information on channel %s.", canal.c_str()));
			return;
		} else if (cmd == "UNBAN") {
			if (!cchk(2, ChanServ::Level(split.size() > 1 ? split[1] : "", "UNBAN", 3), false)) return;
			if (Channel::FindChannel(split[1]) == false) { cavi(Utils::make_string(user->mLang, "The channel %s is not open.", split[1].c_str())); return; }
			Channel *chan = Channel::GetChannel(split[1]);
			const std::string ma = ChanModes::lc(user->mNickName + "!" + user->mIdent + "@" + user->mCloak);
			const std::string mb = ChanModes::lc(user->mNickName + "!" + user->mIdent + "@" + user->mvHost);
			std::vector<Ban *> bb; std::vector<pBan *> pb;
			for (auto ban : chan->bans) { std::string m = ChanModes::lc(ban->mask()); if (Utils::Match(m.c_str(), ma.c_str()) == 1 || Utils::Match(m.c_str(), mb.c_str()) == 1) bb.push_back(ban); }
			for (auto ban : chan->pbans) { std::string m = ChanModes::lc(ban->mask()); if (Utils::Match(m.c_str(), ma.c_str()) == 1 || Utils::Match(m.c_str(), mb.c_str()) == 1) pb.push_back(ban); }
			if (bb.empty() && pb.empty()) { cavi(Utils::make_string(user->mLang, "There are no bans affecting you in %s.", chan->name.c_str())); return; }
			int n = 0;
			for (auto ban : bb) { std::string m = ban->mask(); chan->broadcast(":" + csvc + " MODE " + chan->name + " -b " + m); Server::Send("CMODE " + csvc + " " + chan->name + " -b " + m); chan->UnBan(ban); n++; }
			for (auto ban : pb) { std::string m = ban->mask(); chan->broadcast(":" + csvc + " MODE " + chan->name + " -B " + m); Server::Send("CMODE " + csvc + " " + chan->name + " -B " + m); chan->UnpBan(ban); n++; }
			cavi(Utils::make_string(user->mLang, "%d ban(s) affecting you have been removed from %s.", n, chan->name.c_str()));
			DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa UNBAN en" + DebugServ::BLUE + " " + chan->name);
			return;
		} else if (cmd == "INVITE") {
			if (!cchk(2, ChanServ::Level(split.size() > 1 ? split[1] : "", "INVITE", 3), false)) return;
			if (Channel::FindChannel(split[1]) == false) { cavi(Utils::make_string(user->mLang, "The channel %s is not open.", split[1].c_str())); return; }
			Channel *chan = Channel::GetChannel(split[1]);
			if (chan->HasUser(user)) { cavi(Utils::make_string(user->mLang, "You are already in %s.", chan->name.c_str())); return; }
			channel_mtx.lock();
			chan->invited.insert(ChanModes::lc(user->mNickName));
			channel_mtx.unlock();
			user->deliver(":" + csvc + " INVITE " + user->mNickName + " :" + chan->name);
			cavi(Utils::make_string(user->mLang, "You have been invited to %s.", chan->name.c_str()));
			DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa INVITE en" + DebugServ::BLUE + " " + chan->name);
			return;
		} else if (cmd == "DELACCESS") {
			if (!cchk(2, 0, true)) return;
			if (ChanServ::Access(user->mNickName, split[1]) >= 5 && ChanServ::IsFounder(user->mNickName, split[1])) { cavi(Utils::make_string(user->mLang, "The founder cannot remove its own access. Use TRANSFER.")); return; }
			auto fila = DB::SQLiteReturnString("SELECT ACCESO FROM ACCESS WHERE CANAL='" + split[1] + "' AND USUARIO='" + user->mNickName + "';");
			if (fila.empty()) { cavi(Utils::make_string(user->mLang, "You are not in the access list of %s.", split[1].c_str())); return; }
			if (cexec("DELETE FROM ACCESS WHERE CANAL='" + split[1] + "' AND USUARIO='" + user->mNickName + "';") == false) { cavi(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop.")); return; }
			if (Channel::FindChannel(split[1])) ChanServ::CheckModes(user, split[1]);
			cavi(Utils::make_string(user->mLang, "Your access to %s has been removed.", split[1].c_str()));
			DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa DELACCESS en" + DebugServ::BLUE + " " + split[1]);
			return;
		} else if (cmd == "CLEAR") {
			if (split.size() < 3) { cavi(Utils::make_string(user->mLang, "Syntax: CLEAR <#channel> <MODES|BANS|OPS|HALFOPS|VOICES|USERS|TOPIC>")); return; }
			if (!cchk(3, ChanServ::Level(split[1], "CLEAR", 5), false)) return;
			if (Channel::FindChannel(split[1]) == false) { cavi(Utils::make_string(user->mLang, "The channel %s is not open.", split[1].c_str())); return; }
			Channel *chan = Channel::GetChannel(split[1]);
			std::string op = split[2];
			std::transform(op.begin(), op.end(), op.begin(), ::toupper);
			if (op == "BANS") {
				std::vector<Ban *> bb(chan->bans.begin(), chan->bans.end());
				std::vector<pBan *> pb(chan->pbans.begin(), chan->pbans.end());
				for (auto ban : bb) { std::string m = ban->mask(); chan->broadcast(":" + csvc + " MODE " + chan->name + " -b " + m); Server::Send("CMODE " + csvc + " " + chan->name + " -b " + m); chan->UnBan(ban); }
				for (auto ban : pb) { std::string m = ban->mask(); chan->broadcast(":" + csvc + " MODE " + chan->name + " -B " + m); Server::Send("CMODE " + csvc + " " + chan->name + " -B " + m); chan->UnpBan(ban); }
			} else if (op == "OPS" || op == "HALFOPS" || op == "VOICES") {
				std::vector<User *> lista;
				if (op == "OPS") lista.assign(chan->operators.begin(), chan->operators.end());
				else if (op == "HALFOPS") lista.assign(chan->halfoperators.begin(), chan->halfoperators.end());
				else lista.assign(chan->voices.begin(), chan->voices.end());
				const char letra = (op == "OPS") ? 'o' : (op == "HALFOPS") ? 'h' : 'v';
				for (User *u : lista) {
					if (u->getMode('B')) continue;
					chan->broadcast(":" + csvc + " MODE " + chan->name + " -" + letra + " " + u->mNickName);
					if (letra == 'o') chan->RemoveOperator(u); else if (letra == 'h') chan->RemoveHalfOperator(u); else chan->RemoveVoice(u);
					Server::Send("CMODE " + csvc + " " + chan->name + " -" + letra + " " + u->mNickName);
				}
			} else if (op == "USERS") {
				std::vector<User *> lista(chan->users.begin(), chan->users.end());
				for (User *u : lista) {
					if (u == user || u->getMode('o') || u->getMode('B')) continue;
					u->kick(user->mNickName, u->mNickName, "CLEAR USERS", chan);
					Server::Send("SKICK " + user->mNickName + " " + chan->name + " " + u->mNickName + " CLEAR USERS");
				}
			} else if (op == "MODES") {
				std::string flags = chan->cflags;
				std::vector<char> params;
				for (auto &kv : chan->cparam) params.push_back(kv.first);
				for (char f : flags) {
					if (f == 'n' || f == 't') continue;
					if (ChanModes::apply(chan, f, false)) { chan->broadcast(":" + csvc + " MODE " + chan->name + " -" + f); Server::Send("CMODE " + csvc + " " + chan->name + " -" + std::string(1, f)); }
				}
				for (char f : params)
					if (ChanModes::apply(chan, f, false)) { chan->broadcast(":" + csvc + " MODE " + chan->name + " -" + f); Server::Send("CMODE " + csvc + " " + chan->name + " -" + std::string(1, f)); }
				for (char f : std::string("nt"))
					if (ChanModes::apply(chan, f, true)) { chan->broadcast(":" + csvc + " MODE " + chan->name + " +" + f); Server::Send("CMODE " + csvc + " " + chan->name + " +" + std::string(1, f)); }
				{ ChanModes::MLock lk = ChanModes::mlock_get(chan->name); if (!lk.empty()) ChanModes::mlock_announce(chan, csvc, ChanModes::mlock_enforce(chan, lk)); }
				ChanModes::save(chan);
			} else if (op == "TOPIC") {
				std::string guardado = DB::SQLiteReturnString("SELECT TOPIC FROM CANALES WHERE NOMBRE='" + split[1] + "';");
				std::string texto = guardado.empty() ? std::string("") : decode_base64(guardado);
				chan->mTopic = texto;
				chan->broadcast(":" + csvc + " 332 " + user->mNickName + " " + chan->name + " :" + texto);
				chan->broadcast(":" + csvc + " 333 " + user->mNickName + " " + chan->name + " " + csvc + " " + std::to_string(time(0)));
			} else {
				cavi(Utils::make_string(user->mLang, "Syntax: CLEAR <#channel> <MODES|BANS|OPS|HALFOPS|VOICES|USERS|TOPIC>"));
				return;
			}
			cavi(Utils::make_string(user->mLang, "%s has been cleared in %s.", op.c_str(), chan->name.c_str()));
			DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa CLEAR " + op + " en" + DebugServ::BLUE + " " + chan->name);
			return;
		} else if (cmd == "SUSPEND" || cmd == "UNSUSPEND" || cmd == "LISTSUSPEND" || cmd == "FORBID" || cmd == "UNFORBID" || cmd == "LISTFORBID") {
			// Solo IRCops: ver listas desde PREOPER, cambiar desde OPER
			const bool lista = (cmd == "LISTSUSPEND" || cmd == "LISTFORBID");
			if (StaffRankOf(user) < (lista ? 1 : 2)) { cavi(Utils::make_string(user->mLang, "You do not have enough access.")); return; }
			auto fecha = [](long long t) { char b[32]; time_t tt = (time_t) t; struct tm tm; localtime_r(&tt, &tm); strftime(b, sizeof(b), "%Y-%m-%d %H:%M:%S", &tm); return std::string(b); };
			if (lista) {
				const bool sus = (cmd == "LISTSUSPEND");
				auto filas = sus ? DB::SQLiteReturnVectorVector("SELECT CANAL, VALOR FROM CHANINFO WHERE CAMPO='SUSPEND' ORDER BY CANAL;") : DB::SQLiteReturnVectorVector("SELECT CANAL, MOTIVO FROM CHANFORBID ORDER BY CANAL;");
				cavi(Utils::make_string(user->mLang, sus ? "Suspended channels:" : "Forbidden channels:"));
				for (auto &f : filas)
					if (f.size() >= 2) cavi("    " + f[0] + " - " + (f[1].empty() ? std::string("") : decode_base64(f[1])));
				cavi(Utils::make_string(user->mLang, "End of the list (%d).", (int) filas.size()));
				return;
			}
			const bool poner = (cmd == "SUSPEND" || cmd == "FORBID");
			std::string motivo;
			for (size_t k = 2; k < split.size(); k++) motivo += (k > 2 ? " " : "") + split[k];
			if (split.size() < 2 || (poner && motivo.empty())) { cavi(Utils::make_string(user->mLang, poner ? "Syntax: SUSPEND|FORBID <#channel> <reason>" : "Syntax: UNSUSPEND|UNFORBID <#channel>")); return; }
			if (Utils::checkchan(split[1]) == false || DB::EscapeChar(split[1]) == true) { cavi(Utils::make_string(user->mLang, "The channel name is not valid.")); return; }
			if (Server::HUBExiste() == false) { cavi(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode.")); return; }
			if (motivo.length() > 200 || motivo.find_first_of("\r\n") != std::string::npos) { cavi(Utils::make_string(user->mLang, "The value is too long.")); return; }
			const std::string mb64 = encode_base64((const unsigned char*)motivo.c_str(), motivo.length());
			if (cmd == "SUSPEND") {
				if (ChanServ::IsRegistered(split[1]) == false) { cavi(Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str())); return; }
				if (ChanServ::IsSuspended(split[1])) { cavi(Utils::make_string(user->mLang, "The channel %s is already suspended.", split[1].c_str())); return; }
				cexec("REPLACE INTO CHANINFO (CANAL, CAMPO, VALOR) VALUES ('" + split[1] + "', 'SUSPEND', '" + mb64 + "');");
				cexec("REPLACE INTO CHANINFO (CANAL, CAMPO, VALOR) VALUES ('" + split[1] + "', 'SUSPENDBY', '" + user->mNickName + "');");
				cexec("REPLACE INTO CHANINFO (CANAL, CAMPO, VALOR) VALUES ('" + split[1] + "', 'SUSPENDT', '" + std::to_string((long long) time(0)) + "');");
				cavi(Utils::make_string(user->mLang, "The channel %s has been suspended.", split[1].c_str()));
				DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "suspende el canal" + DebugServ::BLUE + " " + split[1] + DebugServ::C + ": " + motivo);
			} else if (cmd == "UNSUSPEND") {
				if (ChanServ::IsSuspended(split[1]) == false) { cavi(Utils::make_string(user->mLang, "The channel %s is not suspended.", split[1].c_str())); return; }
				cexec("DELETE FROM CHANINFO WHERE CANAL='" + split[1] + "' AND CAMPO IN ('SUSPEND', 'SUSPENDBY', 'SUSPENDT');");
				cavi(Utils::make_string(user->mLang, "The channel %s is no longer suspended.", split[1].c_str()));
				DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "quita la suspensión del canal" + DebugServ::BLUE + " " + split[1]);
			} else if (cmd == "FORBID") {
				if (ChanServ::IsForbidden(split[1])) { cavi(Utils::make_string(user->mLang, "The channel %s is already forbidden.", split[1].c_str())); return; }
				if (ChanServ::IsRegistered(split[1])) {
					cexec("DELETE FROM CANALES WHERE NOMBRE='" + split[1] + "';");
					cexec("DELETE FROM ACCESS WHERE CANAL='" + split[1] + "';");
					cexec("DELETE FROM AKICK WHERE CANAL='" + split[1] + "';");
					cexec("DELETE FROM CMODES WHERE CANAL='" + split[1] + "';");
					cexec("DELETE FROM CHANINFO WHERE CANAL='" + split[1] + "';");
					cexec("DELETE FROM CHANLEVELS WHERE CANAL='" + split[1] + "';");
					MemoServ::DropChannel(split[1]);
				SpamServ::Unregister(split[1]);
					cexec("DELETE FROM CHANFIX WHERE CANAL='" + split[1] + "';");
				}
				cexec("REPLACE INTO CHANFORBID (CANAL, WHO, MOTIVO, TIEMPO) VALUES ('" + split[1] + "', '" + user->mNickName + "', '" + mb64 + "', " + std::to_string((long long) time(0)) + ");");
				if (Channel::FindChannel(split[1])) {
					Channel *chan = Channel::GetChannel(split[1]);
					std::vector<User *> lista(chan->users.begin(), chan->users.end());
					for (User *u : lista) {
						if (u->getMode('o') || u->getMode('B')) continue;
						u->kick(user->mNickName, u->mNickName, "FORBID: " + motivo, chan);
						Server::Send("SKICK " + user->mNickName + " " + chan->name + " " + u->mNickName + " FORBID: " + motivo);
					}
				}
				cavi(Utils::make_string(user->mLang, "The channel %s has been forbidden.", split[1].c_str()));
				DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "prohíbe el canal" + DebugServ::BLUE + " " + split[1] + DebugServ::C + ": " + motivo);
			} else {
				if (ChanServ::IsForbidden(split[1]) == false) { cavi(Utils::make_string(user->mLang, "The channel %s is not forbidden.", split[1].c_str())); return; }
				cexec("DELETE FROM CHANFORBID WHERE CANAL='" + split[1] + "';");
				cavi(Utils::make_string(user->mLang, "The channel %s is no longer forbidden.", split[1].c_str()));
				DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "quita la prohibición del canal" + DebugServ::BLUE + " " + split[1]);
			}
			return;
		} else if (cmd == "LEVELS") {
			// LEVELS <#canal> SET <opcion> <VOP|HOP|AOP|SOP|FOUNDER|DIS> | LIST | RESET [opcion]
			static const std::vector<std::pair<std::string, int>> niveles = {{"AUTOOP", 3}, {"AUTOHALFOP", 2}, {"AUTOVOICE", 1}, {"OPDEOP", 3}, {"HALFOPDEHALFOP", 3}, {"VOICEDEVOICE", 3}, {"UNBAN", 3}, {"INVITE", 3}, {"AKICK", 4}, {"ACC-CHANGE", 4}, {"SET", 4}, {"CLEAR", 5}, {"MEMO", 4}};
			auto nombreNivel = [](int n) { switch (n) { case 1: return "VOP"; case 2: return "HOP"; case 3: return "AOP"; case 4: return "SOP"; default: return "FOUNDER"; } };
			std::string sub = split.size() > 2 ? split[2] : "";
			std::transform(sub.begin(), sub.end(), sub.begin(), ::toupper);
			if (split.size() < 3 || (sub != "SET" && sub != "LIST" && sub != "RESET") || (sub == "SET" && split.size() < 5)) {
				cavi(Utils::make_string(user->mLang, "Syntax: LEVELS <#channel> <SET <option> <VOP|HOP|AOP|SOP|FOUNDER>|LIST|RESET [option]>"));
				return;
			}
			if (Utils::checkchan(split[1]) == false || DB::EscapeChar(split[1]) == true || ChanServ::IsRegistered(split[1]) == false) { cavi(Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str())); return; }
			if (sub == "LIST") {
				cavi(Utils::make_string(user->mLang, "Access levels of %s:", split[1].c_str()));
				for (auto &n : niveles) {
					int actual = ChanServ::Level(split[1], n.first, n.second);
					cavi("    " + n.first + ": " + nombreNivel(actual) + (actual != n.second ? " *" : ""));
				}
				cavi(Utils::make_string(user->mLang, "End of the levels of %s. (* = changed)", split[1].c_str()));
				return;
			}
			if (!cchk(3, 5, true)) return;
			std::string opcion;
			if (split.size() > 3) { opcion = split[3]; std::transform(opcion.begin(), opcion.end(), opcion.begin(), ::toupper); }
			int defecto = 0;
			for (auto &n : niveles) if (n.first == opcion) defecto = n.second;
			if (sub == "RESET") {
				if (opcion.empty()) {
					cexec("DELETE FROM CHANLEVELS WHERE CANAL='" + split[1] + "';");
					cavi(Utils::make_string(user->mLang, "The levels of %s have been reset.", split[1].c_str()));
				} else if (defecto == 0) {
					cavi(Utils::make_string(user->mLang, "Unknown option %s.", opcion.c_str()));
				} else {
					cexec("DELETE FROM CHANLEVELS WHERE CANAL='" + split[1] + "' AND OPCION='" + opcion + "';");
					cavi(Utils::make_string(user->mLang, "The level %s of %s has been reset.", opcion.c_str(), split[1].c_str()));
				}
				return;
			}
			if (defecto == 0) { cavi(Utils::make_string(user->mLang, "Unknown option %s.", opcion.c_str())); return; }
			std::string val = split[4];
			std::transform(val.begin(), val.end(), val.begin(), ::toupper);
			int nivel = val == "VOP" ? 1 : val == "HOP" ? 2 : val == "AOP" ? 3 : val == "SOP" ? 4 : (val == "FOUNDER" || val == "FUNDADOR" || val == "DIS") ? 5 : 0;
			if (nivel == 0) { cavi(Utils::make_string(user->mLang, "Syntax: LEVELS <#channel> <SET <option> <VOP|HOP|AOP|SOP|FOUNDER>|LIST|RESET [option]>")); return; }
			if (cexec("REPLACE INTO CHANLEVELS (CANAL, OPCION, NIVEL) VALUES ('" + split[1] + "', '" + opcion + "', " + std::to_string(nivel) + ");") == false) { cavi(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop.")); return; }
			cavi(Utils::make_string(user->mLang, "The level %s of %s is now %s.", opcion.c_str(), split[1].c_str(), nombreNivel(nivel)));
			if (Channel::FindChannel(split[1]) && opcion.rfind("AUTO", 0) == 0) {
				Channel *vivo = Channel::GetChannel(split[1]);
				std::vector<User *> us(vivo->users.begin(), vivo->users.end());
				for (User *u : us) ChanServ::CheckModes(u, split[1]);
			}
			ChanServ::DebugNotice(Channel::FindChannel(split[1]) ? Channel::GetChannel(split[1]) : nullptr, user->mNickName + " changes level " + opcion);
			DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "cambia el nivel " + opcion + " en" + DebugServ::BLUE + " " + split[1]);
			return;
		} else if (cmd == "SET") {
			// SET <#canal> <opcion> <valor>. NOEXPIRE: solo IRCops. Resto: fundador o SOP (SUCCESSOR: solo fundador)
			std::string opcion = split.size() > 2 ? split[2] : "";
			std::transform(opcion.begin(), opcion.end(), opcion.begin(), ::toupper);
			static const std::set<std::string> opcionesBool = {"NOEXPIRE", "TOPICLOCK", "SECURE", "SECUREOPS", "SECUREHALFOPS", "SECUREVOICES", "KEEPTOPIC", "DEFTOPIC", "PRIVATE", "DEBUG", "AUTOLIMIT"};
			static const std::set<std::string> opcionesTexto = {"DESC", "URL", "EMAIL", "ENTRYMSG", "SUCCESSOR"};
			const bool esBool = opcionesBool.count(opcion) > 0, esTexto = opcionesTexto.count(opcion) > 0, esMlock = (opcion == "MLOCK");
			const std::string sintaxis = "Syntax: SET <#channel> <NOEXPIRE|TOPICLOCK|SECURE|SECUREOPS|SECUREVOICES> <ON|OFF>";
			if (split.size() < 3 || (esBool == false && esTexto == false && esMlock == false) || (esBool && (split.size() < 4 || (strcasecmp(split[3].c_str(), "ON") != 0 && strcasecmp(split[3].c_str(), "OFF") != 0)))) {
				cavi(Utils::make_string(user->mLang, sintaxis.c_str()));
				cavi(Utils::make_string(user->mLang, "More options: KEEPTOPIC DEFTOPIC PRIVATE SECUREHALFOPS DEBUG AUTOLIMIT <ON|OFF>; DESC URL EMAIL ENTRYMSG SUCCESSOR [value]; MLOCK [+modes-modes [parameters]]"));
				return;
			}
			if (!cchk(3, 0, true)) return;
			const bool on = esBool && strcasecmp(split[3].c_str(), "ON") == 0;
			if (opcion == "NOEXPIRE") {
				if (StaffRankOf(user) < 2) {
					cavi(Utils::make_string(user->mLang, "Only an IRCop can change NOEXPIRE."));
					return;
				} else if (on == Expiry::IsNoExpire(split[1])) {
					cavi(Utils::make_string(user->mLang, on ? "%s is already marked as NOEXPIRE." : "%s is not marked as NOEXPIRE.", split[1].c_str()));
					return;
				} else if (Expiry::SetNoExpire(split[1], on, user->mNickName) == false) {
					cavi(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
					return;
				}
				cavi(Utils::make_string(user->mLang, on ? "%s will not expire." : "%s can expire again.", split[1].c_str()));
				DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + (on ? "pone NOEXPIRE a" : "quita NOEXPIRE a") + DebugServ::BLUE + " " + split[1]);
				return;
			}
			if (ChanServ::UserAccess(user, split[1]) < (opcion == "SUCCESSOR" ? 5 : ChanServ::Level(split[1], "SET", 4))) {
				cavi(Utils::make_string(user->mLang, opcion == "SUCCESSOR" ? "Only the founder can change the successor." : "You need to be the founder or SOP of the channel to change this option."));
				return;
			}
			Channel *vivo = Channel::FindChannel(split[1]) ? Channel::GetChannel(split[1]) : nullptr;
			if (esMlock) {
				// SET <#canal> MLOCK [+modos-modos [parametros]]: fija los modos del canal. Sin valor (o OFF) lo borra.
				auto borrar = [&]() {
					cexec("DELETE FROM CHANINFO WHERE CANAL='" + split[1] + "' AND CAMPO='MLOCK';");
					cavi(Utils::make_string(user->mLang, "The mode lock of %s has been removed.", split[1].c_str()));
					DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "quita el candado de modos de" + DebugServ::BLUE + " " + split[1]);
				};
				if (split.size() < 4 || strcasecmp(split[3].c_str(), "OFF") == 0) { borrar(); return; }
				ChanModes::MLock nuevo;
				bool signo = true;
				size_t pi = 4;
				std::string vistos;
				for (char c : split[3]) {
					if (c == '+' || c == '-') { signo = (c == '+'); continue; }
					const std::string L(1, c);
					if ((ChanModes::isflag(c) == false && ChanModes::isparam(c) == false) || (c == 'O' && user->getMode('o') == false)) {
						cavi(Utils::make_string(user->mLang, "The mode %s is unknown or cannot be locked.", L.c_str()));
						return;
					}
					if (vistos.find(c) != std::string::npos) {
						cavi(Utils::make_string(user->mLang, "The mode %s is duplicated.", L.c_str()));
						return;
					}
					vistos.push_back(c);
					if (signo == false) { nuevo.minus.push_back(c); continue; }
					if (ChanModes::isparam(c)) {
						if (pi >= split.size()) { cavi(Utils::make_string(user->mLang, "Missing parameter for the mode %s.", L.c_str())); return; }
						if (ChanModes::valid(c, split[pi]) == false) { cavi(Utils::make_string(user->mLang, "Invalid parameter for the mode +%s.", L.c_str())); return; }
						nuevo.pp[c] = split[pi++];
					} else
						nuevo.plus.push_back(c);
				}
				if (pi < split.size()) {
					cavi(Utils::make_string(user->mLang, "Syntax: SET <#channel> MLOCK [+modes-modes [parameters]]"));
					return;
				}
				if (nuevo.empty()) { borrar(); return; }
				if (cexec("REPLACE INTO CHANINFO (CANAL, CAMPO, VALOR) VALUES ('" + split[1] + "', 'MLOCK', '" + ChanModes::mlock_serialize(nuevo) + "');") == false) {
					cavi(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
					return;
				}
				if (vivo) ChanModes::mlock_announce(vivo, csvc, ChanModes::mlock_enforce(vivo, nuevo));
				cavi(Utils::make_string(user->mLang, "The mode lock of %s has been changed to %s.", split[1].c_str(), ChanModes::mlock_text(nuevo).c_str()));
				DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "fija el candado de modos de" + DebugServ::BLUE + " " + split[1] + " " + DebugServ::C + "a" + DebugServ::BLUE + " " + ChanModes::mlock_text(nuevo));
				return;
			}
			if (esTexto) {
				std::string valor;
				for (size_t k = 3; k < split.size(); k++) valor += (k > 3 ? " " : "") + split[k];
				if (valor.find_first_of("\r\n\t") != std::string::npos) { cavi(Utils::make_string(user->mLang, "The value contains invalid characters.")); return; }
				if (valor.empty()) {
					cexec("DELETE FROM CHANINFO WHERE CANAL='" + split[1] + "' AND CAMPO='" + opcion + "';");
					cavi(Utils::make_string(user->mLang, "The option %s of %s has been removed.", opcion.c_str(), split[1].c_str()));
					return;
				}
				std::string guardar;
				if (opcion == "DESC" || opcion == "ENTRYMSG") {
					if (valor.length() > (opcion == "DESC" ? 200u : 300u)) { cavi(Utils::make_string(user->mLang, "The value is too long.")); return; }
					guardar = encode_base64((const unsigned char*)valor.c_str(), valor.length());
				} else if (opcion == "URL") {
					if (valor.length() > 100 || valor.find_first_of(" '\"\\;") != std::string::npos || (valor.rfind("http://", 0) != 0 && valor.rfind("https://", 0) != 0)) { cavi(Utils::make_string(user->mLang, "The URL is not valid.")); return; }
					guardar = encode_base64((const unsigned char*)valor.c_str(), valor.length());
				} else if (opcion == "EMAIL") {
					std::transform(valor.begin(), valor.end(), valor.begin(), ::tolower);
					if (valor.length() > 100 || std::regex_match(valor, std::regex("^[_a-z0-9-]+(\\.[_a-z0-9-]+)*@[a-z0-9-]+(\\.[a-z0-9-]+)*(\\.[a-z]{2,32})$")) == false) { cavi(Utils::make_string(user->mLang, "The email seems to be wrong.")); return; }
					guardar = encode_base64((const unsigned char*)valor.c_str(), valor.length());
				} else {
					if (valor.find(' ') != std::string::npos || DB::EscapeChar(valor) == true || NickServ::IsRegistered(valor) == false) { cavi(Utils::make_string(user->mLang, "The nick %s is not registered.", valor.c_str())); return; }
					if (ChanServ::IsFounder(valor, split[1])) { cavi(Utils::make_string(user->mLang, "The founder cannot be the successor.")); return; }
					guardar = valor;
				}
				if (cexec("REPLACE INTO CHANINFO (CANAL, CAMPO, VALOR) VALUES ('" + split[1] + "', '" + opcion + "', '" + guardar + "');") == false) {
					cavi(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
					return;
				}
				cavi(Utils::make_string(user->mLang, "The option %s of %s has been changed.", opcion.c_str(), split[1].c_str()));
				DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "cambia " + opcion + " en" + DebugServ::BLUE + " " + split[1]);
				return;
			}
			if (DB::SQLiteReturnString("SELECT CANAL FROM CMODES WHERE CANAL='" + split[1] + "';") == "")
				cexec("INSERT INTO CMODES (CANAL) VALUES ('" + split[1] + "');");
			if (cexec("UPDATE CMODES SET " + opcion + "=" + (on ? "1" : "0") + " WHERE CANAL='" + split[1] + "';") == false) {
				cavi(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
				return;
			}
			if (vivo) {
				if (on && (opcion == "SECUREOPS" || opcion == "SECUREHALFOPS" || opcion == "SECUREVOICES")) ChanServ::EnforceSecure(vivo);
				if (opcion == "AUTOLIMIT") {
					if (on) ChanServ::AutoLimit(vivo);
					else if (ChanModes::apply(vivo, 'l', false)) { vivo->broadcast(":" + csvc + " MODE " + vivo->name + " -l"); Server::Send("CMODE " + csvc + " " + vivo->name + " -l"); }
				}
				ChanServ::DebugNotice(vivo, user->mNickName + " " + (on ? "enables " : "disables ") + opcion);
			}
			cavi(Utils::make_string(user->mLang, on ? "The option %s of %s is now enabled." : "The option %s of %s is now disabled.", opcion.c_str(), split[1].c_str()));
			DebugServ::say("CHANSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + (on ? "activa " : "desactiva ") + opcion + " en" + DebugServ::BLUE + " " + split[1]);
			return;
		} else if (cmd == "TRANSFER") {
			if (split.size() < 3) {
				SendSyntax(user, config["chanserv"].as<std::string>(), "Syntax: TRANSFER <#channel> <nick>");
				return;
			} else if (NickServ::IsRegistered(split[2]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The target nick is not registered."));
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (ChanServ::IsRegistered(split[1]) == false) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel %s is not registered.", split[1].c_str()));
				return;
			} else if (ChanServ::Access(user->mNickName, split[1]) < 5) {
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You do not have enough access to change founder."));
				return;
			} else {
				string sql = "UPDATE CANALES SET OWNER='" + split[2] + "' WHERE NOMBRE='" + split[1] + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The founder cannot be changed."));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				user->deliver(":" + config["chanserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The founder has changed to: %s", split[2].c_str()));
				return;
			}
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_CS);
}
