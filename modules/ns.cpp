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
#include "clones.h"
#include "debugserv.h"
#include "staffrank.h"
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
#include "mail.h"
#include "smtp.h"
#include <openssl/rand.h>
#include <map>
#include "passhash.h"
#include "expiry.h"

#include <regex>

using namespace std;

extern Memos MemoMsg;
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

// PRIVATE, QUIT, FIRMA y TLF de un nick (lo usan SET y SASET). Devuelve "" si todo va bien (y deja el aviso en ok) o el texto del error.
static std::string AplicarOpcionNick(User *user, const std::string &nick, const std::string &op, const std::string &val, std::string &ok) {
	const bool off = strcasecmp(val.c_str(), "OFF") == 0;
	auto cambio = [&](const std::string &valor) { return NickServ::SetInfo(nick, op, valor); };
	const std::string fallo = Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop.");
	if (op == "PRIVATE" || op == "QUIT") {
		if (off == false && strcasecmp(val.c_str(), "ON") != 0)
			return Utils::make_string(user->mLang, "Syntax: SET %s <ON|OFF>", op.c_str());
		if (cambio(off ? "" : "1") == false)
			return fallo;
		ok = Utils::make_string(user->mLang, off ? "%s of the nick %s is now disabled." : "%s of the nick %s is now enabled.", op.c_str(), nick.c_str());
		return "";
	}
	if (op == "FIRMA" || op == "TLF") {
		if (off == false) {
			if (val.length() > 100)
				return Utils::make_string(user->mLang, "The value is too long.");
			if (op == "FIRMA") {
				for (unsigned char c : val)
					if (c < 32 || c == 127 || c == '\'' || c == '"' || c == ';' || c == '\\')
						return Utils::make_string(user->mLang, "The value contains no valid characters.");
			} else if (std::regex_match(val, std::regex("^\\+?[0-9]{6,15}$")) == false)
				return Utils::make_string(user->mLang, "The phone number seems to be wrong.");
		}
		if (cambio(off ? "" : encode_base64((const unsigned char*) val.c_str(), val.length())) == false)
			return fallo;
		ok = Utils::make_string(user->mLang, off ? "%s of the nick %s has been deleted." : "%s of the nick %s has been changed.", op.c_str(), nick.c_str());
		return "";
	}
	return Utils::make_string(user->mLang, "Syntax: SET <PRIVATE|QUIT|FIRMA|TLF|NOEXPIRE> <value>");
}

// SENDNEWPASS: genera una contraseña aleatoria (sin caracteres que se confundan) con el generador seguro de OpenSSL
static std::string NewPassGenerate() {
	static const char alfabeto[] = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
	const unsigned int n = sizeof(alfabeto) - 1;
	std::string pass;
	while (pass.size() < 14) {
		unsigned char b;
		if (RAND_bytes(&b, 1) != 1)
			return "";
		if (b < 256 - (256 % n))	// descarta los valores que sesgarian el reparto
			pass += alfabeto[b % n];
	}
	return pass;
}

// Texto para el HTML del correo: se escapa todo lo que viene de fuera
static std::string HtmlEsc(const std::string &s) {
	std::string o;
	for (char c : s) {
		switch (c) {
			case '&': o += "&amp;"; break;
			case '<': o += "&lt;"; break;
			case '>': o += "&gt;"; break;
			case '"': o += "&quot;"; break;
			case '\'': o += "&#39;"; break;
			default: o += c;
		}
	}
	return o;
}

static const char *MP = "box-sizing:border-box;margin:0 0 10px";
static const char *MPG = "box-sizing:border-box;margin:0 0 10px;color:#777";

static std::string HtmlCaja(const std::string &contenido) {
	return std::string("<div style=\"box-sizing:border-box;margin-bottom:20px;background-color:#fff;border:1px solid #ddd;border-radius:4px\">")
		+ "<div style=\"box-sizing:border-box;padding:15px;font-family:Consolas,Menlo,monospace\">" + contenido + "</div></div>\r\n";
}

class CMD_NS : public Module
{
	public:
	CMD_NS() : Module("NS", 50, false) {};
	~CMD_NS() {};
	virtual void command(User *user, std::string message) override {
		message=message.substr(message.find_first_of(" \t")+1);
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		
		if (split.size() == 0)
			return;

		std::string cmd = split[0];
		std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper); if (cmd != "HELP") DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa" + DebugServ::BLUE + " NiCK " + DebugServ::RED + cmd + DebugServ::C + "");
		if (UnknownCommand(user, config["nickserv"].as<std::string>(), cmd, {"DROP","SUSPEND","EMAIL","FORBID","HELP","INFO","LANG","LIST","LISTFORBID","MARCA","MARCADEL","NOACCESS","NOCOLOR","NOMEMO","NOOP","ONLYREG","PASSWORD","REGISTER","SAREGISTER","SASET","SENDNEWPASS","SET","SHOWMAIL","STATUS","SWHOIS","UNFORBID","URL","VERIFY"})) return;
		
		if (cmd == "HELP") {
			if (split.size() == 1) {
				SendHelpBlock(user, config["nickserv"].as<std::string>(), "ns",
					{"NiCK te permite registrar tu nick y configurar sus opciones.", "Para usar un nick registrado, escribe /nick nick:contraseña."},
					{{"Comandos para los usuarios:", {{"REGISTER", "Registra tu nick actual con contraseña y e-mail."}, {"PASSWORD", "Cambia la contraseña de tu nick."}, {"EMAIL", "Cambia o quita el e-mail de tu nick."}, {"URL", "Cambia o quita la web de tu nick."}, {"LANG", "Cambia el idioma de los mensajes."}, {"SHOWMAIL", "Muestra u oculta tu e-mail."}, {"SET", "Cambia opciones de tu nick: PRIVATE, QUIT, FIRMA y TLF."}, {"NOMEMO", "No recibir memos."}, {"ONLYREG", "Solo recibir privados de nicks registrados."}, {"NOCOLOR", "Bloquear los mensajes con colores."}, {"NOOP", "Los servicios no te dan modos al entrar a un canal."}, {"NOACCESS", "No poder ser añadido a listas de acceso de canales."}}}, {"Comandos informativos:", {{"INFO", "Muestra la información de un nick."}, {"STATUS", "Dice si un nick está conectado, identificado o suspendido."}, {"VERIFY", "Dice si un nick es representante de la red."}}}, {"Comandos para IRCops:", {{"SAREGISTER", "Registra un nick sin confirmación: SAREGISTER <nick> <contraseña> <email>."}, {"SENDNEWPASS", "Envía una contraseña nueva por correo a un nick."}, {"SET NOEXPIRE", "Evita que tu nick caduque por inactividad: SET NOEXPIRE <ON|OFF>."}, {"SASET", "Cambia datos de otro nick: SASET <PASSWORD|EMAIL|URL|NOEXPIRE|PRIVATE|QUIT|FIRMA|TLF> <nick> <valor>."}, {"LIST", "Lista los nicks registrados que coinciden con un patrón."}, {"MARCA", "Añade una marca (nota) a un nick."}, {"MARCADEL", "Borra marcas de un nick."}, {"SWHOIS", "Añade una línea extra al WHOIS de un nick."}, {"FORBID", "Prohíbe un nick."}, {"UNFORBID", "Quita la prohibición de un nick."}, {"LISTFORBID", "Lista los nicks prohibidos."}, {"SUSPEND", "Suspende un nick: no puede identificarse y se desconecta a quien lo use (ADD / DEL / LIST)."}, {"DROP", "Elimina un nick registrado (ADMIN y ROOT): DROP <nick> (te da un código; repítelo con él para confirmar)."}}}},
					{});
				return;
			} else if (split.size() > 1) {
				std::string comando = split[1];
				std::transform(comando.begin(), comando.end(), comando.begin(), ::toupper);
				{
					// La ayuda de los comandos de IRCop solo se ve con el rango necesario
					int need = 0;
					if (comando == "LIST" || comando == "LISTFORBID") need = 1;
					else if (comando == "MARCA" || comando == "MARCADEL" || comando == "FORBID" || comando == "UNFORBID" || comando == "SENDNEWPASS" || comando == "SUSPEND") need = 2;
					else if (comando == "SWHOIS" || comando == "SASET" || comando == "DROP") need = 3;
					if (need > StaffRankOf(user)) {
						user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no help for that command."));
						return;
					}
				}
				if (comando == "REGISTER") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "REGISTER", "Registra tu nick actual. El e-mail es obligatorio.", "register <contraseña> <e-mail>");
					return;
				} else if (comando == "SUSPEND") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "SUSPEND", "Suspende un nick registrado: nadie puede identificarse con él y se desconecta a quien lo esté usando. No lo borra (para eso está DROP). No puedes suspender un nick de rango igual o superior al tuyo, salvo que seas ROOT.", "suspend <add|del|list> [nick] [motivo]");
					return;
				} else if (comando == "DROP") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "DROP", "Elimina un nick registrado con todos sus datos (opciones, accesos, canales de los que es fundador). Solo ADMIN y ROOT: un ADMIN no puede eliminar el nick de otro ADMIN ni de un ROOT. Pide confirmación: el primer DROP no borra nada y te da un código válido 60 segundos; vuelve a escribir el comando con ese código para eliminar. Los nicks protegidos con OPeR EXCEPTIONS (nodrop) no se pueden eliminar. Los usuarios no pueden eliminar su propio nick.", "drop <nick> [código]");
					return;
				} else if (comando == "EMAIL") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "EMAIL", "Cambia o quita el e-mail de tu nick.", "email <your@email.tld|off>");
					return;
				} else if (comando == "URL") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "URL", "Cambia o quita la web de tu nick.", "url <your.web.site|off>");
					return;
				} else if (comando == "NOACCESS") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "NOACCESS", "No poder ser añadido a listas de acceso de canales.", "noaccess <on|off>");
					return;
				} else if (comando == "NOMEMO") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "NOMEMO", "No recibir memos.", "nomemo <on|off>");
					return;
				} else if (comando == "NOOP") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "NOOP", "Los servicios no te dan modos al entrar a un canal.", "noop <on|off>");
					return;
				} else if (comando == "SHOWMAIL") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "SHOWMAIL", "Muestra u oculta tu e-mail.", "showmail <on|off>");
					return;
				} else if (comando == "ONLYREG") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "ONLYREG", "Solo recibir privados de nicks registrados.", "onlyreg <on|off>");
					return;
				} else if (comando == "SENDNEWPASS") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "SENDNEWPASS", "Envía por correo una contraseña nueva a un nick (OPER o superior). Úsalo cuando el dueño haya perdido la clave y compruebes que es él. Va al e-mail registrado del nick, la antigua deja de valer y, si el correo no sale, se restaura. No se puede repetir en unos minutos para el mismo nick, ni sobre IRCops de rango igual o superior.", "sendnewpass <nick>");
					return;
				} else if (comando == "PASSWORD") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "PASSWORD", "Cambia la contraseña de tu nick.", "password <nueva_contraseña>");
					return;
				} else if (comando == "INFO") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "INFO", "Muestra la información de un nick: estado, registro, última vez, caducidad, web, vHost y opciones. El e-mail solo se ve si el dueño tiene SHOWMAIL activo, si es tu nick o si eres staff.", "info [nick]");
					return;
				} else if (comando == "SET") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "SET", "Cambia opciones de tu nick. PRIVATE oculta tu información en INFO; QUIT muestra tu último mensaje de salida; FIRMA añade una firma a tu INFO; TLF guarda un teléfono que solo ves tú. Con OFF se borran." + std::string(StaffRankOf(user) >= 1 ? " Los IRCops también pueden usar SET NOEXPIRE para que su nick no caduque." : ""), "set <private|quit> <on|off> | set <firma|tlf> <texto|off> | set noexpire <on|off>");
					return;
				} else if (comando == "SASET") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "SASET", "Cambia la contraseña, el e-mail, la web, PRIVATE, QUIT, FIRMA o TLF de otro nick, o le pone NOEXPIRE ON/OFF (ADMIN o superior). Con OFF se borran. No puedes tocar nicks de rango igual o superior al tuyo, salvo que seas ROOT.", "saset <password|email|url|noexpire|private|quit|firma|tlf> <nick> <valor>");
					return;
				} else if (comando == "STATUS") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "STATUS", "Dice si un nick está conectado y si es reconocido como su dueño. Responde con un código: 0 (no conectado), 1 (conectado, no registrado o no identificado), 2 (suspendido) o 3 (identificado).", "status <nick>");
					return;
				} else if (comando == "VERIFY") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "VERIFY", "Dice si un nick es representante de la red (Pre-Operador, Operador, Administrador o ROOT).", "verify <nick>");
					return;
				} else if (comando == "LIST") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "LIST", "Lista los nicks registrados que coinciden con el patrón (máximo 50). Solo IRCops.", "list <patrón>");
					return;
				} else if (comando == "MARCA" || comando == "MARCADEL") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), comando, "MARCA añade una nota a un nick que solo ven los IRCops en su INFO (máximo 20 por nick). MARCADEL borra una por su número, o todas con ALL. MARCA desde OPER y MARCADEL desde ADMIN.", "marca <nick> <texto> | marcadel <nick> <número|all>");
					return;
				} else if (comando == "SWHOIS") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "SWHOIS", "Añade una línea extra al WHOIS de un nick registrado mientras esté identificado. Sin texto, la quita. Solo ADMIN o superior.", "swhois <nick> [texto]");
					return;
				} else if (comando == "FORBID" || comando == "UNFORBID" || comando == "LISTFORBID") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), comando, "Prohíbe un nick: nadie puede usarlo salvo los IRCops. Si estaba registrado, se borra su registro (no si es fundador de canales). Desde OPER; LISTFORBID desde PREOPER.", "forbid <nick> <motivo> | unforbid <nick> | listforbid");
					return;
				} else if (comando == "LANG") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "LANG", "Cambia el idioma de los mensajes.", "lang <idioma>");
					return;
				} else if (comando == "NOCOLOR") {
					SendHelpTopic(user, config["nickserv"].as<std::string>(), "NOCOLOR", "Bloquear los mensajes con colores.", "nocolor <on|off>");
					return;
				} else {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no help for that command."));
					return;
				}
			}
		} else if (cmd == "REGISTER") {
			if (split.size() < 3) {
				SendSyntax(user, config["nickserv"].as<std::string>(), "Syntax: REGISTER <password> <email>");
				return;
			} else if (user->getMode('r') == true) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is already registered.", user->mNickName.c_str()));
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else {
				if (DB::EscapeChar(split[1]) == true || split[1].find(":") != std::string::npos || split[1].find("!") != std::string::npos ) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The password contains no valid characters (!:;')."));
					return;
				}
				// El e-mail es obligatorio y se comprueba su formato igual que en EMAIL (en minusculas).
				std::string email = split[2];
				std::transform(email.begin(), email.end(), email.begin(), ::tolower);
				if (email.length() > 254 || std::regex_match(email, std::regex("^[_a-z0-9-]+(\\.[_a-z0-9-]+)*@[a-z0-9-]+(\\.[a-z0-9-]+)*(\\.[a-z]{2,32})$")) == false) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The email seems to be wrong."));
					return;
				}
				string sql = "INSERT INTO NICKS VALUES ('" + user->mNickName + "', '" + PassHash::Hash(split[1]) + "', '" + email + "', '', '',  " + std::to_string(time(0)) + ", " + std::to_string(time(0)) + ");";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be registered. Please contact with an iRCop.", user->mNickName.c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				sql = "INSERT INTO OPTIONS (NICKNAME, LANG) VALUES ('" + user->mNickName + "', '" + config["language"].as<std::string>() + "');";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be registered. Please contact with an iRCop.", user->mNickName.c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s has been registered.", user->mNickName.c_str()));
				if (user->getMode('r') == false) {
					user->deliver(":" + config["serverName"].as<std::string>() + " MODE " + user->mNickName + " +r");
					user->setMode('r', true);
					user->CheckAccount();
					Server::Send("UMODE " + user->mNickName + " +r");
					Clones::Follow(user->mNickName, user->mHost);
				}
				return;
			}
		} else if (cmd == "STATUS" || cmd == "VERIFY") {
			const std::string svc = config["nickserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
			if (split.size() < 2) {
				aviso(Utils::make_string(user->mLang, cmd == "STATUS" ? "Syntax: STATUS <nick>" : "Syntax: VERIFY <nick>"));
				return;
			}
			const std::string nick = split[1];
			if (Utils::checknick(nick) == false || DB::EscapeChar(nick) == true) {
				aviso(Utils::make_string(user->mLang, "The nick contains no-valid characters."));
				return;
			}
			if (cmd == "STATUS") {
				int codigo = 0;
				std::string desc = "Not connected";
				if (User::FindUser(nick) == true) {
					User *u = User::GetUser(nick);
					if (NickServ::IsRegistered(nick) == false) { codigo = 1; desc = "Connected, not registered"; }
					else if (NickServ::IsSuspended(nick) == true) { codigo = 2; desc = "Suspended"; }
					else if (u && u->getMode('r') == true) { codigo = 3; desc = "Identified"; }
					else { codigo = 1; desc = "Connected, not identified"; }
				}
				aviso(Utils::make_string(user->mLang, "STATUS %s %d (%s)", nick.c_str(), codigo, Utils::make_string(user->mLang, desc.c_str()).c_str()));
			} else {
				const int rk = StaffRankOfNick(nick);
				if (rk >= 1 && rk <= 4) {
					const std::string nombre = rk == 4 ? "ROOT" : rk == 3 ? "Admin" : rk == 2 ? "Operator" : "Pre-Operator";
					aviso(Utils::make_string(user->mLang, "%s is a %s of the network.", nick.c_str(), Utils::make_string(user->mLang, nombre.c_str()).c_str()));
				} else
					aviso(Utils::make_string(user->mLang, "%s is not a representative of the network.", nick.c_str()));
			}
			return;
		} else if (cmd == "LIST") {
			const std::string svc = config["nickserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
			if (StaffRankOf(user) < 1) {
				aviso(Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else if (split.size() < 2) {
				aviso(Utils::make_string(user->mLang, "Syntax: LIST <pattern>"));
				return;
			}
			std::string patron = split[1];
			if (patron.length() > 50 || DB::EscapeChar(patron) == true) {
				aviso(Utils::make_string(user->mLang, "The pattern contains no valid characters."));
				return;
			}
			std::transform(patron.begin(), patron.end(), patron.begin(), ::tolower);
			auto filas = DB::SQLiteReturnVectorVector("SELECT NICKNAME FROM NICKS ORDER BY NICKNAME;");
			aviso(Utils::make_string(user->mLang, "Nicks matching %s:", patron.c_str()));
			int mostrados = 0;
			for (auto &f : filas) {
				if (f.empty()) continue;
				std::string n = f[0];
				std::transform(n.begin(), n.end(), n.begin(), ::tolower);
				if (Utils::Match(patron.c_str(), n.c_str()) == 1) {
					if (mostrados >= 50) break;
					aviso("    " + f[0]);
					mostrados++;
				}
			}
			aviso(Utils::make_string(user->mLang, "End of the list, %d/%d entries shown.", mostrados, (int) filas.size()));
			return;
		} else if (cmd == "FORBID" || cmd == "UNFORBID" || cmd == "LISTFORBID") {
			const std::string svc = config["nickserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
			const int rangoUser = StaffRankOf(user);
			const bool lista = (cmd == "LISTFORBID");
			if (rangoUser < (lista ? 1 : 2)) {
				aviso(Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			}
			if (lista) {
				auto filas = DB::SQLiteReturnVectorVector("SELECT NICK, MOTIVO FROM NICKFORBID ORDER BY NICK;");
				aviso(Utils::make_string(user->mLang, "Forbidden nicks:"));
				for (auto &f : filas)
					if (f.size() >= 2) aviso("    " + f[0] + " - " + (f[1].empty() ? std::string("") : decode_base64(f[1])));
				aviso(Utils::make_string(user->mLang, "End of the list (%d).", (int) filas.size()));
				return;
			}
			const bool poner = (cmd == "FORBID");
			std::string motivo;
			for (size_t k = 2; k < split.size(); k++) motivo += (k > 2 ? " " : "") + split[k];
			if (split.size() < 2 || (poner && motivo.empty())) {
				aviso(Utils::make_string(user->mLang, poner ? "Syntax: FORBID <nick> <reason>" : "Syntax: UNFORBID <nick>"));
				return;
			}
			const std::string nick = split[1];
			if (Utils::checknick(nick) == false || DB::EscapeChar(nick) == true) {
				aviso(Utils::make_string(user->mLang, "The nick contains no-valid characters."));
				return;
			} else if (Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (motivo.length() > 200 || motivo.find_first_of("\r\n") != std::string::npos) {
				aviso(Utils::make_string(user->mLang, "The value is too long."));
				return;
			}
			if (poner == false) {
				if (NickServ::IsForbidden(nick) == false) {
					aviso(Utils::make_string(user->mLang, "The nick %s is not forbidden.", nick.c_str()));
					return;
				}
				ChanServ::ExecDB("DELETE FROM NICKFORBID WHERE NICK='" + nick + "';");
				aviso(Utils::make_string(user->mLang, "The nick %s is no longer forbidden.", nick.c_str()));
				DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "quita la prohibición del nick" + DebugServ::BLUE + " " + nick);
				return;
			}
			if (NickServ::IsForbidden(nick) == true) {
				aviso(Utils::make_string(user->mLang, "The nick %s is already forbidden.", nick.c_str()));
				return;
			} else if (rangoUser < 4 && (StaffRankOfNick(nick) >= rangoUser || StaffIsBot(nick))) {
				aviso(Utils::make_string(user->mLang, "You cannot forbid a nick of equal or higher rank."));
				return;
			}
			const bool registrado = NickServ::IsRegistered(nick);
			if (registrado && DB::SQLiteReturnString("SELECT NOMBRE FROM CANALES WHERE OWNER='" + nick + "';").empty() == false) {
				aviso(Utils::make_string(user->mLang, "The nick %s is founder of channels. Transfer or drop them first.", nick.c_str()));
				return;
			}
			if (registrado) {
				std::vector<std::string> paths = DB::SQLiteReturnVector("SELECT PATH FROM PATHS WHERE OWNER='" + nick + "';");
				for (auto &pa : paths)
					HostServ::DeletePath(pa);
				NickServ::DropInfo(nick);
				ChanServ::ExecDB("DELETE FROM NICKS WHERE NICKNAME='" + nick + "';");
				ChanServ::ExecDB("DELETE FROM OPTIONS WHERE NICKNAME='" + nick + "';");
				ChanServ::ExecDB("DELETE FROM ACCESS WHERE USUARIO='" + nick + "';");
				ChanServ::ExecDB("DELETE FROM REQUEST WHERE OWNER='" + nick + "';");
				ChanServ::ExecDB("DELETE FROM IPVIRTUAL WHERE NICK='" + nick + "';");
				ChanServ::ExecDB("DELETE FROM SUSPEND WHERE NICK='" + nick + "';");
			}
			const std::string mb64 = encode_base64((const unsigned char*) motivo.c_str(), motivo.length());
			if (ChanServ::ExecDB("REPLACE INTO NICKFORBID (NICK, WHO, MOTIVO, TIEMPO) VALUES ('" + nick + "', '" + user->mNickName + "', '" + mb64 + "', " + std::to_string((long long) time(0)) + ");") == false) {
				aviso(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
				return;
			}
			User *u = User::FindUser(nick) ? User::GetUser(nick) : nullptr;
			if (u && u->getMode('o') == false) {
				const std::string nu = u->mNickName;
				if (u->is_local == true)
					u->Exit(true);
				else {
					u->QUIT();
					Server::Send("SKILL " + nu);
				}
			}
			aviso(Utils::make_string(user->mLang, "The nick %s has been forbidden.", nick.c_str()));
			DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::RED + "PROHÍBE" + DebugServ::C + " el nick" + DebugServ::BLUE + " " + nick + DebugServ::C + ": " + motivo);
			return;
		} else if (cmd == "MARCA" || cmd == "MARCADEL") {
			const std::string svc = config["nickserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
			if (StaffRankOf(user) < (cmd == "MARCA" ? 2 : 3)) {
				aviso(Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else if (split.size() < 3) {
				aviso(Utils::make_string(user->mLang, cmd == "MARCA" ? "Syntax: MARCA <nick> <text>" : "Syntax: MARCADEL <nick> <number|ALL>"));
				return;
			}
			const std::string nick = split[1];
			if (Utils::checknick(nick) == false || DB::EscapeChar(nick) == true || NickServ::IsRegistered(nick) == false) {
				aviso(Utils::make_string(user->mLang, "The nick %s is not registered.", nick.c_str()));
				return;
			} else if (Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			}
			auto marcas = DB::SQLiteReturnVectorVector("SELECT TIEMPO, WHO, TEXTO FROM NICKMARCAS WHERE NICK='" + nick + "' ORDER BY TIEMPO;");
			if (cmd == "MARCA") {
				std::string texto;
				for (size_t k = 2; k < split.size(); k++) texto += (k > 2 ? " " : "") + split[k];
				if (texto.length() > 200 || texto.find_first_of("\r\n") != std::string::npos) {
					aviso(Utils::make_string(user->mLang, "The value is too long."));
					return;
				} else if (marcas.size() >= 20) {
					aviso(Utils::make_string(user->mLang, "The nick %s has too many marks.", nick.c_str()));
					return;
				}
				const std::string t64 = encode_base64((const unsigned char*) texto.c_str(), texto.length());
				if (ChanServ::ExecDB("INSERT INTO NICKMARCAS (NICK, TIEMPO, WHO, TEXTO) VALUES ('" + nick + "', " + std::to_string((long long) time(0)) + ", '" + user->mNickName + "', '" + t64 + "');") == false) {
					aviso(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
					return;
				}
				aviso(Utils::make_string(user->mLang, "A mark has been added to %s.", nick.c_str()));
				DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "añade una marca a" + DebugServ::BLUE + " " + nick + DebugServ::C + ": " + texto);
				return;
			}
			if (strcasecmp(split[2].c_str(), "ALL") == 0) {
				ChanServ::ExecDB("DELETE FROM NICKMARCAS WHERE NICK='" + nick + "';");
				aviso(Utils::make_string(user->mLang, "All marks of %s have been deleted.", nick.c_str()));
			} else {
				const int n = atoi(split[2].c_str());
				if (n < 1 || (size_t) n > marcas.size() || marcas[n - 1].size() < 3) {
					aviso(Utils::make_string(user->mLang, "The mark %d of %s does not exist.", n, nick.c_str()));
					return;
				}
				auto &m = marcas[n - 1];
				ChanServ::ExecDB("DELETE FROM NICKMARCAS WHERE NICK='" + nick + "' AND TIEMPO=" + std::to_string(atoll(m[0].c_str())) + " AND WHO='" + m[1] + "' AND TEXTO='" + m[2] + "';");
				aviso(Utils::make_string(user->mLang, "The mark has been deleted from %s.", nick.c_str()));
			}
			DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "borra marcas de" + DebugServ::BLUE + " " + nick);
			return;
		} else if (cmd == "SWHOIS") {
			const std::string svc = config["nickserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
			if (StaffRankOf(user) < 3) {
				aviso(Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else if (split.size() < 2) {
				aviso(Utils::make_string(user->mLang, "Syntax: SWHOIS <nick> [text]"));
				return;
			}
			const std::string nick = split[1];
			if (Utils::checknick(nick) == false || DB::EscapeChar(nick) == true || NickServ::IsRegistered(nick) == false) {
				aviso(Utils::make_string(user->mLang, "The nick %s is not registered.", nick.c_str()));
				return;
			} else if (Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			}
			std::string texto;
			for (size_t k = 2; k < split.size(); k++) texto += (k > 2 ? " " : "") + split[k];
			if (texto.length() > 200 || texto.find_first_of("\r\n") != std::string::npos) {
				aviso(Utils::make_string(user->mLang, "The value is too long."));
				return;
			}
			if (NickServ::SetInfo(nick, "SWHOIS", texto.empty() ? "" : encode_base64((const unsigned char*) texto.c_str(), texto.length())) == false) {
				aviso(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
				return;
			}
			aviso(Utils::make_string(user->mLang, texto.empty() ? "%s of the nick %s has been deleted." : "%s of the nick %s has been changed.", "SWHOIS", nick.c_str()));
			DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "cambia SWHOIS de" + DebugServ::BLUE + " " + nick);
			return;
		} else if (cmd == "INFO") {
			const std::string svc = config["nickserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
			auto fecha = [](long long t) { char b[32]; time_t tt = (time_t) t; struct tm tm; localtime_r(&tt, &tm); strftime(b, sizeof(b), "%d/%m/%Y %H:%M:%S", &tm); return std::string(b); };
			const std::string nick = split.size() > 1 ? split[1] : user->mNickName;
			if (Utils::checknick(nick) == false || DB::EscapeChar(nick) == true) {
				aviso(Utils::make_string(user->mLang, "The nick contains no-valid characters."));
				return;
			}
			aviso(Utils::make_string(user->mLang, "Information on nick %s:", nick.c_str()));
			auto filas = DB::SQLiteReturnVectorVector("SELECT NICKNAME, EMAIL, URL, REGISTERED, LASTUSED FROM NICKS WHERE NICKNAME='" + nick + "';");
			if (filas.empty() || filas[0].size() < 5) {
				aviso("    " + Utils::make_string(user->mLang, "Status: Not registered"));
			} else {
				auto &f = filas[0];
				const std::string real = f[0];
				const long long reg = atoll(f[3].c_str());
				const long long uso = atoll(f[4].c_str()) > reg ? atoll(f[4].c_str()) : reg;
				const bool propio = strcasecmp(real.c_str(), user->mNickName.c_str()) == 0 && user->getMode('r') == true;
				const bool staff = StaffRankOf(user) >= 1;
				const bool priv = NickServ::GetInfo(real, "PRIVATE") == "1";
				if (priv && propio == false && StaffRankOf(user) < 2) {
					aviso("    " + Utils::make_string(user->mLang, "The nick %s has PRIVATE enabled and its information is hidden.", real.c_str()));
					aviso(Utils::make_string(user->mLang, "End of the information."));
					return;
				}
				auto op = DB::SQLiteReturnVectorVector("SELECT NOACCESS, SHOWMAIL, NOMEMO, NOOP, ONLYREG, NOCOLOR FROM OPTIONS WHERE NICKNAME='" + real + "';");
				auto flag = [&](int i) { return op.empty() == false && op[0].size() > (size_t) i && atoi(op[0][i].c_str()) != 0; };
				aviso("    " + Utils::make_string(user->mLang, NickServ::IsSuspended(real) ? "Status: Suspended" : "Status: Active"));
				aviso("    " + Utils::make_string(user->mLang, "Registration date: %s", fecha(reg).c_str()));
				if (User::FindUser(real) == true)
					aviso("    " + Utils::make_string(user->mLang, "The nick is connected now. You can get more information with /WHOIS %s", real.c_str()));
				else
					aviso("    " + Utils::make_string(user->mLang, "Last seen: %s", fecha(uso).c_str()));
				const bool noexp = Expiry::IsNoExpire(real);
				YAML::Node ex = config["expiry"];
				if (noexp)
					aviso("    " + Utils::make_string(user->mLang, "Expires: never (NOEXPIRE)"));
				else if (ex && ex["enabled"] && ex["enabled"].as<bool>(false) == true) {
					const int dias = ex["nick_days"] ? ex["nick_days"].as<int>(90) : 90;
					aviso("    " + Utils::make_string(user->mLang, "Earliest expiration date: %s", fecha(uso + (long long) dias * 86400).c_str()));
				}
				if (f[1].empty() == false && (flag(1) || propio || staff))
					aviso("    " + Utils::make_string(user->mLang, "E-mail: %s", f[1].c_str()));
				if (f[2].empty() == false)
					aviso("    " + Utils::make_string(user->mLang, "Web: %s", f[2].c_str()));
				{
					const std::string fi = NickServ::GetInfo(real, "FIRMA");
					if (fi.empty() == false)
						aviso("    " + Utils::make_string(user->mLang, "Signature: %s", decode_base64(fi).c_str()));
					const std::string tl = NickServ::GetInfo(real, "TLF");
					if (tl.empty() == false && propio)
						aviso("    " + Utils::make_string(user->mLang, "Phone: %s", decode_base64(tl).c_str()));
					if (User::FindUser(real) == false && (NickServ::GetInfo(real, "QUIT") == "1" || StaffRankOf(user) >= 2)) {
						const std::string lq = NickServ::GetInfo(real, "LASTQUIT");
						if (lq.empty() == false)
							aviso("    " + Utils::make_string(user->mLang, "Last quit message: %s", decode_base64(lq).c_str()));
					}
				}
				std::string vh = NickServ::GetvHost(real);
				aviso("    " + Utils::make_string(user->mLang, "Virtual host: %s", vh.empty() ? Utils::make_string(user->mLang, "None").c_str() : vh.c_str()));
				aviso("    " + Utils::make_string(user->mLang, "Options:"));
				static const char *nombres[] = {"noaccess", "showmail", "nomemo", "noop", "onlyreg", "nocolor"};
				for (int i = 0; i < 6; i++)
					aviso(std::string("        ") + nombres[i] + ": " + Utils::make_string(user->mLang, flag(i) ? "Activated" : "Deactivated"));
				aviso(std::string("        noexpire: ") + Utils::make_string(user->mLang, noexp ? "Activated" : "Deactivated"));
				aviso(std::string("        private: ") + Utils::make_string(user->mLang, priv ? "Activated" : "Deactivated"));
				aviso(std::string("        quit: ") + Utils::make_string(user->mLang, NickServ::GetInfo(real, "QUIT") == "1" ? "Activated" : "Deactivated"));
				if (staff) {
					auto ms = DB::SQLiteReturnVectorVector("SELECT TIEMPO, WHO, TEXTO FROM NICKMARCAS WHERE NICK='" + real + "' ORDER BY TIEMPO;");
					if (ms.empty() == false) {
						aviso("    " + Utils::make_string(user->mLang, "Marks of %s:", real.c_str()));
						int n = 0;
						for (auto &m : ms)
							if (m.size() >= 3)
								aviso("        " + std::to_string(++n) + " [" + fecha(atoll(m[0].c_str())) + "] (" + m[1] + ") -> " + decode_base64(m[2]));
					}
				}
			}
			aviso(Utils::make_string(user->mLang, "End of the information."));
			return;
		} else if (cmd == "SET") {
			// SET PRIVATE|QUIT|FIRMA|TLF: cualquier nick identificado. SET NOEXPIRE <ON|OFF>: solo IRCops.
			const std::string svc = config["nickserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
			std::string op = split.size() > 1 ? split[1] : "";
			std::transform(op.begin(), op.end(), op.begin(), ::toupper);
			if (op == "PRIVATE" || op == "QUIT" || op == "FIRMA" || op == "TLF") {
				if (user->getMode('r') == false) {
					aviso(Utils::make_string(user->mLang, "To make this action, you need identify first."));
					return;
				} else if (split.size() < 3) {
					aviso(Utils::make_string(user->mLang, "Syntax: SET <PRIVATE|QUIT|FIRMA|TLF|NOEXPIRE> <value>"));
					return;
				} else if (Server::HUBExiste() == false) {
					aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
					return;
				} else if (NickServ::IsRegistered(user->mNickName) == false) {
					aviso(Utils::make_string(user->mLang, "The nick %s is not registered.", user->mNickName.c_str()));
					return;
				}
				std::string val;
				for (size_t k = 2; k < split.size(); k++) val += (k > 2 ? " " : "") + split[k];
				std::string ok;
				const std::string err = AplicarOpcionNick(user, user->mNickName, op, val, ok);
				aviso(err.empty() ? ok : err);
				if (err.empty())
					DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "cambia" + DebugServ::BLUE + " " + op);
				return;
			}
			if (op != "NOEXPIRE") {
				aviso(Utils::make_string(user->mLang, "Syntax: SET <PRIVATE|QUIT|FIRMA|TLF|NOEXPIRE> <value>"));
				return;
			}
			if (StaffRankOf(user) < 2) {
				aviso(Utils::make_string(user->mLang, "You need to be an IRCop to use this command."));
				return;
			} else if (split.size() < 3 || strcasecmp(split[1].c_str(), "NOEXPIRE") != 0 || (strcasecmp(split[2].c_str(), "ON") != 0 && strcasecmp(split[2].c_str(), "OFF") != 0)) {
				aviso(Utils::make_string(user->mLang, "Syntax: SET NOEXPIRE <ON|OFF>"));
				return;
			} else if (user->getMode('r') == false) {
				aviso(Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (NickServ::IsRegistered(user->mNickName) == false) {
				aviso(Utils::make_string(user->mLang, "The nick %s is not registered.", user->mNickName.c_str()));
				return;
			}
			const bool on = strcasecmp(split[2].c_str(), "ON") == 0;
			if (on == Expiry::IsNoExpire(user->mNickName)) {
				aviso(Utils::make_string(user->mLang, on ? "%s is already marked as NOEXPIRE." : "%s is not marked as NOEXPIRE.", user->mNickName.c_str()));
				return;
			} else if (Expiry::SetNoExpire(user->mNickName, on, user->mNickName) == false) {
				aviso(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
				return;
			}
			aviso(Utils::make_string(user->mLang, on ? "%s will not expire." : "%s can expire again.", user->mNickName.c_str()));
			DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + (on ? "pone NOEXPIRE a su nick" : "quita NOEXPIRE a su nick"));
			return;
		} else if (cmd == "SASET") {
			const std::string svc = config["nickserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
			const int rangoUser = StaffRankOf(user);
			if (rangoUser < 3) {
				aviso(Utils::make_string(user->mLang, "You need to be an IRCop to use this command."));
				return;
			} else if (user->getMode('r') == false) {
				aviso(Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (split.size() < 4) {
				aviso(Utils::make_string(user->mLang, "Syntax: SASET <PASSWORD|EMAIL|URL|NOEXPIRE|PRIVATE|QUIT|FIRMA|TLF> <nick> <value>"));
				return;
			} else if (Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			}
			std::string opcion = split[1];
			std::transform(opcion.begin(), opcion.end(), opcion.begin(), ::toupper);
			const std::string objetivo = split[2];
			const std::string valor = split[3];
			if (DB::EscapeChar(objetivo) == true || DB::EscapeChar(valor) == true || NickServ::IsRegistered(objetivo) == false) {
				aviso(Utils::make_string(user->mLang, "The nick %s is not registered.", objetivo.c_str()));
				return;
			}
			// Un ADMIN no toca a nicks de su rango o superior (solo ROOT puede), salvo el suyo propio.
			const int rangoObjetivo = StaffRankOfNick(objetivo);
			if (rangoUser < 4 && rangoObjetivo >= rangoUser && strcasecmp(objetivo.c_str(), user->mNickName.c_str()) != 0) {
				aviso(Utils::make_string(user->mLang, "You cannot modify a nick of equal or higher rank."));
				return;
			}
			std::string sql;
			if (opcion == "PASSWORD") {
				if (valor.find(":") != std::string::npos || valor.find("!") != std::string::npos) {
					aviso(Utils::make_string(user->mLang, "The password contains no valid characters (!:;')."));
					return;
				}
				sql = "UPDATE NICKS SET PASS='" + PassHash::Hash(valor) + "' WHERE NICKNAME='" + objetivo + "';";
			} else if (opcion == "EMAIL" || opcion == "URL") {
				const bool off = strcasecmp(valor.c_str(), "OFF") == 0;
				if (off == false) {
					const bool ok = (opcion == "EMAIL")
						? std::regex_match(valor, std::regex("^[_a-z0-9-]+(\\.[_a-z0-9-]+)*@[a-z0-9-]+(\\.[a-z0-9-]+)*(\\.[a-z]{2,32})$"))
						: std::regex_match(valor, std::regex("(ftp|http|https)://\\w+(\\.\\w+)+\\w+(\\/\\w+)*"));
					if (ok == false) {
						aviso(Utils::make_string(user->mLang, opcion == "EMAIL" ? "The email seems to be wrong." : "The url seems to be wrong."));
						return;
					}
				}
				sql = "UPDATE NICKS SET " + opcion + "='" + (off ? std::string("") : valor) + "' WHERE NICKNAME='" + objetivo + "';";
			} else if (opcion == "PRIVATE" || opcion == "QUIT" || opcion == "FIRMA" || opcion == "TLF") {
				std::string resto;
				for (size_t k = 3; k < split.size(); k++) resto += (k > 3 ? " " : "") + split[k];
				std::string ok;
				const std::string err = AplicarOpcionNick(user, objetivo, opcion, resto, ok);
				aviso(err.empty() ? ok : err);
				if (err.empty())
					DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "cambia" + DebugServ::BLUE + " " + opcion + " " + DebugServ::C + "de" + DebugServ::BLUE + " " + objetivo);
				return;
			} else if (opcion == "NOEXPIRE") {
				if (strcasecmp(valor.c_str(), "ON") != 0 && strcasecmp(valor.c_str(), "OFF") != 0) {
					aviso(Utils::make_string(user->mLang, "Syntax: SASET <PASSWORD|EMAIL|URL|NOEXPIRE|PRIVATE|QUIT|FIRMA|TLF> <nick> <value>"));
					return;
				}
				const bool on = strcasecmp(valor.c_str(), "ON") == 0;
				if (on == Expiry::IsNoExpire(objetivo)) {
					aviso(Utils::make_string(user->mLang, on ? "%s is already marked as NOEXPIRE." : "%s is not marked as NOEXPIRE.", objetivo.c_str()));
					return;
				} else if (Expiry::SetNoExpire(objetivo, on, user->mNickName) == false) {
					aviso(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
					return;
				}
				aviso(Utils::make_string(user->mLang, on ? "%s will not expire." : "%s can expire again.", objetivo.c_str()));
				DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + (on ? "pone NOEXPIRE a" : "quita NOEXPIRE a") + DebugServ::BLUE + " " + objetivo);
				return;
			} else {
				aviso(Utils::make_string(user->mLang, "Syntax: SASET <PASSWORD|EMAIL|URL|NOEXPIRE|PRIVATE|QUIT|FIRMA|TLF> <nick> <value>"));
				return;
			}
			if (DB::SQLiteNoReturn(sql) == false) {
				aviso(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop."));
				return;
			}
			if (config["database"]["cluster"].as<bool>() == false) {
				sql = "DB " + DB::GenerateID() + " " + sql;
				DB::AlmacenaDB(sql);
				Server::Send(sql);
			}
			aviso(Utils::make_string(user->mLang, "%s of the nick %s has been changed.", opcion.c_str(), objetivo.c_str()));
			DebugServ::say("NICKSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "cambia" + DebugServ::BLUE + " " + opcion + " " + DebugServ::C + "de" + DebugServ::BLUE + " " + objetivo);
			return;
		} else if (cmd == "SAREGISTER") {
			const std::string svc = config["nickserv"].as<std::string>();
			if (StaffRankOf(user) < 3) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "You need to be an IRCop to use this command."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (split.size() < 4) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Syntax: SAREGISTER <nick> <password> <email>"));
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (Utils::checknick(split[1]) == false || DB::EscapeChar(split[1]) == true || split[1].find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-[]{}|^") != std::string::npos || split[1].length() > config["nicklen"].as<unsigned int>()) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick contains no-valid characters."));
				return;
			} else if (NickServ::IsRegistered(split[1]) == true) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is already registered.", split[1].c_str()));
				return;
			} else if (DB::EscapeChar(split[2]) == true || split[2].find(":") != std::string::npos || split[2].find("!") != std::string::npos) {
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The password contains no valid characters (!:;')."));
				return;
			} else {
				std::string email = split[3];
				std::transform(email.begin(), email.end(), email.begin(), ::tolower);
				if (std::regex_match(email, std::regex("^[_a-z0-9-]+(\\.[_a-z0-9-]+)*@[a-z0-9-]+(\\.[a-z0-9-]+)*(\\.[a-z]{2,32})$")) == false) {
					user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The email seems to be wrong."));
					return;
				}
				string sql = "INSERT INTO NICKS VALUES ('" + split[1] + "', '" + PassHash::Hash(split[2]) + "', '" + email + "', '', '', " + std::to_string(time(0)) + ", " + std::to_string(time(0)) + ");";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be registered. Please contact with an iRCop.", split[1].c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				sql = "INSERT INTO OPTIONS (NICKNAME, LANG) VALUES ('" + split[1] + "', '" + config["language"].as<std::string>() + "');";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be registered. Please contact with an iRCop.", split[1].c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s has been registered.", split[1].c_str()));
				return;
			}
		} else if (cmd == "DROP") {
			// /msg NiCK DROP <nick>: solo ADMIN y ROOT. Un ADMIN solo elimina nicks de rango inferior; solo un ROOT elimina el de un ADMIN o de otro ROOT.
			const int rango = StaffRankOf(user);
			if (rango < 3) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be deleted. Please contact with an iRCop.", user->mNickName.c_str()));
				return;
			}
			if (split.size() < 2) {
				SendSyntax(user, config["nickserv"].as<std::string>(), "Syntax: DROP <nick> [code]");
				return;
			}
			if (Server::HUBExiste() == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			}
			const std::string objetivo = split[1];
			if (Utils::checknick(objetivo) == false || DB::EscapeChar(objetivo) == true) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick contains no-valid characters."));
				return;
			}
			if (NickServ::IsRegistered(objetivo) == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick/channel is not registered."));
				return;
			}
			if (rango < 4 && StaffRankOfNick(objetivo) >= 3) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :Solo un ROOT puede eliminar el nick de un ADMIN o de otro ROOT.");
				return;
			}
			if (DB::SQLiteReturnInt("SELECT COUNT(*) FROM EXCEPTIONS WHERE OPTION='nodrop' AND LOWER(IP)=LOWER('" + objetivo + "');") > 0) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :El nick " + objetivo + " está protegido y no se puede eliminar (OPeR EXCEPTIONS DEL " + objetivo + " nodrop lo desprotege).");
				return;
			}
			// Confirmacion: el primer DROP no borra nada y da un codigo; el segundo, con ese codigo, borra.
			if (split.size() < 3) {
				const int canales = DB::SQLiteReturnInt("SELECT COUNT(*) FROM CANALES WHERE OWNER='" + objetivo + "';");
				const std::string codigo = DropNuevoCodigo();
				dropCodigos[DropMinus(user->mNickName)] = DropCodigo{DropMinus(objetivo), codigo, time(0) + 60};
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :Vas a ELIMINAR el nick " + objetivo + " con sus opciones y accesos (canales de los que es fundador: " + std::to_string(canales) + "). No se puede deshacer.");
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :Para confirmar, en los próximos 60 segundos escribe: DROP " + objetivo + " " + codigo);
				return;
			}
			if (DropCodigoValido(user->mNickName, objetivo, split[2]) == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :Código incorrecto o caducado. No se ha eliminado nada. Escribe DROP " + objetivo + " para obtener uno nuevo.");
				return;
			}
			DebugServ::say("DROP", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "elimina el nick" + DebugServ::BLUE + " " + objetivo);
			NickServ::DropInfo(objetivo);
			string sql = "DELETE FROM NICKS WHERE NICKNAME='" + objetivo + "';";
			if (DB::SQLiteNoReturn(sql) == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be deleted. Please contact with an iRCop.", objetivo.c_str()));
				return;
			}
			if (config["database"]["cluster"].as<bool>() == false) {
				sql = "DB " + DB::GenerateID() + " " + sql;
				DB::AlmacenaDB(sql);
				Server::Send(sql);
			}
			sql = "DELETE FROM OPTIONS WHERE NICKNAME='" + objetivo + "';";
			if (DB::SQLiteNoReturn(sql) == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be deleted. Please contact with an iRCop.", objetivo.c_str()));
				return;
			}
			if (config["database"]["cluster"].as<bool>() == false) {
				sql = "DB " + DB::GenerateID() + " " + sql;
				DB::AlmacenaDB(sql);
				Server::Send(sql);
			}
			// SUCCESSOR: los canales con sucesor pasan a este en vez de borrarse
			ChanServ::ExecDB("UPDATE CANALES SET OWNER=(SELECT VALOR FROM CHANINFO WHERE CHANINFO.CANAL=CANALES.NOMBRE AND CAMPO='SUCCESSOR') WHERE OWNER='" + objetivo + "' AND EXISTS (SELECT 1 FROM CHANINFO WHERE CHANINFO.CANAL=CANALES.NOMBRE AND CAMPO='SUCCESSOR');");
			ChanServ::ExecDB("DELETE FROM CHANINFO WHERE CAMPO='SUCCESSOR' AND (VALOR='" + objetivo + "' OR EXISTS (SELECT 1 FROM CANALES WHERE CANALES.NOMBRE=CHANINFO.CANAL AND CANALES.OWNER=CHANINFO.VALOR));");
			sql = "DELETE FROM CANALES WHERE OWNER='" + objetivo + "';";
			if (DB::SQLiteNoReturn(sql) == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be deleted. Please contact with an iRCop.", objetivo.c_str()));
				return;
			}
			if (config["database"]["cluster"].as<bool>() == false) {
				sql = "DB " + DB::GenerateID() + " " + sql;
				DB::AlmacenaDB(sql);
				Server::Send(sql);
			}
			ChanServ::ExecDB("DELETE FROM CHANINFO WHERE CANAL NOT IN (SELECT NOMBRE FROM CANALES);");
			ChanServ::ExecDB("DELETE FROM CHANLEVELS WHERE CANAL NOT IN (SELECT NOMBRE FROM CANALES);");
			ChanServ::ExecDB("DELETE FROM MEMOS WHERE DEST LIKE '#%' AND DEST NOT IN (SELECT NOMBRE FROM CANALES);");
			sql = "DELETE FROM ACCESS WHERE USUARIO='" + objetivo + "';";
			if (DB::SQLiteNoReturn(sql) == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be deleted. Please contact with an iRCop.", objetivo.c_str()));
				return;
			}
			if (config["database"]["cluster"].as<bool>() == false) {
				sql = "DB " + DB::GenerateID() + " " + sql;
				DB::AlmacenaDB(sql);
				Server::Send(sql);
			}
			sql = "SELECT PATH FROM PATHS WHERE OWNER='" + objetivo + "';";
			vector <std::string> result = DB::SQLiteReturnVector(sql);
			for (unsigned int i = 0; i < result.size(); i++)
				HostServ::DeletePath(result[i]);
			sql = "DELETE FROM REQUEST WHERE OWNER='" + objetivo + "';";
			if (DB::SQLiteNoReturn(sql) == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be deleted. Please contact with an iRCop.", objetivo.c_str()));
				return;
			}
			if (config["database"]["cluster"].as<bool>() == false) {
				sql = "DB " + DB::GenerateID() + " " + sql;
				DB::AlmacenaDB(sql);
				Server::Send(sql);
			}
			sql = "DELETE FROM OPERS WHERE NICK='" + objetivo + "';";
			if (DB::SQLiteNoReturn(sql) == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s cannot be deleted. Please contact with an iRCop.", objetivo.c_str()));
				return;
			}
			if (config["database"]["cluster"].as<bool>() == false) {
				sql = "DB " + DB::GenerateID() + " " + sql;
				DB::AlmacenaDB(sql);
				Server::Send(sql);
			}
			user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s has been deleted.", objetivo.c_str()));
			// Si el nick esta conectado e identificado, pierde la identificacion (en este servidor y en los demas)
			if (User::FindUser(objetivo) == true) {
				User *u = User::GetUser(objetivo);
				if (u != nullptr && u->getMode('r') == true) {
					if (u->is_local == true)
						u->deliver(":" + config["serverName"].as<std::string>() + " MODE " + u->mNickName + " -r");
					u->setMode('r', false);
					u->CheckAccount();
					Server::Send("UMODE " + u->mNickName + " -r");
				}
			}
			return;
		} else if (cmd == "SUSPEND") {
			// Movido desde OPeR: suspender un nick es un comando de NiCK (como SUSPEND de CHaN con los canales). Rango OPER o superior.
			const std::string NS = config["nickserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + NS + " NOTICE " + user->mNickName + " :" + t); };
			if (StaffRankOf(user) < 2) {
				aviso(Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else if (split.size() < 2) {
				SendSyntax(user, NS, "Syntax: SUSPEND <add|del|list> [nick] [reason]");
				return;
			} else if (Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				aviso(Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else if (strcasecmp(split[1].c_str(), "ADD") == 0) {
				if (split.size() < 3) {
					SendSyntax(user, NS, "Syntax: SUSPEND <add|del|list> [nick] [reason]");
					return;
				}
				const std::string nick = split[2];
				std::string motivo;
				for (unsigned int i = 3; i < split.size(); i++)
					motivo += (i > 3 ? " " : "") + split[i];
				if (motivo.empty())
					motivo = "Sin motivo";
				if (DB::EscapeChar(nick) == true || DB::EscapeChar(motivo) == true) {
					aviso(Utils::make_string(user->mLang, "The GLINE contains non-valid characters."));
					return;
				} else if (NickServ::IsRegistered(nick) == false) {
					aviso(Utils::make_string(user->mLang, "The nick %s is not registered.", nick.c_str()));
					return;
				} else if (NickServ::IsSuspended(nick) == true) {
					aviso(Utils::make_string(user->mLang, "The nick %s is already suspended.", nick.c_str()));
					return;
				}
				const int rangoUser = StaffRankOf(user);
				if (rangoUser < 4 && StaffRankOfNick(nick) >= rangoUser) {
					aviso(Utils::make_string(user->mLang, "You cannot suspend a nick of equal or higher rank."));
					return;
				}
				User *u = User::FindUser(nick) ? User::GetUser(nick) : nullptr;
				if (u && u->getMode('k') == true && rangoUser < 4) {
					aviso(Utils::make_string(user->mLang, "The nick has protections enabled."));
					return;
				}
				std::string sql = "INSERT INTO SUSPEND VALUES ('" + nick + "', '" + motivo + "', '" + user->mNickName + "');";
				if (DB::SQLiteNoReturn(sql) == false) {
					aviso(Utils::make_string(user->mLang, "The record can not be inserted."));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				if (u) {
					// Igual que KILL: quien este usando el nick queda desconectado.
					const std::string nu = u->mNickName;
					if (u->is_local == true)
						u->Exit(true);
					else {
						u->QUIT();
						Server::Send("SKILL " + nu);
					}
				}
				DebugServ::say("SUSPEND", DebugServ::BLUE + user->mNickName + " " + DebugServ::RED + "SUSPENDE" + DebugServ::C + " el nick" + DebugServ::BLUE + " " + nick + DebugServ::C + ": " + motivo);
				Oper oper;
				oper.GlobOPs("Se ha suspendido el nick " + nick + " por " + user->mNickName + ". Motivo: " + motivo);
			} else if (strcasecmp(split[1].c_str(), "DEL") == 0) {
				if (split.size() < 3) {
					SendSyntax(user, NS, "Syntax: SUSPEND <add|del|list> [nick] [reason]");
					return;
				}
				const std::string nick = split[2];
				if (DB::EscapeChar(nick) == true || NickServ::IsSuspended(nick) == false) {
					aviso(Utils::make_string(user->mLang, "The nick %s is not suspended.", nick.c_str()));
					return;
				}
				std::string sql = "DELETE FROM SUSPEND WHERE NICK='" + nick + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					aviso(Utils::make_string(user->mLang, "The record cannot be deleted."));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				DebugServ::say("SUSPEND", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "quita la suspension del nick" + DebugServ::BLUE + " " + nick);
				aviso(Utils::make_string(user->mLang, "Suspension removed."));
			} else if (strcasecmp(split[1].c_str(), "LIST") == 0) {
				vector<vector<string> > result = DB::SQLiteReturnVectorVector("SELECT NICK, WHO, MOTIVO FROM SUSPEND ORDER BY NICK;");
				if (result.size() == 0) {
					aviso(Utils::make_string(user->mLang, "There are no suspended nicks."));
					return;
				}
				for (vector<vector<string> >::iterator it = result.begin(); it != result.end(); ++it) {
					vector<string> row = *it;
					aviso(Utils::make_string(user->mLang, "%s by %s. Reason: %s", row.at(0).c_str(), row.at(1).c_str(), row.at(2).c_str()));
				}
			} else {
				aviso(Utils::make_string(user->mLang, "Syntax: SUSPEND <add|del|list> [nick] [reason]"));
			}
		} else if (cmd == "EMAIL") {
			if (split.size() < 2) {
				SendSyntax(user, config["nickserv"].as<std::string>(), "Syntax: EMAIL <your@email.tld|OFF>");
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is not registered.", user->mNickName.c_str()));
				return;
			} else if (Server::HUBExiste() == 0) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else {
				string email;
				if (strcasecmp(split[1].c_str(), "OFF") == 0) {
					email = "";
				} else {
					email = split[1];
					std::transform(email.begin(), email.end(), email.begin(), ::tolower);
				}
				if (email.length() > 0 && std::regex_match(email, std::regex("^[_a-z0-9-]+(\\.[_a-z0-9-]+)*@[a-z0-9-]+(\\.[a-z0-9-]+)*(\\.[a-z]{2,32})$")) == false) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The email seems to be wrong."));
					return;
				}
				string sql = "UPDATE NICKS SET EMAIL='" + email + "' WHERE NICKNAME='" + user->mNickName + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The e-mail for nick %s cannot be changed. Contact with an iRCop.", user->mNickName.c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				if (email.length() > 0)
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The e-mail for nick %s has been changed.", user->mNickName.c_str()));
				else
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The e-mail for nick %s has been deleted.", user->mNickName.c_str()));
				return;
			}
		} else if (cmd == "URL") {
			if (split.size() < 2) {
				SendSyntax(user, config["nickserv"].as<std::string>(), "Syntax: URL <your.web.site|OFF>");
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is not registered.", user->mNickName.c_str()));
				return;
			} else if (Server::HUBExiste() == 0) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else {
				string url;
				if (strcasecmp(split[1].c_str(), "OFF") == 0)
					url = "";
				else
					url = split[1];
				if (url.length() > 0 && std::regex_match(url, std::regex("(ftp|http|https)://\\w+(\\.\\w+)+\\w+(\\/\\w+)*")) == false) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The url seems to be wrong."));
					return;
				}
				string sql = "UPDATE NICKS SET URL='" + url + "' WHERE NICKNAME='" + user->mNickName + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The url for nick %s cannot be changed. Contact with an iRCop.", user->mNickName.c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				if (url.length() > 0)
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your URL has changed."));
				else
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your URL has been deleted."));
				return;
			}
		} else if (cmd == "NOACCESS" || cmd == "SHOWMAIL" || cmd == "NOMEMO" || cmd == "NOOP" || cmd == "ONLYREG" || cmd == "NOCOLOR") {
			if (split.size() < 2) {
				SendSyntax(user, config["nickserv"].as<std::string>(), "Syntax: %s <ON|OFF>", cmd.c_str());
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is not registered.", user->mNickName.c_str()));
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else {
				int option = 0;
				if (strcasecmp(split[1].c_str(), "OFF") == 0)
					option = 0;
				else if (strcasecmp(split[1].c_str(), "ON") == 0)
					option = 1;
				else
					return;
				string sql = "UPDATE OPTIONS SET " + cmd + "=" + std::to_string(option) + " WHERE NICKNAME='" + user->mNickName + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The option %s cannot be changed.", cmd.c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				if (option == 1)
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The option %s has been setted.", cmd.c_str()));
				else
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The option %s has been deleted.", cmd.c_str()));
				return;
			}
		} else if (cmd == "SENDNEWPASS") {
			const std::string svc = config["nickserv"].as<std::string>();
			auto aviso = [&](const std::string &t) { user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + t); };
			if (StaffRankOf(user) < 2) {
				aviso(Utils::make_string(user->mLang, "You do not have enough access."));
				return;
			} else if (split.size() < 2) {
				aviso(Utils::make_string(user->mLang, "Syntax: SENDNEWPASS <nick>"));
				return;
			} else if (Mail::Enabled() == false) {
				aviso(Utils::make_string(user->mLang, "SENDNEWPASS is not available: the mail service is not configured."));
				return;
			} else if (Server::HUBExiste() == false) {
				aviso(Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			}
			const std::string nick = split[1];
			if (Utils::checknick(nick) == false || DB::EscapeChar(nick) == true) {
				aviso(Utils::make_string(user->mLang, "The nick contains no-valid characters."));
				return;
			}
			const time_t ahora = time(0);
			auto rechaza = [&](const std::string &m) { aviso(m); };
			if (NickServ::IsRegistered(nick) == false) { rechaza(Utils::make_string(user->mLang, "The nick %s is not registered.", nick.c_str())); return; }
			if (NickServ::IsSuspended(nick) == true) { rechaza(Utils::make_string(user->mLang, "The nick %s is suspended.", nick.c_str())); return; }
			// Un IRCop no puede cambiar la clave de alguien con rango igual o mayor (ni de un bot oficial)
			if (StaffRankOf(user) < 4 && (StaffRankOfNick(nick) >= StaffRankOf(user) || StaffIsBot(nick))) { rechaza(Utils::make_string(user->mLang, "You do not have enough access.")); return; }
			const std::string email = DB::SQLiteReturnString("SELECT EMAIL FROM NICKS WHERE NICKNAME='" + nick + "';");
			if (Smtp::ValidAddress(email) == false) { rechaza(Utils::make_string(user->mLang, "The nick %s has no valid e-mail address.", nick.c_str())); return; }
			const long long ultimo = atoll(NickServ::GetInfo(nick, "NEWPASS_T").c_str());
			if (ultimo > 0 && ahora - ultimo < Mail::NewPassInterval()) { rechaza(Utils::make_string(user->mLang, "A new password was sent to %s a moment ago. Wait a few minutes.", nick.c_str())); return; }
			const std::string viejo = DB::SQLiteReturnString("SELECT PASS FROM NICKS WHERE NICKNAME='" + nick + "';");
			const std::string nueva = NewPassGenerate();
			const std::string hash = nueva.empty() ? "" : PassHash::Hash(nueva);
			if (viejo.empty() || hash.empty()) { rechaza(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop.")); return; }

			const std::string red = config["network"].as<std::string>();
			const std::string lang = user->mLang;
			std::string asunto = Utils::make_string(lang, "[%s] We have sent you a new password for the nick %s", red.c_str(), nick.c_str());
			const std::string nl = "\r\n";
			std::string cuerpo = Utils::make_string(lang, "Hello %s,", nick.c_str()) + nl + nl
				+ Utils::make_string(lang, "An operator (%s) has requested a new random password for your nick.", user->mNickName.c_str()) + nl + nl
				+ Utils::make_string(lang, "Your nick details are:") + nl + nl
				+ Utils::make_string(lang, "Nick: %s", nick.c_str()) + nl
				+ Utils::make_string(lang, "Password: %s", nueva.c_str()) + nl + nl
				+ Utils::make_string(lang, "To identify yourself:") + nl + nl
				+ "/nick " + nick + ":" + nueva + nl + nl
				+ Utils::make_string(lang, "To change your password:") + nl + nl
				+ "/msg " + svc.substr(0, svc.find('!')) + " PASSWORD " + Utils::make_string(lang, "new_password") + nl + nl
				+ Utils::make_string(lang, "Your old password no longer works. If you did not ask for this, contact the network staff.") + nl + nl
				+ "-- " + nl + Utils::make_string(lang, "Please do not reply. This is an automatic message.") + nl
				+ Utils::make_string(lang, "The %s Team", red.c_str()) + nl;
			// Version HTML: mismas cajas que el texto, con todo escapado
			const std::string web = (config["mail"] && config["mail"]["web"]) ? config["mail"]["web"].as<std::string>("") : "";
			const std::string canal = (config["mail"] && config["mail"]["help_channel"]) ? config["mail"]["help_channel"].as<std::string>("") : "";
			std::string html = std::string("<div style=\"box-sizing:border-box;margin:0;font-family:'Helvetica Neue',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.42857143;color:#333;background-color:#fff\">\r\n");
			html += std::string("<p style=\"") + MP + "\">" + HtmlEsc(Utils::make_string(lang, "Hello %s,", nick.c_str())) + "</p>\r\n";
			html += std::string("<p style=\"") + MP + "\">" + HtmlEsc(Utils::make_string(lang, "An operator (%s) has requested a new random password for your nick.", user->mNickName.c_str())) + "</p>\r\n";
			html += std::string("<p style=\"") + MP + "\">" + HtmlEsc(Utils::make_string(lang, "Your nick details are:")) + "</p>\r\n";
			html += HtmlCaja(HtmlEsc(Utils::make_string(lang, "Nick: %s", nick.c_str())) + "<br>" + HtmlEsc(Utils::make_string(lang, "Password: %s", nueva.c_str())));
			html += std::string("<p style=\"") + MP + "\">" + HtmlEsc(Utils::make_string(lang, "To identify yourself:")) + "</p>\r\n";
			html += HtmlCaja(HtmlEsc("/nick " + nick + ":" + nueva));
			html += std::string("<p style=\"") + MP + "\">" + HtmlEsc(Utils::make_string(lang, "To change your password:")) + "</p>\r\n";
			html += HtmlCaja(HtmlEsc("/msg " + svc.substr(0, svc.find('!')) + " PASSWORD " + Utils::make_string(lang, "new_password")));
			html += std::string("<p style=\"") + MP + "\">" + HtmlEsc(Utils::make_string(lang, "Your old password no longer works. If you did not ask for this, contact the network staff.")) + "</p>\r\n";
			html += "<hr style=\"height:0;box-sizing:content-box;margin-top:20px;margin-bottom:20px;border:0;border-top:1px solid #eee\">\r\n";
			html += std::string("<p style=\"") + MPG + "\"><i>" + HtmlEsc(Utils::make_string(lang, "Please do not reply. This is an automatic message.")) + "</i></p>\r\n";
			html += std::string("<p style=\"") + MPG + "\"><i>" + HtmlEsc(Utils::make_string(lang, "The %s Team", red.c_str())) + "</i></p>\r\n";
			if (canal.empty() == false)
				html += std::string("<p style=\"") + MPG + "\"><i>" + HtmlEsc(Utils::make_string(lang, "If you have any questions, you can join the channel %s, where one of our operators will help you.", canal.c_str())) + "</i></p>\r\n";
			if (web.empty() == false && web.rfind("http", 0) == 0)
				html += std::string("<p style=\"") + MPG + "\"><i>" + HtmlEsc(Utils::make_string(lang, "More information on our website:")) + " <a href=\"" + HtmlEsc(web) + "\" style=\"color:#337ab7;text-decoration:none\">" + HtmlEsc(web) + "</a></i></p>\r\n";
			html += "</div>\r\n";
			// La contraseña nueva vale desde ya; si el correo no sale, se restaura la anterior (ver Mail::Tick)
			if (ChanServ::ExecDB("UPDATE NICKS SET PASS='" + hash + "' WHERE NICKNAME='" + nick + "';") == false) { rechaza(Utils::make_string(user->mLang, "The change cannot be made. Contact with an iRCop.")); return; }
			NickServ::SetInfo(nick, "NEWPASS_T", std::to_string((long long) ahora));
			const std::string quien = user->mNickName;
			const bool puesto = Mail::Queue(email, asunto, cuerpo, [nick, hash, viejo](bool ok, const std::string &) {
				if (ok == false && DB::SQLiteReturnString("SELECT PASS FROM NICKS WHERE NICKNAME='" + nick + "';") == hash) {
					ChanServ::ExecDB("UPDATE NICKS SET PASS='" + viejo + "' WHERE NICKNAME='" + nick + "';");
					NickServ::SetInfo(nick, "NEWPASS_T", "");
				}
			}, html);
			if (puesto == false) {
				ChanServ::ExecDB("UPDATE NICKS SET PASS='" + viejo + "' WHERE NICKNAME='" + nick + "';");
				NickServ::SetInfo(nick, "NEWPASS_T", "");
				rechaza(Utils::make_string(user->mLang, "The mail queue is full or the address is not valid. Try again later."));
				return;
			}
			DebugServ::say("NICKSERV", DebugServ::BLUE + quien + " " + DebugServ::C + "envía una contraseña nueva por correo a" + DebugServ::BLUE + " " + nick);
			aviso(Utils::make_string(user->mLang, "A new password is being sent to the e-mail address of the nick %s.", nick.c_str()));
			return;
		} else if (cmd == "PASSWORD") {
			if (split.size() < 2) {
				SendSyntax(user, config["nickserv"].as<std::string>(), "Syntax: PASSWORD <new_password>");
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is not registered.", user->mNickName.c_str()));
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else {
				if (DB::EscapeChar(split[1]) == true || split[1].find(":") != std::string::npos || split[1].find("!") != std::string::npos ) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The password contains no valid characters (!:;')."));
					return;
				}
				string sql = "UPDATE NICKS SET PASS='" + PassHash::Hash(split[1]) + "' WHERE NICKNAME='" + user->mNickName + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The password for nick %s cannot be changed. Contact with an iRCop.", user->mNickName.c_str()));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The password for nick %s has been changed to: %s", user->mNickName.c_str(), split[1].c_str()));
				return;
			}
		} else if (cmd == "LANG") {
			if (split.size() < 2) {
				SendSyntax(user, config["nickserv"].as<std::string>(), "Syntax: LANG <language>");
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is not registered.", user->mNickName.c_str()));
				return;
			} else if (Server::HUBExiste() == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
				return;
			} else if (user->getMode('r') == false) {
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "To make this action, you need identify first."));
				return;
			} else {
				std::string lang = split[1];
				std::transform(lang.begin(), lang.end(), lang.begin(), ::tolower);
				if (lang != "es" && lang != "en" && lang != "ca" && lang != "gl") {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The language is not valid, the options are: %s.", "es, en, ca, gl"));
					return;
				}
				string sql = "UPDATE OPTIONS SET LANG='" + lang + "' WHERE NICKNAME='" + user->mNickName + "';";
				if (DB::SQLiteNoReturn(sql) == false) {
					user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The language cannot be setted."));
					return;
				}
				if (config["database"]["cluster"].as<bool>() == false) {
					sql = "DB " + DB::GenerateID() + " " + sql;
					DB::AlmacenaDB(sql);
					Server::Send(sql);
				}
				user->mLang = lang;
				user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "The language has been setted to: %s.", lang.c_str()));
				return;
			}
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_NS);
}
