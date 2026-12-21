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
#include "base64.h"
#include "chanmodes.h"
#include "module.h"
#include "Utils.h"
#include "services.h"
#include "staffrank.h"
#include <ctime>

// WHOIS de un nick conectado con los numericos estandar (311, 319, 312, 379, 313, 307, 317, 301) mas lineas 320 propias de Zeus.
static void WhoisNickConectado(User *user, User *target, bool registrado) {
	const std::string yo = user->mNickName;
	const std::string t = target->mNickName;
	const bool oper = user->getMode('o') == true;
	const bool propio = (target == user);
	const std::string red = config["network"].as<std::string>();
	auto l320 = [&](const std::string &texto) { user->SendAsServer("320 " + yo + " " + t + " :" + texto); };

	// +W: avisa al usuario consultado de quien le hace whois (solo si esta en este servidor)
	if (!propio && target->is_local == true && target->getMode('W') == true) {
		const std::string visible = (!user->mvHost.empty() && user->mvHost != "undefined") ? user->mvHost : user->mCloak;
		target->deliver(":" + config["serverName"].as<std::string>() + " NOTICE " + t + " :*** " + yo + " (" + user->mIdent + "@" + visible + ") ha hecho un /whois sobre ti.");
	}

	// 311: ident, host visible y realname
	const std::string host = (!target->mvHost.empty() && target->mvHost != "undefined") ? target->mvHost : target->mCloak;
	user->SendAsServer("311 " + yo + " " + t + " " + target->mIdent + " " + host + " * :" + (target->mRealName.empty() ? std::string("-") : target->mRealName));

	// 319: canales con el prefijo del estatus del usuario en cada uno (@ op, % halfop, + voz)
	if (target->channels.size() > 0 && (target->getMode('n') == false || oper || propio)) {
		std::string lista;
		for (auto *c : target->channels) {
			if ((c->hasflag('s') || c->hasflag('p')) && oper == false && c->HasUser(user) == false) continue;
			std::string pre;
			if (user->cap_multi_prefix) {
				if (c->IsOperator(target)) pre.append("@");
				if (c->IsHalfOperator(target)) pre.append("%");
				if (c->IsVoice(target)) pre.append("+");
			} else
				pre = c->IsOperator(target) ? "@" : (c->IsHalfOperator(target) ? "%" : (c->IsVoice(target) ? "+" : ""));
			if (!lista.empty()) lista.append(" ");
			lista.append(pre + c->name);
		}
		if (!lista.empty())
			user->SendAsServer("319 " + yo + " " + t + " :" + lista);
	}

	// 312: servidor y descripcion
	user->SendAsServer("312 " + yo + " " + t + " " + (target->mServer.empty() ? config["serverName"].as<std::string>() : target->mServer) + " :" + red);

	// 379: modos de usuario (solo opers y el propio usuario)
	if (oper || propio) {
		std::string modos = "+";
		for (char m : std::string("rzowiInRDWHKkqB"))
			if (target->getMode(m) == true) modos.push_back(m);
		if (modos.size() > 1)
			user->SendAsServer("379 " + yo + " " + t + " :utiliza los modos [" + modos + "]");
	}

	// 313 + rango de staff
	if (target->getMode('o') == true && (target->getMode('H') == false || oper || propio)) {
		const int rk = StaffRankOf(target);
		user->SendAsServer("313 " + yo + " " + t + " :" + (rk >= 3 ? "es un Administrador de Red" : "es un Operador de Red"));
		l320(std::string("Es un ") + (rk >= 4 ? "ROOT" : (rk == 3 ? "ADMIN" : "OPER")) + " de " + red);
	}

	// 307: nick registrado
	if (registrado)
		user->SendAsServer("307 " + yo + " " + t + " :es un nick registrado");

	// 317: inactividad y hora de conexion
	{
		const time_t actividad = target->bIdle != 0 ? target->bIdle : target->bLogin;
		long idle = (target->is_local == true && (target->getMode('I') == false || oper || propio)) ? (long) (time(0) - actividad) : 0;
		if (idle < 0) idle = 0;
		user->SendAsServer("317 " + yo + " " + t + " " + std::to_string(idle) + " " + std::to_string((long) target->bLogin) + " :seconds idle, signon time");
	}

	// Lineas propias de Zeus
	if (oper)
		l320(Utils::make_string(user->mLang, "The IP is: %s", target->mHost.c_str()));
	if (target->getMode('z') == true)
		l320(Utils::make_string(user->mLang, "Connects trough a secure channel SSL."));
	if (target->getMode('w') == true)
		l320(Utils::make_string(user->mLang, "Connects trough WebChat."));
	if (registrado) {
		if (NickServ::GetOption("SHOWMAIL", t) == true || oper) {
			std::string email = DB::SQLiteReturnString("SELECT EMAIL FROM NICKS WHERE NICKNAME='" + t + "';");
			if (email.length() > 0)
				l320(Utils::make_string(user->mLang, "The email is: %s", email.c_str()));
		}
		std::string url = DB::SQLiteReturnString("SELECT URL FROM NICKS WHERE NICKNAME='" + t + "';");
		if (url.length() > 0)
			l320(Utils::make_string(user->mLang, "The website is: %s", url.c_str()));
	}
	if (registrado && target->getMode('r') == true) {
		std::string sw = NickServ::GetInfo(t, "SWHOIS");
		if (sw.empty() == false)
			l320(decode_base64(sw));
	}
	if (target->getMode('B') == true)
		l320(Utils::make_string(user->mLang, "This is an official network roBOT."));
	if (target->getMode('k') == true)
		l320(Utils::make_string(user->mLang, "This is an operator with protections enabled."));
	if (target->getMode('K') == true)
		l320(Utils::make_string(user->mLang, "This nick has the Docking service enabled."));
	if (target->bAway == true)
		user->SendAsServer("301 " + yo + " " + t + " :" + target->mAway);
}


// WHOIS de un pseudocliente de servicios (NiCK, CHaN, ...): no son usuarios en la lista, pero deben responder como tales.
static bool WhoisServicio(User *user, const std::string &nick) {
	static const char *names[][2] = {
		{"nickserv", "Servicio de administración de nicks"},
		{"chanserv", "Servicio de administración de canales"},
		{"hostserv", "Servicio de hosts virtuales"},
		{"operserv", "Servicio de administración de la red"},
		{"cregserv", "Servicio de registro de canales"},
		{"chanfixserv", "Servicio de recuperación de canales"},
		{"memoserv", "Servicio de mensajes"},
		{"clonesserv", "Servicio de control de clones"},
		{"spamserv", "Servicio antispam de canales"},
		{"debugserv", "Servicio de depuración de la red"}};
	for (auto &e : names) {
		const char *n = e[0];
		if (!config[n]) continue;
		std::string mask = config[n].as<std::string>();
		std::string sn = mask.substr(0, mask.find('!'));
		if (strcasecmp(sn.c_str(), nick.c_str()) != 0) continue;
		std::string ident = "services", host = config["serverName"].as<std::string>();
		const size_t b = mask.find('!'), a = mask.find('@');
		if (b != std::string::npos && a != std::string::npos && a > b) {
			ident = mask.substr(b + 1, a - b - 1);
			host = mask.substr(a + 1);
		}
		const std::string yo = user->mNickName;
		user->SendAsServer("311 " + yo + " " + sn + " " + ident + " " + host + " * :" + e[1]);
		user->SendAsServer("312 " + yo + " " + sn + " " + config["serverName"].as<std::string>() + " :" + config["network"].as<std::string>());
		user->SendAsServer("313 " + yo + " " + sn + " :es un BOT");
		user->SendAsServer("320 " + yo + " " + sn + " :" + Utils::make_string(user->mLang, "This is an official network roBOT."));
		user->SendAsServer("318 " + yo + " " + sn + " :" + Utils::make_string(user->mLang, "End of /WHOIS."));
		return true;
	}
	return false;
}

class CMD_Whois : public Module
{
	public:
	CMD_Whois() : Module("WHOIS", 50, false) {};
	~CMD_Whois() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (!user->bSentNick) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "You havent used the NICK command yet, you have limited access."));
			return;
		} else if (results.size() < 2) {
			user->SendAsServer("431 " + user->mNickName + " :" + Utils::make_string(user->mLang, "More data is needed."));
			return;
		} else if (results[1][0] == '#') {
			if (Utils::checkchan (results[1]) == false) {
				user->SendAsServer("401 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The channel contains no-valid characters."));
				user->SendAsServer("318 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "End of /WHOIS."));
				return;
			}
			Channel* chan = Channel::GetChannel(results[1]);
			std::string sql;
			std::string mascara = user->mNickName + "!" + user->mIdent + "@" + user->mCloak;
			if (ChanServ::IsAKICK(mascara, results[1]) == true) {
				user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "STATUS: \0036AKICK\003."));
			} else if (chan && chan->IsBan(mascara) == true)
				user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "STATUS: \0036BANNED\003."));
			if (user->getMode('r') == true && !NickServ::GetvHost(user->mNickName).empty()) {
				mascara = user->mNickName + "!" + user->mIdent + "@" + user->mvHost;
				if (ChanServ::IsAKICK(mascara, results[1]) == true) {
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "STATUS: \0036AKICK\003."));
				} else if (chan && chan->IsBan(mascara) == true)
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "STATUS: \0036BANNED\003."));
			} if (!chan)
				user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "STATUS: \0034EMPTY\003."));
			else
				user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "STATUS: \0033ACTIVE\003."));
			if (ChanServ::IsRegistered(results[1]) == 1) {
				user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The channel is registered."));
				switch (ChanServ::Access(user->mNickName, results[1])) {
					case 0:
						user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "You do not have access."));
						break;
					case 1:
						user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "Your access is VOP."));
						break;
					case 2:
						user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "Your access is HOP."));
						break;
					case 3:
						user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "Your access is AOP."));
						break;
					case 4:
						user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "Your access is SOP."));
						break;
					case 5:
						user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "Your access is FOUNDER."));
						break;
					default:
						break;
				}
				std::string modes;
				if (ChanServ::HasMode(results[1], "FLOOD") > 0) {
					modes.append(" flood");
				} if (ChanServ::HasMode(results[1], "ONLYREG") == true) {
					modes.append(" onlyreg");
				} if (ChanServ::HasMode(results[1], "AUTOVOICE") == true) {
					modes.append(" autovoice");
				} if (ChanServ::HasMode(results[1], "MODERATED") == true) {
					modes.append(" moderated");
				} if (ChanServ::HasMode(results[1], "ONLYSECURE") == true) {
					modes.append(" onlysecure");
				} if (ChanServ::HasMode(results[1], "NONICKCHANGE") == true) {
					modes.append(" nonickchange");
				} if (ChanServ::HasMode(results[1], "COUNTRY") == true) {
					modes.append(" country");
				} if (ChanServ::HasMode(results[1], "ONLYACCESS") == true) {
					modes.append(" onlyaccess");
				}
				if (modes.empty() == true)
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The channel has no modes."));
				else
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The channel has modes:%s", modes.c_str()));
				if (ChanServ::IsKEY(results[1]) == 1 && ChanServ::Access(user->mNickName, results[1]) != 0) {
					sql = "SELECT CLAVE FROM CANALES WHERE NOMBRE='" + results[1] + "';";
					std::string key = DB::SQLiteReturnString(sql);
					if (key.length() > 0)
						user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The channel key is: %s", key.c_str()));
				}
				std::string sql = "SELECT OWNER FROM CANALES WHERE NOMBRE='" + results[1] + "';";
				std::string owner = DB::SQLiteReturnString(sql);
				if (owner.length() > 0)
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The founder of the channel is: %s", owner.c_str()));
				sql = "SELECT REGISTERED FROM CANALES WHERE NOMBRE='" + results[1] + "';";
				int registro = DB::SQLiteReturnInt(sql);
				if (registro > 0) {
					std::string tiempo = Utils::Time(registro);
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "Registered for: %s", tiempo.c_str()));
				}
				user->SendAsServer("318 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "End of /WHOIS."));
			} else {
				user->SendAsServer("401 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The channel is not registered."));
				user->SendAsServer("318 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "End of /WHOIS."));
			}
		} else {
			if (Utils::checknick (results[1]) == false) {
				user->SendAsServer("401 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The nick contains no-valid characters."));
				user->SendAsServer("318 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "End of /WHOIS."));
				return;
			}
			User *target = User::GetUser(results[1]);
			std::string sql;
			if (!target && NickServ::IsRegistered(results[1]) == true) {
				user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "STATUS: \0034OFFLINE\003."));
				user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The nick is registered."));
				if (OperServ::IsOper(results[1]) == true)
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "Is an iRCop."));
				sql = "SELECT SHOWMAIL FROM OPTIONS WHERE NICKNAME='" + results[1] + "';";
				if (DB::SQLiteReturnInt(sql) == 1 || user->getMode('o') == true) {
					sql = "SELECT EMAIL FROM NICKS WHERE NICKNAME='" + results[1] + "';";
					std::string email = DB::SQLiteReturnString(sql);
					if (email.length() > 0)
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The email is: %s", email.c_str()));
				}
				sql = "SELECT URL FROM NICKS WHERE NICKNAME='" + results[1] + "';";
				std::string url = DB::SQLiteReturnString(sql);
				if (url.length() > 0)
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The website is: %s", url.c_str()));
				sql = "SELECT VHOST FROM NICKS WHERE NICKNAME='" + results[1] + "';";
				std::string vHost = DB::SQLiteReturnString(sql);
				if (vHost.length() > 0)
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The vHost is: %s", vHost.c_str()));
				sql = "SELECT REGISTERED FROM NICKS WHERE NICKNAME='" + results[1] + "';";
				int registro = DB::SQLiteReturnInt(sql);
				if (registro > 0) {
					std::string tiempo = Utils::Time(registro);
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "Registered for: %s", tiempo.c_str()));
				}
				sql = "SELECT LASTUSED FROM NICKS WHERE NICKNAME='" + results[1] + "';";
				int last = DB::SQLiteReturnInt(sql);
				std::string tiempo = Utils::Time(last);
				if (tiempo.length() > 0 && last > 0)
					user->SendAsServer("320 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "Last seen on: %s", tiempo.c_str()));
				user->SendAsServer("318 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "End of /WHOIS."));
				return;
			} else if (target && NickServ::IsRegistered(results[1]) == true) {
				WhoisNickConectado(user, target, true);
				user->SendAsServer("318 " + user->mNickName + " " + target->mNickName + " :" + Utils::make_string(user->mLang, "End of /WHOIS."));
				return;
			} else if (target) {
				WhoisNickConectado(user, target, false);
				user->SendAsServer("318 " + user->mNickName + " " + target->mNickName + " :" + Utils::make_string(user->mLang, "End of /WHOIS."));
				return;
			} else if (WhoisServicio(user, results[1])) {
				return;
			} else {
				user->SendAsServer("401 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "The nick does not exist."));
				user->SendAsServer("318 " + user->mNickName + " " + results[1] + " :" + Utils::make_string(user->mLang, "End of /WHOIS."));
				return;
			}
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Whois);
}
