/*
 * This file is part of the ZeusiRCd distribution (https://github.com/Pryancito/zeusircd).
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

// AUTHENTICATE (IRCv3 SASL 3.1/3.2), mecanismo PLAIN.
//
// El cliente pide la capacidad "sasl", manda AUTHENTICATE PLAIN y despues la cadena
// base64( authzid \0 authcid \0 clave ), troceada en bloques de 400 bytes.
// La cuenta es el propio nick registrado: se comprueba con NickServ::Login (mismo limite de intentos
// que /nick nick:clave). Si va bien, la clave se guarda en User::PassWord y el NICK del registro
// entra solo, igual que con PASS. La clave nunca se escribe en el log ni en #debug.

#include "ZeusiRCd.h"
#include "module.h"
#include "services.h"
#include "base64.h"
#include "helpfmt.h"
#include <strings.h>

extern std::map<std::string, unsigned int> bForce;

class CMD_Authenticate : public Module
{
	public:
	CMD_Authenticate() : Module("AUTHENTICATE", 50, false) {};
	~CMD_Authenticate() {};

	static const size_t CHUNK = 400;        // tamano maximo de cada AUTHENTICATE
	static const size_t MAX_TOTAL = 2048;   // limite de la respuesta completa (base64)

	void numeric(User *user, const std::string &code, const std::string &text) {
		const std::string nick = user->bSentNick ? user->mNickName : std::string("*");
		user->SendAsServer(code + " " + nick + " :" + text);
	}

	void reset(User *user) {
		user->sasl_state = 0;
		user->sasl_buf.clear();
	}

	void fail(User *user) {
		reset(user);
		numeric(user, "904", Utils::make_string(user->mLang, "SASL authentication failed"));
	}

	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");

		if (user->cap_sasl == false) {
			const std::string nick = user->bSentNick ? user->mNickName : std::string("*");
			user->SendAsServer("421 " + nick + " AUTHENTICATE :" + Utils::make_string(user->mLang, "You must request the sasl capability to use this command"));
			return;
		}
		if (results.size() < 2) {
			SendNeedParams(user, "AUTHENTICATE", "Syntax: AUTHENTICATE <mechanism|data>");
			return;
		}
		if (user->bSentNick) {
			numeric(user, "904", Utils::make_string(user->mLang, "SASL authentication is only available while connecting."));
			return;
		}
		if (user->sasl_account.empty() == false) {
			numeric(user, "907", Utils::make_string(user->mLang, "You have already authenticated using SASL"));
			return;
		}

		const std::string &arg = results[1];
		if (arg == "*") {
			reset(user);
			numeric(user, "906", Utils::make_string(user->mLang, "SASL authentication aborted"));
			return;
		}

		// Primer mensaje: el mecanismo.
		if (user->sasl_state == 0) {
			if (strcasecmp(arg.c_str(), "PLAIN") != 0) {
				user->SendAsServer("908 * PLAIN :" + Utils::make_string(user->mLang, "are available SASL mechanisms"));
				fail(user);
				return;
			}
			user->sasl_state = 1;
			user->sasl_buf.clear();
			user->SendAsServer("AUTHENTICATE +");
			return;
		}

		// Datos: bloques de 400 bytes; un bloque menor (o "+") cierra la respuesta.
		if (arg.size() > CHUNK) {
			reset(user);
			numeric(user, "905", Utils::make_string(user->mLang, "SASL message too long"));
			return;
		}
		if (arg != "+")
			user->sasl_buf.append(arg);
		if (user->sasl_buf.size() > MAX_TOTAL) {
			reset(user);
			numeric(user, "905", Utils::make_string(user->mLang, "SASL message too long"));
			return;
		}
		if (arg.size() == CHUNK)
			return;   // vendran mas bloques

		const std::string datos = decode_base64(user->sasl_buf);
		reset(user);

		// authzid \0 authcid \0 clave
		const size_t p1 = datos.find('\0');
		const size_t p2 = (p1 == std::string::npos) ? std::string::npos : datos.find('\0', p1 + 1);
		if (p1 == std::string::npos || p2 == std::string::npos) {
			fail(user);
			return;
		}
		const std::string authzid = datos.substr(0, p1);
		std::string authcid = datos.substr(p1 + 1, p2 - p1 - 1);
		const std::string clave = datos.substr(p2 + 1);
		if (authcid.empty())
			authcid = authzid;
		if (authcid.empty() || clave.empty() || (!authzid.empty() && strcasecmp(authzid.c_str(), authcid.c_str()) != 0)
				|| Utils::checknick(authcid) == false || DB::EscapeChar(authcid) == true) {
			fail(user);
			return;
		}

		// Mismo limite de intentos que /nick nick:clave.
		auto it = bForce.find(authcid);
		if (it != bForce.end() && it->second >= 7) {
			user->deliver(":" + config["nickserv"].as<std::string>() + " NOTICE * :" + Utils::make_string(user->mLang, "Too much identify attempts for this nick. Try in 1 hour."));
			fail(user);
			return;
		}
		if (NickServ::IsSuspended(authcid) == true) {
			numeric(user, "902", Utils::make_string(user->mLang, "You must use a nick assigned to you"));
			return;
		}
		if (NickServ::Login(authcid, clave) == false) {
			if (NickServ::IsRegistered(authcid) == true)
				bForce[authcid] = (it != bForce.end()) ? it->second + 1 : 1;
			fail(user);
			return;
		}

		bForce[authcid] = 0;
		user->sasl_account = authcid;
		user->PassWord = clave;
		user->SendAsServer("900 * *!*@" + user->mHost + " " + authcid + " :" + Utils::make_string(user->mLang, "You are now logged in as %s", authcid.c_str()));
		numeric(user, "903", Utils::make_string(user->mLang, "SASL authentication successful"));
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Authenticate);
}
