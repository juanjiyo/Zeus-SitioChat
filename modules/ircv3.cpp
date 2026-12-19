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

// IRCv3 capability negotiation (CAP) segun https://ircv3.net/specs/extensions/capability-negotiation
//
// Capacidades: away-notify, userhost-in-names, multi-prefix, server-time, setname, sasl (PLAIN),
// account-notify, extended-join, chghost, invite-notify, echo-message, message-tags.
// - CAP REQ se acepta o se rechaza entero: si alguna capacidad no existe, NAK de toda la lista.
// - Mientras un cliente no registrado negocia (CAP LS/REQ sin CAP END) el registro queda retenido:
//   el NICK se guarda en User::pendingNick y se procesa al llegar el CAP END.

#include "ZeusiRCd.h"
#include "module.h"
#include "helpfmt.h"
#include <strings.h>

namespace {

struct Capability {
	const char *name;
	const char *value;          // valor que se anuncia con CAP LS 302 (nullptr = sin valor)
	bool User::*flag;
};

const Capability CAPS[] = {
	{"away-notify",       nullptr, &User::away_notify},
	{"userhost-in-names", nullptr, &User::userhost_in_names},
	{"multi-prefix",      nullptr, &User::cap_multi_prefix},
	{"server-time",       nullptr, &User::cap_server_time},
	{"setname",           nullptr, &User::cap_setname},
	{"sasl",              "PLAIN", &User::cap_sasl},
	{"account-notify",    nullptr, &User::cap_account_notify},
	{"extended-join",     nullptr, &User::cap_extended_join},
	{"chghost",           nullptr, &User::cap_chghost},
	{"invite-notify",     nullptr, &User::cap_invite_notify},
	{"echo-message",      nullptr, &User::cap_echo_message},
	{"message-tags",      nullptr, &User::cap_message_tags},
	{"account-tag",       nullptr, &User::cap_account_tag},
	{"cap-notify",        nullptr, &User::cap_notify},
};

const Capability *findCap(const std::string &name)
{
	for (const auto &c : CAPS)
		if (strcasecmp(c.name, name.c_str()) == 0)
			return &c;
	return nullptr;
}

}

class IRCv3 : public Module
{
	public:
	IRCv3() : Module("CAP", 50, false) {};
	~IRCv3() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (results.size() < 2) {
			SendNeedParams(user, "CAP", "Syntax: CAP <LS|LIST|REQ|END> [parameters]");
			return;
		}
		std::string sub = results[1];
		for (auto &ch : sub) ch = toupper((unsigned char) ch);
		const std::string nick = user->bSentNick ? user->mNickName : std::string("*");

		// Antes de registrarse, cualquier CAP retiene el registro hasta el CAP END.
		if (user->bSentNick == false)
			user->negotiating = true;

		if (sub == "LS") {
			if (results.size() > 2 && atoi(results[2].c_str()) >= 302)
				user->cap302 = true;
			std::string lista;
			for (const auto &c : CAPS) {
				if (!lista.empty()) lista.append(" ");
				lista.append(c.name);
				if (user->cap302 && c.value != nullptr)
					lista.append(std::string("=") + c.value);
			}
			user->SendAsServer("CAP " + nick + " LS :" + lista);
		} else if (sub == "LIST") {
			std::string lista;
			for (const auto &c : CAPS)
				if (user->*(c.flag)) {
					if (!lista.empty()) lista.append(" ");
					lista.append(c.name);
				}
			user->SendAsServer("CAP " + nick + " LIST :" + lista);
		} else if (sub == "REQ") {
			request(user, nick, results);
		} else if (sub == "END") {
			user->negotiating = false;
			if (user->bSentNick == false && user->pendingNick.empty() == false) {
				const std::string nk = user->pendingNick;
				user->pendingNick.clear();
				user->Parse(nk);
			}
		} else {
			user->SendAsServer("410 " + nick + " " + results[1] + " :" + Utils::make_string(user->mLang, "Invalid CAP subcommand"));
		}
	}

	// La peticion se acepta o se rechaza entera (ACK/NAK con la lista tal cual la mando el cliente).
	void request(User *user, const std::string &nick, const std::vector<std::string> &results) {
		std::string lista;
		for (size_t i = 2; i < results.size(); i++) {
			if (!lista.empty()) lista.append(" ");
			lista.append(results[i]);
		}
		if (!lista.empty() && lista[0] == ':')
			lista.erase(0, 1);

		std::vector<std::string> tokens;
		Utils::split(lista, tokens, " ");
		std::vector<std::pair<const Capability *, bool> > cambios;
		bool ok = !tokens.empty();
		for (const auto &t : tokens) {
			if (t.empty())
				continue;
			const bool quitar = (t[0] == '-');
			const Capability *c = findCap(quitar ? t.substr(1) : t);
			if (c == nullptr) {
				ok = false;
				break;
			}
			cambios.push_back(std::make_pair(c, !quitar));
		}
		if (ok == false) {
			user->SendAsServer("CAP " + nick + " NAK :" + lista);
			return;
		}
		// El ACK va antes de aplicar los cambios, asi server-time ya no marca el propio ACK.
		user->SendAsServer("CAP " + nick + " ACK :" + lista);
		for (const auto &c : cambios)
			user->*(c.first->flag) = c.second;
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new IRCv3);
}
