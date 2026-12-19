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

// TAGMSG <destino>: mensaje que solo lleva etiquetas de cliente (+typing, +draft/reply, ...).
// IRCv3 message-tags: https://ircv3.net/specs/extensions/message-tags
// Solo llega a quien tiene la capacidad message-tags. Si el emisor no puede hablar en el canal
// o el destinatario no admite mensajes suyos, se descarta sin avisar (son indicadores efimeros).

#include "ZeusiRCd.h"
#include "module.h"
#include "Utils.h"
#include "services.h"
#include "helpfmt.h"
#include <strings.h>

class CMD_Tagmsg : public Module
{
	public:
	CMD_Tagmsg() : Module("TAGMSG", 50, false) {};
	~CMD_Tagmsg() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (!user->bSentNick) {
			user->SendAsServer("461 ZeusiRCd :" + Utils::make_string(user->mLang, "You havent used the NICK command yet, you have limited access."));
			return;
		}
		if (user->cap_message_tags == false) {
			user->SendAsServer("421 " + user->mNickName + " :" + Utils::make_string(user->mLang, "Unknown command.") + " ( TAGMSG )");
			return;
		}
		if (results.size() < 2) {
			SendNeedParams(user, "TAGMSG", "Syntax: TAGMSG <target>");
			return;
		}
		if (user->clientTags.empty())
			return;

		const std::string linea = user->clientTagPrefix() + user->messageHeader() + "TAGMSG " + results[1];

		if (results[1][0] == '#') {
			Channel *chan = Channel::GetChannel(results[1]);
			if (!chan) {
				user->SendAsServer("403 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel doesnt exists."));
				return;
			}
			if (chan->HasUser(user) == false) {
				user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "You are not into the channel."));
				return;
			}
			const bool op = user->getMode('o') == true || chan->IsOperator(user) || chan->IsHalfOperator(user);
			if (!op && !chan->IsVoice(user)) {
				if (chan->hasflag('m')) return;
				if (chan->hasflag('M') && user->getMode('r') == false) return;
				if (chan->hasflag('W') && user->getMode('r') == false && user->getMode('w') == false) return;
				if (ChanServ::IsRegistered(chan->name) == true && ChanServ::HasMode(chan->name, "MODERATED")) return;
			}
			if (user->getMode('B') == false && (chan->IsBan(user->mNickName + "!" + user->mIdent + "@" + user->mCloak) == true
					|| chan->IsBan(user->mNickName + "!" + user->mIdent + "@" + user->mvHost) == true))
				return;
			for (auto *u : chan->users) {
				if (u == user || u->is_local == false || u->cap_message_tags == false)
					continue;
				u->deliver(linea);
			}
			if (user->cap_echo_message)
				user->deliver(linea);
			return;
		}

		User *target = User::GetUser(results[1]);
		if (!target) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick doesnt exists or cannot receive messages."));
			return;
		}
		if (target != user && user->getMode('o') == false) {
			if (target->getMode('D') == true) return;
			if (target->getMode('R') == true && user->getMode('r') == false) return;
			if (NickServ::GetOption("ONLYREG", results[1]) == true && user->getMode('r') == false) return;
			if (target->is_local == true && Silence::Blocked(target, user->mNickName + "!" + user->mIdent + "@" + user->mvHost) == true) return;
		}
		if (user->cap_echo_message || target == user)
			user->deliver(linea);
		if (target != user && target->is_local == true && target->cap_message_tags == true)
			target->deliver(linea);
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Tagmsg);
}
