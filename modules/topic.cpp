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
#include "chanmodes.h"
#include "module.h"
#include "services.h"
#include "base64.h"

class CMD_Topic : public Module
{
	public:
	CMD_Topic() : Module("TOPIC", 50, false) {};
	~CMD_Topic() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (!user->bSentNick) {
			user->SendAsServer("461 ZeusiRCd :" + Utils::make_string(user->mLang, "You havent used the NICK command yet, you have limited access."));
			return;
		}
		else if (results.size() == 2) {
			Channel* chan = Channel::GetChannel(results[1]);
			if (chan) {
				if (chan->mTopic.empty()) {
					user->SendAsServer("331 " + chan->name + " :" + Utils::make_string(user->mLang, "No topic is set !"));
				}
				else {
					user->SendAsServer("332 " + user->mNickName + " " + chan->name + " :" + chan->mTopic);
				}
			}
		}
		else if (results.size() >= 3) {
			Channel* chan = Channel::GetChannel(results[1]);
			if (!chan) {
				user->SendAsServer("403 " + user->mNickName + " " + results[1] + " :No such channel");
				return;
			} else if (chan->HasUser(user) == false) {
				user->SendAsServer("442 " + user->mNickName + " " + chan->name + " :You're not on that channel");
				return;
			} else if (chan->hasflag('t') && user->getMode('o') == false && chan->IsOperator(user) == false && chan->IsHalfOperator(user) == false) {
				user->SendAsServer("482 " + user->mNickName + " " + chan->name + " :You're not channel operator (+t)");
				return;
			} else if (chan->getMode('r') == true && ChanServ::HasMode(chan->name, "TOPICLOCK")) {
				user->SendAsServer("482 " + user->mNickName + " " + chan->name + " :" + Utils::make_string(user->mLang, "The topic of %s is locked (TOPICLOCK). Use /msg CHaN TOPIC.", chan->name.c_str()));
				return;
			}
			std::string texto;
			for (unsigned int i = 2; i < results.size(); ++i) { texto.append(results[i] + " "); }
			while (!texto.empty() && texto.back() == ' ') texto.pop_back();
			if (!texto.empty() && texto[0] == ':') texto.erase(0, 1);
			if (texto.size() > 300) texto.resize(300);
			if (!texto.empty() && OperServ::IsSpam(texto, "T") == true && OperServ::IsSpam(texto, "E") == false && user->getMode('o') == false) {
				Oper oper;
				oper.GlobOPs(Utils::make_string("", "Nickname %s try to make SPAM into the topic of channel: %s", user->mNickName.c_str(), chan->name.c_str()));
				DebugServ::say("SPAM", DebugServ::RED + user->mNickName + DebugServ::C + " intenta poner spam en el topic de " + chan->name);
				user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The topic of channel %s contains SPAM.", chan->name.c_str()));
				return;
			}
			chan->mTopic = texto;
			if (chan->getMode('r') == true && ChanServ::HasMode(chan->name, "KEEPTOPIC") && ChanServ::HasMode(chan->name, "DEFTOPIC") == 0 && Server::HUBExiste() == true)
				ChanServ::ExecDB("UPDATE CANALES SET TOPIC='" + (texto.empty() ? std::string("") : encode_base64((const unsigned char*)texto.c_str(), texto.length())) + "' WHERE NOMBRE='" + chan->name + "';");
			chan->broadcast(user->messageHeader() + "TOPIC " + chan->name + " :" + texto);
			if (texto.empty()) DebugServ::say("TOPIC", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "quita el topic de" + DebugServ::BLUE + " " + chan->name); else DebugServ::say("TOPIC", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "cambia el topic de" + DebugServ::BLUE + " " + chan->name + " " + DebugServ::C + "por: " + texto);
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Topic);
}
