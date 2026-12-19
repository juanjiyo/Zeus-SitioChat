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
#include "module.h"
#include "staffrank.h"
#include "Utils.h"
#include "Server.h"
#include "Config.h"
#include "helpfmt.h"

class CMD_Squit : public Module
{
	public:
	CMD_Squit() : Module("SQUIT", 50, false) {};
	~CMD_Squit() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (results.size() < 2) {
			SendNeedParams(user, "SQUIT", "Syntax: SQUIT <server>");
			return;
		} else if (user->getMode('o') == false && StaffRankOf(user) < 4) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "You do not have iRCop privileges."));
			return;
		} else if (Server::Exists(results[1]) == false) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The server is not connected."));
			return;
		} else if (strcasecmp(results[1].c_str(), config["serverName"].as<std::string>().c_str()) == 0) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "You can not make an SQUIT to your own server."));
			return;
		} else {
			Server::SQUIT(results[1], true, true); DebugServ::say("SQUIT", DebugServ::BLUE + user->mNickName + " " + DebugServ::RED + "SQUIT" + DebugServ::C + " desconecta el servidor" + DebugServ::BLUE + " " + results[1]);
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The server has been disconnected."));
			return;
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Squit);
}
