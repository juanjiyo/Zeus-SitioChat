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
#include "Server.h"
#include "helpfmt.h"

class CMD_User : public Module
{
	public:
	CMD_User() : Module("USER", 50, false) {};
	~CMD_User() {};
	virtual void command(User *user, std::string message) override {
		std::string ident;
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (results.size() < 5) {
			SendNeedParams(user, "USER", "Syntax: USER <ident> <mode> <unused> :<realname>");
			return;
		} if (results[1].length() > 10)
			ident = results[1].substr(0, 9);
		else
			ident = results[1];
		user->mIdent = ident; { size_t rp = message.find(" :"); user->mRealName = (rp != std::string::npos) ? message.substr(rp + 2) : results[4]; } const bool primera = !user->bSentUser; user->bSentUser = true; if (primera && user->bSentNick) DebugServ::say("CONECTA", DebugServ::GREEN + "Conecta" + DebugServ::C + ":" + DebugServ::BLUE + " NICK" + DebugServ::C + ": " + user->mNickName + " " + DebugServ::O + DebugServ::BLUE + "IDENT" + DebugServ::C + ": " + user->mIdent + " " + DebugServ::O + DebugServ::BLUE + "IP/HOST" + DebugServ::C + ": " + user->mHost + " " + DebugServ::O + DebugServ::BLUE + "REALNAME" + DebugServ::C + ": " + user->mRealName + " " + DebugServ::O + DebugServ::BLUE + "SERVIDOR" + DebugServ::C + ": " + config["serverName"].as<std::string>());
		Server::Send("SUSER " + user->mNickName + " " + ident); user->AutoJoin();
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_User);
}
