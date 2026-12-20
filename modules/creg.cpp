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
#include "staffrank.h"
#include "helpfmt.h"
#include "debugserv.h"
#include "module.h"
#include "db.h"
#include "Server.h"
#include "oper.h"
#include "Utils.h"
#include "services.h"
#include "base64.h"
#include "Config.h"
#include "sha256.h"

using namespace std;

class CMD_CR : public Module
{
	public:
	CMD_CR() : Module("CR", 50, false) {};
	~CMD_CR() {};

	static void say(User *user, const std::string &svc, const std::string &text) {
		user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + text);
	}

	// Inserts the channel (owner = user), syncs it and sets +r. Shared by REGISTER and SAREGISTER.
	static void registerChannel(User *user, const std::string &svc, const std::string &chan, std::string topic) {
		if (topic.empty())
			topic = Utils::make_string("", "The channel has been registered.");
		if (topic.length() > 300)
			topic.resize(300);

		string sql = "INSERT INTO CANALES (NOMBRE, OWNER, MODOS, CLAVE, TOPIC, REGISTERED, LASTUSED) VALUES ('" + chan + "', '" + user->mNickName + "', '+r', '', '" + encode_base64((const unsigned char*)topic.c_str(), topic.length()) + "',  " + std::to_string(time(0)) + ", " + std::to_string(time(0)) + ");";
		if (DB::SQLiteNoReturn(sql) == false) {
			say(user, svc, Utils::make_string(user->mLang, "The channel %s cannot be registered. Please contact with an iRCop.", chan.c_str()));
			return;
		}
		if (config["database"]["cluster"].as<bool>() == false) {
			sql = "DB " + DB::GenerateID() + " " + sql;
			DB::AlmacenaDB(sql);
			Server::Send(sql);
		}
		sql = "INSERT INTO CMODES (CANAL) VALUES ('" + chan + "');";
		if (DB::SQLiteNoReturn(sql) == false) {
			say(user, svc, Utils::make_string(user->mLang, "The channel %s cannot be registered. Please contact with an iRCop.", chan.c_str()));
			return;
		}
		if (config["database"]["cluster"].as<bool>() == false) {
			sql = "DB " + DB::GenerateID() + " " + sql;
			DB::AlmacenaDB(sql);
			Server::Send(sql);
		}
		say(user, svc, Utils::make_string(user->mLang, "The channel %s has been registered.", chan.c_str()));
		Channel* c = Channel::GetChannel(chan);
		if (c) {
			if (c->getMode('r') == false) {
				c->setMode('r', true);
				c->broadcast(":" + svc + " MODE " + c->name + " +r");
				Server::Send("CMODE " + svc + " " + c->name + " +r");
			}
		}
	}

	virtual void command(User *user, std::string message) override {
		message = message.substr(message.find_first_of(" \t") + 1);
		std::vector<std::string> split;
		Utils::split(message, split, " ");

		if (split.size() == 0)
			return;

		std::string cmd = split[0];
		std::transform(cmd.begin(), cmd.end(), cmd.begin(), ::toupper); if (cmd != "HELP") DebugServ::say("CREGSERV", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "usa" + DebugServ::BLUE + " CREG " + DebugServ::RED + cmd + DebugServ::C + "");

		const std::string svc = config["cregserv"].IsDefined() ? config["cregserv"].as<std::string>() : std::string("CReG");
		if (UnknownCommand(user, svc, cmd, {"HELP","REGISTER","SAREGISTER"})) return;

		if (cmd == "HELP") {
			if (split.size() > 1) {
				std::string t = split[1];
				std::transform(t.begin(), t.end(), t.begin(), ::toupper);
				if (t == "REGISTER")
					SendHelpTopic(user, svc, "REGISTER", "Registra un canal (debes estar dentro con @).", "REGISTER <#canal> [descripción]");
				else if (t == "SAREGISTER" && HelpRankDenied(user, svc, 3))
					return;
				else if (t == "SAREGISTER")
					SendHelpTopic(user, svc, "SAREGISTER", "Registra un canal sin estar dentro (solo IRCops).", "SAREGISTER <#canal> [descripción]");
				else
					user->deliver(":" + svc + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "There is no help for that command."));
				return;
			}
			SendHelpBlock(user, svc, "cr",
				{"CReG te permite registrar canales."},
				{{"Comandos para los usuarios:", {{"REGISTER", "Registra un canal (debes estar dentro con @)."}}},
				 {"Comandos para IRCops:", {{"SAREGISTER", "Registra un canal sin estar dentro."}}}},
				{});
			return;
		}

		std::string topic;
		for (unsigned int i = 2; i < split.size(); i++)
			topic += (i > 2 ? " " : "") + split[i];

		if (cmd == "REGISTER") {
			if (split.size() < 2) {
				say(user, svc, Utils::make_string(user->mLang, "Syntax: REGISTER <#channel> [description]"));
			} else if (Utils::checkchan(split[1]) == false || DB::EscapeChar(split[1]) == true) {
				say(user, svc, Utils::make_string(user->mLang, "The channel name is not valid."));
			} else if (ChanServ::IsForbidden(split[1]) == true) {
				say(user, svc, Utils::make_string(user->mLang, "The channel %s is forbidden and cannot be registered.", split[1].c_str()));
			} else if (ChanServ::IsRegistered(split[1]) == true) {
				say(user, svc, Utils::make_string(user->mLang, "The channel %s is already registered.", split[1].c_str()));
			} else if (user->getMode('r') == false) {
				say(user, svc, Utils::make_string(user->mLang, "To make this action, you need identify first."));
			} else if (Server::HUBExiste() == false) {
				say(user, svc, Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
			} else if (ChanServ::CanRegister(user, split[1]) == false) {
				say(user, svc, Utils::make_string(user->mLang, "You need to be into the channel and got @ to make %s.", "REGISTER"));
			} else {
				registerChannel(user, svc, split[1], topic);
			}
			return;
		}

		if (cmd == "SAREGISTER") {
			if (StaffRankOf(user) < 3) {
				say(user, svc, Utils::make_string(user->mLang, "You need to be an IRCop to use this command."));
			} else if (user->getMode('r') == false) {
				say(user, svc, Utils::make_string(user->mLang, "To make this action, you need identify first."));
			} else if (split.size() < 2) {
				say(user, svc, Utils::make_string(user->mLang, "Syntax: SAREGISTER <#channel> [description]"));
			} else if (Server::HUBExiste() == false) {
				say(user, svc, Utils::make_string(user->mLang, "The HUB doesnt exists, DBs are in read-only mode."));
			} else if (Utils::checkchan(split[1]) == false || DB::EscapeChar(split[1]) == true) {
				say(user, svc, Utils::make_string(user->mLang, "The channel name is not valid."));
			} else if (ChanServ::IsForbidden(split[1]) == true) {
				say(user, svc, Utils::make_string(user->mLang, "The channel %s is forbidden and cannot be registered.", split[1].c_str()));
			} else if (ChanServ::IsRegistered(split[1]) == true) {
				say(user, svc, Utils::make_string(user->mLang, "The channel %s is already registered.", split[1].c_str()));
			} else {
				registerChannel(user, svc, split[1], topic);
			}
			return;
		}

	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_CR);
}
