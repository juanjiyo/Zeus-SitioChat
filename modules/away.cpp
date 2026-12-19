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
#include <map>
#include <mutex>
#include <algorithm>
static std::mutex awayinfo_mtx;
static std::map<std::string, std::pair<std::string, time_t> > awayinfo; // nick(minusculas) -> (mensaje, desde)
static std::string awaydur(long s) {
	const long u[] = {604800, 86400, 3600, 60, 1}; const char *n[] = {"semana", "dia", "hora", "minuto", "segundo"};
	std::string r;
	for (int i = 0; i < 5; i++) if (s >= u[i]) { long k = s / u[i]; s %= u[i]; r += (r.empty() ? "" : " ") + std::to_string(k) + " " + n[i] + (k > 1 ? "s" : ""); }
	return r.empty() ? "0 segundos" : r;
}
#include "module.h"
#include "services.h"
#include "Utils.h"

std::string& ltrim(std::string& str, const std::string& chars = "\t\n\v\f\r ");
std::string& rtrim(std::string& str, const std::string& chars = "\t\n\v\f\r ");
std::string& trim(std::string& str, const std::string& chars = "\t\n\v\f\r ");

class CMD_Away : public Module
{
	public:
	CMD_Away() : Module("AWAY", 50, false) {};
	~CMD_Away() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (!user->bSentNick) {
			user->SendAsServer("461 ZeusiRCd :" + Utils::make_string(user->mLang, "You havent used the NICK command yet, you have limited access."));
			return;
		} else if (results.size() == 1) {
			user->away("", false);
			{ std::string k = user->mNickName; std::transform(k.begin(), k.end(), k.begin(), ::tolower); std::lock_guard<std::mutex> g(awayinfo_mtx); auto it = awayinfo.find(k); std::string tras = (it != awayinfo.end()) ? " " + DebugServ::C + "tras" + DebugServ::BLUE + " " + awaydur((long)(time(0) - it->second.second)) : ""; if (it != awayinfo.end()) awayinfo.erase(it); DebugServ::say("AWAY", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "deja de estar ausente" + tras); }
			user->SendAsServer("305 " + user->mNickName + " :AWAY OFF");
			MemoServ::NotifyLogin(user);
			return;
		} else {
			std::string away = "";
			for (unsigned int i = 1; i < results.size(); ++i) { away.append(results[i] + " "); }
			trim(away);
			if (!away.empty() && away[0] == ':') away.erase(0, 1);
			if (OperServ::IsSpam(away, "A") == true && OperServ::IsSpam(away, "E") == false && user->getMode('o') == false) {
				Oper oper;
				oper.GlobOPs(Utils::make_string("", "Nickname %s try to make SPAM into AWAY.", user->mNickName.c_str()));
				DebugServ::say("SPAM", DebugServ::RED + user->mNickName + DebugServ::C + " intenta poner spam en el AWAY");
				user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your away message contains SPAM."));
				return;
			}
			user->away(away, true);
			{ std::string k = user->mNickName; std::transform(k.begin(), k.end(), k.begin(), ::tolower); std::lock_guard<std::mutex> g(awayinfo_mtx); auto it = awayinfo.find(k); if (it == awayinfo.end()) { awayinfo[k] = std::make_pair(away, time(0)); DebugServ::say("AWAY", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "se ausenta, mensaje:" + DebugServ::BLUE + " " + away); } else if (it->second.first != away) { it->second.first = away; DebugServ::say("AWAY", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "cambia el mensaje de away:" + DebugServ::BLUE + " " + away); } }
			user->SendAsServer("306 " + user->mNickName + " :AWAY ON " + away);
			return;
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Away);
}
