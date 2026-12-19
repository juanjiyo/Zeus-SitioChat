/* SAMODE <#canal> <modos> [parametros]: cambia modos de canal con privilegios de IRCop (solo ADMIN o superior). */
#include "ZeusiRCd.h"
#include "debugserv.h"
#include "module.h"
#include "db.h"
#include "Server.h"
#include "oper.h"
#include "Utils.h"
#include "services.h"
#include "staffrank.h"
#include "helpfmt.h"

class CMD_Samode : public Module
{
	public:
	CMD_Samode() : Module("SAMODE", 50, false) {};
	~CMD_Samode() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (!user->bSentNick)
			return;
		if (StaffRankOf(user) < 3 || user->getMode('o') == false) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your staff rank does not allow this command."));
			return;
		} else if (results.size() < 3 || results[1][0] != '#') {
			SendNeedParams(user, "SAMODE", "Syntax: SAMODE <#channel> <modes> [parameters]");
			return;
		}
		if (!Channel::GetChannel(results[1])) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The channel is empty."));
			return;
		}
		std::string args;
		for (unsigned int i = 2; i < results.size(); i++) {
			if (!args.empty()) args.append(" ");
			args.append(results[i]);
		}
		Oper oper;
		oper.GlobOPs(Utils::make_string("", "SAMODE: %s sets %s %s.", user->mNickName.c_str(), results[1].c_str(), args.c_str()));
		DebugServ::say("SAMODE", DebugServ::BLUE + user->mNickName + " " + DebugServ::RED + "SAMODE" + DebugServ::C + " en" + DebugServ::BLUE + " " + results[1] + " " + DebugServ::C + "modos" + DebugServ::BLUE + " " + results[2]); user->Parse("MODE " + results[1] + " " + args);
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Samode);
}
