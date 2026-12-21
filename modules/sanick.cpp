/* SANICK <nick> <nuevo_nick>: cambia por la fuerza el nick de un usuario (solo ADMIN o superior). */
#include "ZeusiRCd.h"
#include "debugserv.h"
#include "module.h"
#include "db.h"
#include "Server.h"
#include "oper.h"
#include "Utils.h"
#include "services.h"
#include "sha256.h"
#include "staffrank.h"
#include "helpfmt.h"

extern OperSet miRCOps;

class CMD_Sanick : public Module
{
	public:
	CMD_Sanick() : Module("SANICK", 50, false) {};
	~CMD_Sanick() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (!user->bSentNick)
			return;
		if (StaffRankOf(user) < 3) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your staff rank does not allow this command."));
			return;
		} else if (results.size() < 3) {
			SendNeedParams(user, "SANICK", "Syntax: SANICK <nick> <new_nick>");
			return;
		}
		User *target = User::GetUser(results[1]);
		if (!target) {
			user->SendAsServer("401 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick does not exist."));
			return;
		} else if (target->is_local == false) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "You can only change the nick of users connected to this server."));
			return;
		}
		if (target->getMode('k') == true && target != user && StaffRankOf(user) < 4) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick has protections enabled."));
			return;
		}
		const std::string newnick = results[2];
		if (Utils::checknick(newnick) == false || newnick.length() > config["nicklen"].as<unsigned int>()
			|| newnick.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-[]{}|^") != std::string::npos) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick contains no-valid characters."));
			return;
		}
		static const char *svc[] = {"nickserv", "chanserv", "hostserv", "operserv", "cregserv", "chanfixserv", "memoserv", "clonesserv", "spamserv"};
		for (auto k : svc) {
			if (config[k] && strcasecmp(config[k].as<std::string>().c_str(), newnick.c_str()) == 0) {
				user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "That nick is reserved for services."));
				return;
			}
		}
		const bool mismo = strcasecmp(newnick.c_str(), target->mNickName.c_str()) == 0;
		if (!mismo && User::FindUser(newnick) == true) {
			user->SendAsServer("433 " + user->mNickName + " " + newnick + " :" + Utils::make_string(user->mLang, "The nick is used by somebody."));
			return;
		} else if (!mismo && NickServ::IsRegistered(newnick) == true) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick %s is registered, it cannot be forced.", newnick.c_str()));
			return;
		}
		const std::string viejo = target->mNickName;
		Oper oper;
		oper.GlobOPs(Utils::make_string("", "SANICK: %s changes nick of %s to %s.", user->mNickName.c_str(), viejo.c_str(), newnick.c_str()));
		DebugServ::say("SANICK", DebugServ::BLUE + user->mNickName + " " + DebugServ::RED + "SANICK" + DebugServ::C + " cambia el nick de" + DebugServ::BLUE + " " + viejo + " " + DebugServ::C + "a" + DebugServ::BLUE + " " + newnick);
		if (target->getMode('r') == true) {
			target->setMode('r', false);
			target->CheckAccount();
			target->SendAsServer("MODE " + viejo + " -r");
			Server::Send("UMODE " + viejo + " -r");
		}
		target->deliver(target->messageHeader() + "NICK " + newnick);
		Server::Send("NICK " + viejo + " " + newnick);
		std::string oldheader = target->messageHeader();
		target->mNickName = newnick;
		User::ChangeNickName(viejo, newnick);
		for (auto channel : target->channels) {
			channel->broadcast_except_me(newnick, oldheader + "NICK " + newnick);
			ChanServ::CheckModes(target, channel->name);
		}
		if (OperServ::IsOper(newnick) == true && target->getMode('o') == false) {
			miRCOps.insert(newnick);
			target->setMode('o', true);
			target->SendAsServer("MODE " + newnick + " +o");
			Server::Send("UMODE " + newnick + " +o");
		} else if (target->getMode('o') == true && OperServ::IsOper(newnick) == false) {
			miRCOps.erase(newnick);
			target->setMode('o', false);
			target->SendAsServer("MODE " + newnick + " -o");
			Server::Send("UMODE " + newnick + " -o");
		}
		target->Cycle();
		target->SendAsServer("461 " + newnick + " :" + Utils::make_string(target->mLang, "An administrator has changed your nick."));
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Sanick);
}
