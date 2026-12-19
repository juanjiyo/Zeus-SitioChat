/* INVITE <nick> <#canal>: invita a un nick; con +i es la unica forma de entrar. */
#include "ZeusiRCd.h"
#include "debugserv.h"
#include "module.h"
#include "Server.h"
#include "Utils.h"
#include "helpfmt.h"
#include "chanmodes.h"

class CMD_Invite : public Module
{
	public:
	CMD_Invite() : Module("INVITE", 50, false) {};
	~CMD_Invite() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (!user->bSentNick) {
			user->SendAsServer("461 ZeusiRCd :" + Utils::make_string(user->mLang, "You havent used the NICK command yet, you have limited access."));
			return;
		} else if (results.size() < 3) {
			SendNeedParams(user, "INVITE", "Syntax: INVITE <nick> <#channel>");
			return;
		}
		Channel *chan = Channel::GetChannel(results[2]);
		User *target = User::GetUser(results[1]);
		if (!chan) {
			user->SendAsServer("403 " + user->mNickName + " " + results[2] + " :No such channel");
		} else if (chan->HasUser(user) == false) {
			user->SendAsServer("442 " + user->mNickName + " " + chan->name + " :You're not on that channel");
		} else if (!target) {
			user->SendAsServer("401 " + user->mNickName + " " + results[1] + " :No such nick");
		} else if (chan->HasUser(target) == true) {
			user->SendAsServer("443 " + user->mNickName + " " + target->mNickName + " " + chan->name + " :is already on channel");
		} else if (chan->hasflag('i') && user->getMode('o') == false && chan->IsOperator(user) == false && chan->IsHalfOperator(user) == false) {
			user->SendAsServer("482 " + user->mNickName + " " + chan->name + " :You're not channel operator");
		} else {
			channel_mtx.lock();
			chan->invited.insert(ChanModes::lc(target->mNickName));
			channel_mtx.unlock(); DebugServ::say("INVITE", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "invita a" + DebugServ::BLUE + " " + target->mNickName + " " + DebugServ::C + "a" + DebugServ::BLUE + " " + chan->name);
			user->SendAsServer("341 " + user->mNickName + " " + target->mNickName + " " + chan->name);
			if (target->is_local == true)
				target->deliver(user->messageHeader() + "INVITE " + target->mNickName + " :" + chan->name);
			// invite-notify: los operadores del canal que lo piden tambien se enteran
			for (auto *u : chan->users) {
				if (u != user && u != target && u->is_local == true && u->cap_invite_notify == true
						&& (chan->IsOperator(u) == true || chan->IsHalfOperator(u) == true))
					u->deliver(user->messageHeader() + "INVITE " + target->mNickName + " " + chan->name);
			}
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Invite);
}
