/*
 * SILENCE: lista de mascaras (nick!ident@host) cuyos privados y notices no te llegan.
 *   SILENCE            muestra tu lista
 *   SILENCE +mascara   anade (nick, user@host o nick!user@host, con comodines)
 *   SILENCE -mascara   quita
 * Los IRCops no se pueden silenciar. La lista dura mientras estas conectado.
 */

#include "ZeusiRCd.h"
#include "module.h"
#include "Utils.h"
#include "services.h"
#include "Server.h"

class CMD_Silence : public Module
{
	public:
	CMD_Silence() : Module("SILENCE", 50, false) {};
	~CMD_Silence() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		if (!user->bSentNick) {
			user->SendAsServer("461 ZeusiRCd :" + Utils::make_string(user->mLang, "You havent used the NICK command yet, you have limited access."));
			return;
		}
		if (split.size() < 2) {
			for (auto &m : Silence::List(user))
				user->SendAsServer("271 " + user->mNickName + " " + user->mNickName + " " + m);
			user->SendAsServer("272 " + user->mNickName + " :" + Utils::make_string(user->mLang, "End of Silence List"));
			return;
		}
		const std::string arg = split[1];
		const char op = arg[0];
		std::string mascara = arg.substr(1);
		if ((op != '+' && op != '-') || mascara.empty()) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "Syntax: SILENCE [+|-]<nick|mask>"));
			return;
		}
		if (mascara.length() > 100 || mascara.find_first_of(",\r\n\t") != std::string::npos) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The silence mask is not valid."));
			return;
		}
		mascara = Silence::Normalize(mascara);
		if (op == '+') {
			if (Silence::Add(user, mascara) == false) {
				user->SendAsServer("511 " + user->mNickName + " " + mascara + " :" + Utils::make_string(user->mLang, "Your silence list is full."));
				return;
			}
		} else
			Silence::Remove(user, mascara);
		user->deliver(user->messageHeader() + "SILENCE " + op + mascara);
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Silence);
}
