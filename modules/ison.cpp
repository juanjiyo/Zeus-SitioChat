/*
 * ISON: dice cuales de los nicks indicados estan conectados. Es lo que usan los clientes para /notify
 * cuando el servidor no tiene WATCH.
 *   ISON nick1 nick2 ...     o     ISON :nick1 nick2 ...
 * Responde 303 con los nicks conectados (los servicios cuentan como conectados).
 */

#include "ZeusiRCd.h"
#include "module.h"
#include "Utils.h"
#include "services.h"
#include "helpfmt.h"

class CMD_Ison : public Module
{
	public:
	CMD_Ison() : Module("ISON", 50, false) {};
	~CMD_Ison() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		if (split.size() < 2) {
			SendNeedParams(user, "ISON", "Syntax: ISON <nick> [nick...]");
			return;
		}
		std::string conectados;
		for (size_t i = 1; i < split.size(); i++) {
			std::string nick = split[i];
			if (i == 1 && !nick.empty() && nick[0] == ':')
				nick = nick.substr(1);
			if (nick.empty())
				continue;
			std::string ident, host;
			User *t = User::GetUser(nick);
			std::string real;
			if (Watch::Present(t))
				real = t->mNickName;
			else if (Watch::Service(nick, ident, host))
				real = nick;
			else
				continue;
			conectados += (conectados.empty() ? "" : " ") + real;
		}
		user->SendAsServer("303 " + user->mNickName + " :" + conectados);
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Ison);
}
