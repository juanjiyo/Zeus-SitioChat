/* SAUMODE <nick> <+/-modos>: cambia por la fuerza los modos de usuario de un nick (solo ADMIN o superior). */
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

class CMD_Saumode : public Module
{
	public:
	CMD_Saumode() : Module("SAUMODE", 50, false) {};
	~CMD_Saumode() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> results;
		Utils::split(message, results, " ");
		if (!user->bSentNick)
			return;
		if (StaffRankOf(user) < 1) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your staff rank does not allow this command."));
			return;
		} else if (results.size() < 3) {
			SendNeedParams(user, "SAUMODE", "Syntax: SAUMODE <nick> <modes>");
			return;
		}
		User *target = User::GetUser(results[1]);
		if (!target) {
			user->SendAsServer("401 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick does not exist."));
			return;
		}
		if (target->getMode('k') == true && target != user && StaffRankOf(user) < 4) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The nick has protections enabled."));
			return;
		}
		// Cualquier IRCop (rango >= 1) puede dar i I n R D K T B. o, r, z y w los pone el servidor.
		// H, k y q (protecciones) siguen siendo de ADMIN y ROOT, y H solo tiene sentido en un IRCop.
		const int rango = StaffRankOf(user);
		const std::string permitidos = std::string("iInRDKTB") + (rango >= 4 ? "Hkq" : ((rango >= 3 && target->getMode('o') == true) ? "Hkq" : ""));
		bool add = true, malo = false;
		char ultimo = 0;
		std::string aplicados;
		for (char c : results[2]) {
			if (c == '+') add = true;
			else if (c == '-') add = false;
			else if (c == 'r') { /* +r/-r manual: se ignora sin avisar */ } else if (permitidos.find(c) != std::string::npos) {
				if (target->getMode(c) != add) {
					target->setMode(c, add);
					Server::Send(std::string("UMODE ") + target->mNickName + " " + (add ? "+" : "-") + c);
					const char signo = add ? '+' : '-';
					if (ultimo != signo) { aplicados.push_back(signo); ultimo = signo; }
					aplicados.push_back(c);
				}
			} else malo = true;
		}
		if (malo)
			user->SendAsServer("501 " + user->mNickName + " :" + Utils::make_string(user->mLang, "Unknown user mode, or one you cannot change."));
		if (aplicados.empty())
			return;
		if (target->is_local == true)
			target->deliver(":" + config["serverName"].as<std::string>() + " MODE " + target->mNickName + " :" + aplicados);
		DebugServ::say("MODE", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "SAUMODE" + DebugServ::BLUE + " " + target->mNickName + " " + DebugServ::C + "modos" + DebugServ::BLUE + " " + aplicados);
		Oper oper;
		oper.GlobOPs(Utils::make_string("", "SAUMODE: %s sets %s on %s.", user->mNickName.c_str(), aplicados.c_str(), target->mNickName.c_str()));
		user->deliver(":" + config["operserv"].as<std::string>() + " NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Modes %s applied to %s.", aplicados.c_str(), target->mNickName.c_str()));
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Saumode);
}
