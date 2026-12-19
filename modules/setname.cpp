/*
 * SETNAME <nuevo nombre real>: cambia tu realname sin reconectar (maximo 50 caracteres).
 */

#include "ZeusiRCd.h"
#include "debugserv.h"
#include "module.h"
#include "Utils.h"
#include "services.h"
#include "Server.h"

static const unsigned int SETNAME_MAX = 50;

class CMD_Setname : public Module
{
	public:
	CMD_Setname() : Module("SETNAME", 50, false) {};
	~CMD_Setname() {};
	virtual void command(User *user, std::string message) override {
		if (!user->bSentNick) {
			user->SendAsServer("461 ZeusiRCd :" + Utils::make_string(user->mLang, "You havent used the NICK command yet, you have limited access."));
			return;
		}
		std::string nombre;
		const size_t sp = message.find_first_of(" \t");
		if (sp != std::string::npos)
			nombre = message.substr(sp + 1);
		if (nombre.empty() == false && nombre[0] == ':')
			nombre.erase(0, 1);
		while (nombre.empty() == false && (nombre.back() == ' ' || nombre.back() == '\r' || nombre.back() == '\n')) nombre.pop_back();
		if (nombre.empty()) {
			user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "Syntax: SETNAME <new real name>"));
			return;
		}
		if (nombre.length() > SETNAME_MAX) {
			if (user->cap_setname)
				user->SendAsServer("FAIL SETNAME INVALID_REALNAME :" + Utils::make_string(user->mLang, "The real name is too long (maximum %d characters).", (int) SETNAME_MAX));
			else
				user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The real name is too long (maximum %d characters).", (int) SETNAME_MAX));
			return;
		}
		for (unsigned char c : nombre)
			if (c < 32 || c == 127) {
				if (user->cap_setname)
					user->SendAsServer("FAIL SETNAME INVALID_REALNAME :" + Utils::make_string(user->mLang, "The real name contains no valid characters."));
				else
					user->SendAsServer("461 " + user->mNickName + " :" + Utils::make_string(user->mLang, "The real name contains no valid characters."));
				return;
			}
		user->mRealName = nombre;
		Server::Send("SETNAME " + user->mNickName + " " + nombre);
		if (user->cap_setname) {
			// IRCv3 setname: se confirma al propio usuario y se avisa a quien comparte canal y tiene la capacidad
			const std::string msgSet = user->messageHeader() + "SETNAME :" + nombre;
			std::set<User *> avisados;
			for (auto *c : user->channels)
				for (auto *u : c->users)
					if (u != user && u->is_local && u->cap_setname && avisados.insert(u).second)
						u->deliver(msgSet);
			user->deliver(msgSet);
		} else
			user->SendAsServer("NOTICE " + user->mNickName + " :" + Utils::make_string(user->mLang, "Your real name is now: %s", nombre.c_str()));
		DebugServ::say("SETNAME", DebugServ::BLUE + user->mNickName + " " + DebugServ::C + "cambia su nombre real a" + DebugServ::BLUE + " " + nombre);
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Setname);
}
