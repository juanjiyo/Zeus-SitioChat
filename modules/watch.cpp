/*
 * WATCH: lista de nicks vigilados; el servidor avisa cuando entran o salen de la red (mIRC /notify, KVIrc, HexChat...).
 *   WATCH                 igual que WATCH L
 *   WATCH +nick -nick     anade y quita nicks (se pueden poner varios en la misma linea)
 *   WATCH C               vacia la lista
 *   WATCH S               estado: cuantos vigilas y cuantos te vigilan, y la lista
 *   WATCH L / WATCH l     L: todos con su estado; l: solo los conectados
 * Numericos 600-607 y 512, con el mismo formato que UnrealIRCd. El host que se ve es el vhost o el cloak, nunca la IP real.
 */

#include "ZeusiRCd.h"
#include "module.h"
#include "Utils.h"
#include "services.h"
#include "helpfmt.h"
#include <strings.h>

class CMD_Watch : public Module
{
	public:
	CMD_Watch() : Module("WATCH", 50, false) {};
	~CMD_Watch() {};

	static bool ValidNick(const std::string &nick) {
		if (nick.empty() || nick.length() > (size_t) config["nicklen"].as<int>())
			return false;
		return nick.find_first_of(" !@:,*?#&\r\n\t") == std::string::npos;
	}

	// 604 (conectado) o 605 (desconectado) con el formato de WATCH; numeric_off permite usar 602 al quitar
	static void Show(User *user, const std::string &nick, const char *on, const char *off, const char *texto_on, const char *texto_off, bool away = false) {
		std::string ident, host;
		User *t = User::GetUser(nick);
		if (away && Watch::Present(t) && t->bAway == true)
			user->SendAsServer("609 " + user->mNickName + " " + t->mNickName + " " + t->mIdent + " " + Watch::Host(t) + " " + std::to_string((long long) t->bAwaySince) + " :" + Utils::make_string(user->mLang, "is away"));
		else if (Watch::Present(t))
			user->SendAsServer(std::string(on) + " " + user->mNickName + " " + t->mNickName + " " + t->mIdent + " " + Watch::Host(t) + " " + std::to_string((long long) t->bLogin) + " :" + Utils::make_string(user->mLang, texto_on));
		else if (Watch::Service(nick, ident, host))
			user->SendAsServer(std::string(on) + " " + user->mNickName + " " + nick + " " + ident + " " + host + " " + std::to_string((long long) time(0)) + " :" + Utils::make_string(user->mLang, texto_on));
		else
			user->SendAsServer(std::string(off) + " " + user->mNickName + " " + nick + " * * 0 :" + Utils::make_string(user->mLang, texto_off));
	}

	virtual void command(User *user, std::string message) override {
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		if (!user->bSentNick) {
			user->SendAsServer("461 ZeusiRCd :" + Utils::make_string(user->mLang, "You havent used the NICK command yet, you have limited access."));
			return;
		}
		if (split.size() < 2)
			split.push_back("l");
		bool hizo_l = false, hizo_s = false, avisa_away = false;
		for (size_t i = 1; i < split.size(); i++) {
			std::string s = split[i];
			if (s.empty())
				continue;
			const size_t b = s.find('!');
			if (b != std::string::npos && b > 1)
				s = s.substr(0, b);
			if (s == "A") {
				avisa_away = true;
				continue;
			}
			const char c = s[0];
			if (c == '+') {
				const std::string nick = s.substr(1);
				if (nick.empty())
					continue;
				if (ValidNick(nick)) {
					if (Watch::Add(user, nick, avisa_away) == false) {
						user->SendAsServer("512 " + user->mNickName + " " + nick + " :" + Utils::make_string(user->mLang, "Maximum size for WATCH-list is %d entries", (int) Watch::MAX));
						continue;
					}
				} else
					continue;
				Show(user, nick, "604", "605", "is online", "is offline", avisa_away);
			} else if (c == '-') {
				const std::string nick = s.substr(1);
				if (nick.empty())
					continue;
				Watch::Remove(user, nick);
				Show(user, nick, "602", "602", "stopped watching", "stopped watching");
			} else if (c == 'C' || c == 'c') {
				Watch::Clear(user);
			} else if ((c == 'S' || c == 's') && !hizo_s) {
				hizo_s = true;
				const auto lista = Watch::List(user);
				user->SendAsServer("603 " + user->mNickName + " :" + Utils::make_string(user->mLang, "You have %d and are on %d WATCH entries", (int) lista.size(), (int) Watch::WatchedBy(user->mNickName)));
				std::string linea;
				for (auto &n : lista) {
					if (linea.length() + n.length() + 1 > 380) {
						user->SendAsServer("606 " + user->mNickName + " :" + linea);
						linea.clear();
					}
					linea += (linea.empty() ? "" : " ") + n;
				}
				if (!linea.empty())
					user->SendAsServer("606 " + user->mNickName + " :" + linea);
				user->SendAsServer("607 " + user->mNickName + " :" + Utils::make_string(user->mLang, "End of WATCH %c", 'S'));
			} else if ((c == 'L' || c == 'l') && !hizo_l) {
				hizo_l = true;
				for (auto &n : Watch::List(user)) {
					std::string ident, host;
					User *t = User::GetUser(n);
					if ((Watch::Present(t)) || Watch::Service(n, ident, host))
						Show(user, n, "604", "605", "is online", "is offline");
					else if (c == 'L')
						Show(user, n, "604", "605", "is online", "is offline");
				}
				user->SendAsServer("607 " + user->mNickName + " :" + Utils::make_string(user->mLang, "End of WATCH %c", c));
			}
		}
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Watch);
}
