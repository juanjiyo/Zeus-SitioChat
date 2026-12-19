/*
 * WHOWAS <nick> [cantidad]: ultimas conexiones de un nick (hasta 5, durante 7 dias).
 * Los usuarios ven el host virtual; los IRCops ven ademas la IP real.
 */

#include "ZeusiRCd.h"
#include "module.h"
#include "Utils.h"
#include "services.h"
#include "db.h"
#include "base64.h"

#include <ctime>

class CMD_Whowas : public Module
{
	public:
	CMD_Whowas() : Module("WHOWAS", 50, false) {};
	~CMD_Whowas() {};
	virtual void command(User *user, std::string message) override {
		std::vector<std::string> split;
		Utils::split(message, split, " ");
		if (!user->bSentNick) {
			user->SendAsServer("461 ZeusiRCd :" + Utils::make_string(user->mLang, "You havent used the NICK command yet, you have limited access."));
			return;
		}
		const std::string yo = user->mNickName;
		if (split.size() < 2) {
			user->SendAsServer("461 " + yo + " :" + Utils::make_string(user->mLang, "Syntax: WHOWAS <nick> [count]"));
			return;
		}
		std::string nick = split[1].substr(0, split[1].find(','));
		if (Utils::checknick(nick) == false || DB::EscapeChar(nick) == true) {
			user->SendAsServer("461 " + yo + " :" + Utils::make_string(user->mLang, "The nick contains no-valid characters."));
			return;
		}
		int cuantos = split.size() > 2 ? atoi(split[2].c_str()) : Whowas::MAX_ENTRIES;
		if (cuantos < 1 || cuantos > Whowas::MAX_ENTRIES) cuantos = Whowas::MAX_ENTRIES;
		const long long desde = (long long) time(0) - (long long) Whowas::DAYS * 86400;
		auto filas = DB::SQLiteReturnVectorVector("SELECT IDENT, HOST, REALIP, REALNAME, SERVER, TIEMPO FROM WHOWAS WHERE NICK='" + nick + "' AND TIEMPO >= " + std::to_string(desde) + " ORDER BY TIEMPO DESC;");
		if (filas.empty())
			user->SendAsServer("406 " + yo + " " + nick + " :" + Utils::make_string(user->mLang, "There was no such nickname"));
		int n = 0;
		for (auto &f : filas) {
			if (f.size() < 6 || n >= cuantos) break;
			n++;
			const std::string rn = decode_base64(f[3]);
			user->SendAsServer("314 " + yo + " " + nick + " " + f[0] + " " + f[1] + " * :" + (rn.empty() ? std::string("-") : rn));
			time_t t = (time_t) atoll(f[5].c_str());
			struct tm tm; localtime_r(&t, &tm);
			char fecha[48]; strftime(fecha, sizeof(fecha), "%a %b %d %H:%M:%S %Y", &tm);
			user->SendAsServer("312 " + yo + " " + nick + " " + f[4] + " :" + fecha);
			if (user->getMode('o') == true)
				user->SendAsServer("320 " + yo + " " + nick + " :" + Utils::make_string(user->mLang, "The IP is: %s", f[2].c_str()));
		}
		user->SendAsServer("369 " + yo + " " + nick + " :" + Utils::make_string(user->mLang, "End of WHOWAS"));
	}
};

extern "C" Widget* factory(void) {
	return static_cast<Widget*>(new CMD_Whowas);
}
